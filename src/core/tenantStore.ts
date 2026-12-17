import { randomUUID } from "node:crypto";
import { loadConfig, type SaasConfig } from "../config.js";
import {
  generateOpaqueToken,
  hashPassword,
  sha256Hex,
  signJwt,
  verifyJwt,
  verifyPassword,
} from "../security/auth.js";
import { TenantEventBus } from "./eventBus.js";
import {
  getRolePermissions,
  isValidPermission,
  isValidRole,
  type Permission,
  type Role,
} from "./rbac.js";

export class SaasHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface TenantInfo {
  readonly tenantId: string;
  readonly name: string;
  readonly plan: string;
  readonly createdAt: string;
}

export interface TenantUser {
  readonly userId: string;
  readonly tenantId: string;
  readonly email: string;
  readonly displayName: string;
  role: Role;
  readonly passwordHash: string;
  readonly createdAt: string;
}

export interface PublicUserView {
  readonly userId: string;
  readonly tenantId: string;
  readonly email: string;
  readonly displayName: string;
  readonly role: Role;
  readonly createdAt: string;
}

export interface TenantProject {
  readonly projectId: string;
  readonly tenantId: string;
  readonly name: string;
  readonly environment: string;
  readonly createdBy: string;
  readonly createdAt: string;
}

export interface ScopedApiKeyRecord {
  readonly keyId: string;
  readonly tenantId: string;
  readonly name: string;
  readonly prefix: string;
  readonly keyHash: string;
  readonly permissions: readonly Permission[];
  readonly createdBy: string;
  readonly createdAt: string;
  revoked: boolean;
  lastUsedAt?: string;
}

export interface PublicApiKeyView {
  readonly keyId: string;
  readonly tenantId: string;
  readonly name: string;
  readonly prefix: string;
  readonly permissions: readonly Permission[];
  readonly createdBy: string;
  readonly createdAt: string;
  readonly revoked: boolean;
  readonly lastUsedAt?: string;
}

interface RefreshTokenRecord {
  readonly tokenHash: string;
  readonly familyId: string;
  readonly userId: string;
  readonly tenantId: string;
  readonly expiresAtSec: number;
  used: boolean;
  revoked: boolean;
}

export interface TenantAuditEntry {
  readonly seq: number;
  readonly timestamp: string;
  readonly tenantId: string;
  readonly actor: string;
  readonly action: string;
  readonly resourceId: string;
  readonly details: Readonly<Record<string, unknown>>;
  readonly prevHash: string;
  readonly entryHash: string;
}

export interface TenantAuditVerifyResult {
  readonly tenantId: string;
  readonly valid: boolean;
  readonly entries: number;
  readonly tipHash: string;
  readonly reason: string;
}

export interface AuthContext {
  readonly kind: "jwt" | "apikey";
  readonly tenantId: string;
  readonly principalId: string;
  readonly actorLabel: string;
  readonly role?: Role;
  readonly permissions: ReadonlySet<Permission>;
}

export interface LoginResult {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly expiresInSec: number;
  readonly refreshToken: string;
  readonly user: PublicUserView;
}

const GENESIS_HASH = "0".repeat(64);

function canonicalAuditString(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalAuditString(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalAuditString(obj[k])}`).join(",")}}`;
}

function hashAuditEntry(
  seq: number,
  timestamp: string,
  tenantId: string,
  actor: string,
  action: string,
  resourceId: string,
  details: Readonly<Record<string, unknown>>,
  prevHash: string
): string {
  return sha256Hex(
    canonicalAuditString({
      seq,
      timestamp,
      tenantId,
      actor,
      action,
      resourceId,
      details,
      prevHash,
    })
  );
}

/**
 * Multi-tenant SaaS store enforcing strict cross-tenant isolation, RBAC permission boundaries,
 * scrypt password verification, HS256 JWTs, refresh token rotation with reuse revocation,
 * scoped API keys without privilege escalation, and per-tenant SHA-256 audit chains.
 */
export class MultiTenantStore {
  readonly config: SaasConfig;
  readonly eventBus: TenantEventBus;
  private readonly tenants = new Map<string, TenantInfo>();
  private readonly usersById = new Map<string, TenantUser>();
  private readonly usersByEmail = new Map<string, TenantUser>();
  private readonly projectsById = new Map<string, TenantProject>();
  private readonly refreshByHash = new Map<string, RefreshTokenRecord>();
  private readonly apiKeysById = new Map<string, ScopedApiKeyRecord>();
  private readonly apiKeysByHash = new Map<string, ScopedApiKeyRecord>();
  private readonly auditsByTenant = new Map<string, TenantAuditEntry[]>();

  constructor(config: Partial<SaasConfig> = {}, eventBus: TenantEventBus = new TenantEventBus()) {
    this.config = {
      ...loadConfig(),
      ...config,
    };
    this.eventBus = eventBus;

    if (this.config.seedDemoTenants) {
      this.seedDemoTenants();
    }
  }

  private appendTenantAudit(
    tenantId: string,
    actor: string,
    action: string,
    resourceId: string,
    details: Readonly<Record<string, unknown>>
  ): TenantAuditEntry {
    let chain = this.auditsByTenant.get(tenantId);
    if (!chain) {
      chain = [];
      this.auditsByTenant.set(tenantId, chain);
    }
    const seq = chain.length;
    const prev = chain[chain.length - 1];
    const prevHash = prev ? prev.entryHash : GENESIS_HASH;
    const timestamp = new Date().toISOString();
    const entryHash = hashAuditEntry(
      seq,
      timestamp,
      tenantId,
      actor,
      action,
      resourceId,
      details,
      prevHash
    );
    const entry: TenantAuditEntry = {
      seq,
      timestamp,
      tenantId,
      actor,
      action,
      resourceId,
      details,
      prevHash,
      entryHash,
    };
    chain.push(entry);
    this.eventBus.publish(tenantId, action, { actor, resourceId, details });
    return entry;
  }

  private toPublicUser(u: TenantUser): PublicUserView {
    return {
      userId: u.userId,
      tenantId: u.tenantId,
      email: u.email,
      displayName: u.displayName,
      role: u.role,
      createdAt: u.createdAt,
    };
  }

  private seedUser(
    userId: string,
    tenantId: string,
    email: string,
    displayName: string,
    role: Role,
    password: string
  ): void {
    const user: TenantUser = {
      userId,
      tenantId,
      email: email.toLowerCase(),
      displayName,
      role,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    this.usersById.set(userId, user);
    this.usersByEmail.set(user.email, user);
  }

  private seedDemoTenants(): void {
    const nowIso = new Date().toISOString();
    this.tenants.set("org_acme", {
      tenantId: "org_acme",
      name: "Acme Cloud Corp",
      plan: "enterprise",
      createdAt: nowIso,
    });
    this.tenants.set("org_globex", {
      tenantId: "org_globex",
      name: "Globex Labs",
      plan: "growth",
      createdAt: nowIso,
    });

    const demoPass = "DemoPassword123!";
    this.seedUser("usr_acme_owner", "org_acme", "owner@acme.demo", "Acme Owner", "owner", demoPass);
    this.seedUser("usr_acme_member", "org_acme", "member@acme.demo", "Acme Engineer", "member", demoPass);
    this.seedUser("usr_acme_viewer", "org_acme", "viewer@acme.demo", "Acme Auditor", "viewer", demoPass);
    this.seedUser("usr_globex_owner", "org_globex", "owner@globex.demo", "Globex Owner", "owner", demoPass);

    this.projectsById.set("prj_acme_gateway", {
      projectId: "prj_acme_gateway",
      tenantId: "org_acme",
      name: "Edge API Gateway",
      environment: "production",
      createdBy: "usr_acme_owner",
      createdAt: nowIso,
    });
    this.projectsById.set("prj_acme_billing", {
      projectId: "prj_acme_billing",
      tenantId: "org_acme",
      name: "Stripe Webhook Router",
      environment: "staging",
      createdBy: "usr_acme_member",
      createdAt: nowIso,
    });
    this.projectsById.set("prj_globex_vault", {
      projectId: "prj_globex_vault",
      tenantId: "org_globex",
      name: "Globex Telemetry Core",
      environment: "production",
      createdBy: "usr_globex_owner",
      createdAt: nowIso,
    });

    this.appendTenantAudit("org_acme", "system", "TENANT_INITIALIZED", "org_acme", {
      users: 3,
      projects: 2,
    });
    this.appendTenantAudit("org_globex", "system", "TENANT_INITIALIZED", "org_globex", {
      users: 1,
      projects: 1,
    });
  }

  login(
    emailRaw: string,
    password: string,
    nowSec: number = Math.floor(Date.now() / 1000)
  ): LoginResult {
    const email = emailRaw.trim().toLowerCase();
    const user = this.usersByEmail.get(email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      throw new SaasHttpError(401, "INVALID_CREDENTIALS", "Invalid email or password");
    }

    const familyId = `fam_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const refreshToken = generateOpaqueToken("rft");
    const refreshHash = sha256Hex(refreshToken);

    this.refreshByHash.set(refreshHash, {
      tokenHash: refreshHash,
      familyId,
      userId: user.userId,
      tenantId: user.tenantId,
      expiresAtSec: nowSec + this.config.refreshTokenTtlSec,
      used: false,
      revoked: false,
    });

    const accessToken = signJwt(
      {
        sub: user.userId,
        tid: user.tenantId,
        role: user.role,
        email: user.email,
        iss: this.config.jwtIssuer,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSec,
      nowSec
    );

    this.appendTenantAudit(user.tenantId, user.email, "AUTH_LOGIN", user.userId, { familyId });

    return {
      accessToken,
      tokenType: "Bearer",
      expiresInSec: this.config.accessTokenTtlSec,
      refreshToken,
      user: this.toPublicUser(user),
    };
  }

  refreshSession(
    refreshTokenRaw: string,
    nowSec: number = Math.floor(Date.now() / 1000)
  ): LoginResult {
    const token = refreshTokenRaw.trim();
    if (!token) {
      throw new SaasHttpError(401, "INVALID_REFRESH_TOKEN", "Refresh token is required");
    }

    const rec = this.refreshByHash.get(sha256Hex(token));
    if (!rec) {
      throw new SaasHttpError(401, "INVALID_REFRESH_TOKEN", "Unknown refresh token");
    }

    // Theft detection: reusing an already-rotated refresh token revokes the entire session family
    if (rec.used) {
      for (const candidate of this.refreshByHash.values()) {
        if (candidate.familyId === rec.familyId) {
          candidate.revoked = true;
        }
      }
      this.appendTenantAudit(rec.tenantId, rec.userId, "SESSION_FAMILY_REVOKED", rec.familyId, {
        reason: "refresh_token_reuse_detected",
      });
      throw new SaasHttpError(
        401,
        "REFRESH_TOKEN_REUSE_DETECTED",
        "Refresh token reuse detected; session family revoked"
      );
    }

    if (rec.revoked) {
      throw new SaasHttpError(401, "REFRESH_TOKEN_REVOKED", "Refresh session has been revoked");
    }

    if (nowSec >= rec.expiresAtSec) {
      throw new SaasHttpError(401, "REFRESH_TOKEN_EXPIRED", "Refresh token expired");
    }

    const user = this.usersById.get(rec.userId);
    if (!user || user.tenantId !== rec.tenantId) {
      throw new SaasHttpError(401, "USER_NOT_FOUND", "Session user no longer exists");
    }

    rec.used = true;
    const nextRefresh = generateOpaqueToken("rft");
    const nextHash = sha256Hex(nextRefresh);
    this.refreshByHash.set(nextHash, {
      tokenHash: nextHash,
      familyId: rec.familyId,
      userId: user.userId,
      tenantId: user.tenantId,
      expiresAtSec: nowSec + this.config.refreshTokenTtlSec,
      used: false,
      revoked: false,
    });

    const accessToken = signJwt(
      {
        sub: user.userId,
        tid: user.tenantId,
        role: user.role,
        email: user.email,
        iss: this.config.jwtIssuer,
      },
      this.config.jwtSecret,
      this.config.accessTokenTtlSec,
      nowSec
    );

    this.appendTenantAudit(user.tenantId, user.email, "AUTH_REFRESH_ROTATED", rec.familyId, {
      userId: user.userId,
    });

    return {
      accessToken,
      tokenType: "Bearer",
      expiresInSec: this.config.accessTokenTtlSec,
      refreshToken: nextRefresh,
      user: this.toPublicUser(user),
    };
  }

  logout(refreshTokenRaw: string): boolean {
    const token = refreshTokenRaw.trim();
    if (!token) {
      return false;
    }
    const rec = this.refreshByHash.get(sha256Hex(token));
    if (!rec) {
      return false;
    }
    for (const candidate of this.refreshByHash.values()) {
      if (candidate.familyId === rec.familyId) {
        candidate.revoked = true;
      }
    }
    this.appendTenantAudit(rec.tenantId, rec.userId, "AUTH_LOGOUT", rec.familyId, {});
    return true;
  }

  authenticateBearerOrApiKey(
    authHeader: string | undefined,
    apiKeyHeader: string | undefined,
    nowSec: number = Math.floor(Date.now() / 1000)
  ): AuthContext {
    if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
      const bearer = authHeader.slice(7).trim();
      const verified = verifyJwt(bearer, this.config.jwtSecret, this.config.jwtIssuer, nowSec);
      if (!verified.valid) {
        throw new SaasHttpError(401, "INVALID_TOKEN", verified.reason);
      }
      const user = this.usersById.get(verified.claims.sub);
      if (!user || user.tenantId !== verified.claims.tid) {
        throw new SaasHttpError(401, "INVALID_SESSION", "Token principal does not match tenant");
      }
      // Reflect user's live RBAC role cleanly
      return {
        kind: "jwt",
        tenantId: user.tenantId,
        principalId: user.userId,
        actorLabel: user.email,
        role: user.role,
        permissions: getRolePermissions(user.role),
      };
    }

    if (typeof apiKeyHeader === "string" && apiKeyHeader.trim().length > 0) {
      const keyRec = this.apiKeysByHash.get(sha256Hex(apiKeyHeader.trim()));
      if (!keyRec) {
        throw new SaasHttpError(401, "INVALID_API_KEY", "Unrecognized API key");
      }
      if (keyRec.revoked) {
        throw new SaasHttpError(401, "API_KEY_REVOKED", "API key has been revoked");
      }
      keyRec.lastUsedAt = new Date(nowSec * 1000).toISOString();
      return {
        kind: "apikey",
        tenantId: keyRec.tenantId,
        principalId: keyRec.keyId,
        actorLabel: `apikey:${keyRec.prefix}`,
        permissions: new Set(keyRec.permissions),
      };
    }

    throw new SaasHttpError(401, "UNAUTHORIZED", "Bearer JWT or X-API-Key authentication required");
  }

  authorize(ctx: AuthContext, targetTenantId: string, permission: Permission): void {
    const cleanTarget = targetTenantId.trim();
    if (!this.tenants.has(cleanTarget)) {
      throw new SaasHttpError(404, "TENANT_NOT_FOUND", `Tenant "${cleanTarget}" does not exist`);
    }
    if (ctx.tenantId !== cleanTarget) {
      throw new SaasHttpError(
        403,
        "TENANT_ISOLATION_VIOLATION",
        `Principal for tenant "${ctx.tenantId}" cannot access tenant "${cleanTarget}"`
      );
    }
    if (!ctx.permissions.has(permission)) {
      throw new SaasHttpError(
        403,
        "FORBIDDEN_ROLE",
        `Missing required permission "${permission}"`
      );
    }
  }

  listProjects(ctx: AuthContext, tenantId: string): readonly TenantProject[] {
    this.authorize(ctx, tenantId, "projects:read");
    return Array.from(this.projectsById.values())
      .filter((p) => p.tenantId === tenantId)
      .sort((a, b) => a.projectId.localeCompare(b.projectId));
  }

  createProject(
    ctx: AuthContext,
    tenantId: string,
    input: { readonly name: string; readonly environment?: string }
  ): TenantProject {
    this.authorize(ctx, tenantId, "projects:write");
    const name = input.name.trim();
    if (!name) {
      throw new SaasHttpError(400, "BAD_REQUEST", "Project name must not be empty");
    }
    const environment = input.environment?.trim() || "production";
    const project: TenantProject = {
      projectId: `prj_${randomUUID().replace(/-/g, "").slice(0, 12)}`,
      tenantId,
      name,
      environment,
      createdBy: ctx.principalId,
      createdAt: new Date().toISOString(),
    };
    this.projectsById.set(project.projectId, project);
    this.appendTenantAudit(tenantId, ctx.actorLabel, "PROJECT_CREATED", project.projectId, {
      name,
      environment,
    });
    return { ...project };
  }

  deleteProject(ctx: AuthContext, tenantId: string, projectId: string): boolean {
    this.authorize(ctx, tenantId, "projects:delete");
    const project = this.projectsById.get(projectId);
    if (!project || project.tenantId !== tenantId) {
      throw new SaasHttpError(
        404,
        "PROJECT_NOT_FOUND",
        `Project "${projectId}" not found in tenant "${tenantId}"`
      );
    }
    this.projectsById.delete(projectId);
    this.appendTenantAudit(tenantId, ctx.actorLabel, "PROJECT_DELETED", projectId, {
      name: project.name,
    });
    return true;
  }

  listMembers(ctx: AuthContext, tenantId: string): readonly PublicUserView[] {
    this.authorize(ctx, tenantId, "members:read");
    return Array.from(this.usersById.values())
      .filter((u) => u.tenantId === tenantId)
      .map((u) => this.toPublicUser(u))
      .sort((a, b) => a.email.localeCompare(b.email));
  }

  updateMemberRole(
    ctx: AuthContext,
    tenantId: string,
    targetUserId: string,
    newRoleRaw: unknown
  ): PublicUserView {
    this.authorize(ctx, tenantId, "members:role");
    if (!isValidRole(newRoleRaw)) {
      throw new SaasHttpError(400, "BAD_REQUEST", "Invalid target role");
    }

    const target = this.usersById.get(targetUserId);
    if (!target || target.tenantId !== tenantId) {
      throw new SaasHttpError(
        404,
        "MEMBER_NOT_FOUND",
        `User "${targetUserId}" not found in tenant "${tenantId}"`
      );
    }

    if (newRoleRaw === "owner" && ctx.role !== "owner") {
      throw new SaasHttpError(
        403,
        "OWNER_ROLE_REQUIRED",
        "Only an existing owner can grant owner role"
      );
    }

    if (target.role === "owner" && newRoleRaw !== "owner") {
      const ownerCount = Array.from(this.usersById.values()).filter(
        (u) => u.tenantId === tenantId && u.role === "owner"
      ).length;
      if (ownerCount <= 1) {
        throw new SaasHttpError(
          409,
          "LAST_OWNER_REQUIRED",
          "Cannot demote the last owner of a tenant"
        );
      }
    }

    const prevRole = target.role;
    target.role = newRoleRaw;
    this.appendTenantAudit(tenantId, ctx.actorLabel, "MEMBER_ROLE_UPDATED", target.userId, {
      prevRole,
      newRole: newRoleRaw,
    });
    return this.toPublicUser(target);
  }

  listApiKeys(ctx: AuthContext, tenantId: string): readonly PublicApiKeyView[] {
    this.authorize(ctx, tenantId, "apikeys:manage");
    return Array.from(this.apiKeysById.values())
      .filter((k) => k.tenantId === tenantId)
      .map((k) => ({
        keyId: k.keyId,
        tenantId: k.tenantId,
        name: k.name,
        prefix: k.prefix,
        permissions: k.permissions,
        createdBy: k.createdBy,
        createdAt: k.createdAt,
        revoked: k.revoked,
        ...(k.lastUsedAt !== undefined ? { lastUsedAt: k.lastUsedAt } : {}),
      }))
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  createApiKey(
    ctx: AuthContext,
    tenantId: string,
    input: { readonly name: string; readonly permissions: readonly unknown[] }
  ): { readonly apiKey: string; readonly record: PublicApiKeyView } {
    this.authorize(ctx, tenantId, "apikeys:manage");
    const name = input.name.trim();
    if (!name) {
      throw new SaasHttpError(400, "BAD_REQUEST", "API key name must not be empty");
    }
    if (!Array.isArray(input.permissions) || input.permissions.length === 0) {
      throw new SaasHttpError(400, "BAD_REQUEST", "API key must specify at least one permission");
    }

    const validatedPermissions: Permission[] = [];
    for (const item of input.permissions) {
      if (!isValidPermission(item)) {
        throw new SaasHttpError(400, "BAD_REQUEST", `Unknown permission "${String(item)}"`);
      }
      if (!ctx.permissions.has(item)) {
        throw new SaasHttpError(
          403,
          "PRIVILEGE_ESCALATION_DENIED",
          `Cannot grant permission "${item}" exceeding caller privileges`
        );
      }
      if (!validatedPermissions.includes(item)) {
        validatedPermissions.push(item);
      }
    }

    const rawSecret = generateOpaqueToken("sk_saas");
    const record: ScopedApiKeyRecord = {
      keyId: `key_${randomUUID().replace(/-/g, "").slice(0, 12)}`,
      tenantId,
      name,
      prefix: rawSecret.slice(0, 14),
      keyHash: sha256Hex(rawSecret),
      permissions: validatedPermissions,
      createdBy: ctx.principalId,
      createdAt: new Date().toISOString(),
      revoked: false,
    };

    this.apiKeysById.set(record.keyId, record);
    this.apiKeysByHash.set(record.keyHash, record);
    this.appendTenantAudit(tenantId, ctx.actorLabel, "API_KEY_CREATED", record.keyId, {
      name,
      permissions: validatedPermissions,
    });

    return {
      apiKey: rawSecret,
      record: {
        keyId: record.keyId,
        tenantId: record.tenantId,
        name: record.name,
        prefix: record.prefix,
        permissions: record.permissions,
        createdBy: record.createdBy,
        createdAt: record.createdAt,
        revoked: record.revoked,
      },
    };
  }

  revokeApiKey(ctx: AuthContext, tenantId: string, keyId: string): boolean {
    this.authorize(ctx, tenantId, "apikeys:manage");
    const rec = this.apiKeysById.get(keyId);
    if (!rec || rec.tenantId !== tenantId) {
      throw new SaasHttpError(
        404,
        "API_KEY_NOT_FOUND",
        `API key "${keyId}" not found in tenant "${tenantId}"`
      );
    }
    rec.revoked = true;
    this.appendTenantAudit(tenantId, ctx.actorLabel, "API_KEY_REVOKED", rec.keyId, {
      name: rec.name,
    });
    return true;
  }

  listAudit(ctx: AuthContext, tenantId: string): readonly TenantAuditEntry[] {
    this.authorize(ctx, tenantId, "audit:read");
    return [...(this.auditsByTenant.get(tenantId) ?? [])];
  }

  verifyTenantAudit(ctx: AuthContext, tenantId: string): TenantAuditVerifyResult {
    this.authorize(ctx, tenantId, "audit:read");
    const chain = this.auditsByTenant.get(tenantId) ?? [];
    let expectedPrev = GENESIS_HASH;

    for (let i = 0; i < chain.length; i += 1) {
      const entry = chain[i];
      if (!entry) continue;
      if (entry.seq !== i || entry.prevHash !== expectedPrev) {
        return {
          tenantId,
          valid: false,
          entries: chain.length,
          tipHash: chain[chain.length - 1]?.entryHash ?? GENESIS_HASH,
          reason: `Audit chain broken at seq ${i}`,
        };
      }
      const recomputed = hashAuditEntry(
        entry.seq,
        entry.timestamp,
        entry.tenantId,
        entry.actor,
        entry.action,
        entry.resourceId,
        entry.details,
        entry.prevHash
      );
      if (recomputed !== entry.entryHash) {
        return {
          tenantId,
          valid: false,
          entries: chain.length,
          tipHash: chain[chain.length - 1]?.entryHash ?? GENESIS_HASH,
          reason: `Audit digest mismatch at seq ${i}`,
        };
      }
      expectedPrev = entry.entryHash;
    }

    return {
      tenantId,
      valid: true,
      entries: chain.length,
      tipHash: expectedPrev,
      reason: "Per-tenant SHA-256 audit hash chain verified",
    };
  }

  getStats(): { readonly tenants: number; readonly users: number; readonly projects: number } {
    return {
      tenants: this.tenants.size,
      users: this.usersById.size,
      projects: this.projectsById.size,
    };
  }
}
