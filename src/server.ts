import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, type SaasConfig } from "./config.js";
import { MultiTenantStore, SaasHttpError } from "./core/tenantStore.js";

const MAX_BODY_BYTES = 256 * 1024;
const startTimeMs = Date.now();

export interface SaasServerContext {
  readonly server: Server;
  readonly store: MultiTenantStore;
  readonly config: SaasConfig;
}

export interface CreateSaasServerOptions {
  readonly config?: Partial<SaasConfig>;
  readonly store?: MultiTenantStore;
}

function resolvePublicHtmlPath(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidate = resolve(here, "../../public/index.html");
  try {
    readFileSync(candidate, "utf8");
    return candidate;
  } catch {
    return resolve(process.cwd(), "public/index.html");
  }
}

function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  applySecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

function sendHtml(res: ServerResponse, html: string): void {
  applySecurityHeaders(res);
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.end(html);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new SaasHttpError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Request body exceeds ${MAX_BODY_BYTES} bytes limit`
      );
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {};
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SaasHttpError(400, "BAD_JSON", "Invalid JSON request body");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SaasHttpError(400, "BAD_JSON", "Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  check(key: string): {
    readonly allowed: boolean;
    readonly remaining: number;
    readonly retryAfterSec: number;
  } {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const prev = this.hits.get(key) ?? [];
    const active = prev.filter((ts) => ts > cutoff);

    if (active.length >= this.maxRequests) {
      const oldest = active[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.hits.set(key, active);
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    active.push(now);
    this.hits.set(key, active);
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - active.length),
      retryAfterSec: 0,
    };
  }
}

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/**
 * Builds the hardened multi-tenant SaaS RBAC HTTP server with JWT/API-key auth and SSE streams.
 */
export function createSaasServer(options: CreateSaasServerOptions = {}): SaasServerContext {
  const baseConfig = loadConfig();
  const config: SaasConfig = {
    ...baseConfig,
    ...options.config,
  };

  const store = options.store ?? new MultiTenantStore(config);
  const limiter = new SlidingWindowRateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
  let cachedHtml: string | null = null;

  const getIndexHtml = (): string => {
    if (cachedHtml === null) {
      cachedHtml = readFileSync(resolvePublicHtmlPath(), "utf8");
    }
    return cachedHtml;
  };

  const server = createServer(async (req, res) => {
    const clientIp = req.socket.remoteAddress ?? "unknown";
    const rate = limiter.check(clientIp);
    res.setHeader("X-RateLimit-Limit", String(config.rateLimitMax));
    res.setHeader("X-RateLimit-Remaining", String(rate.remaining));
    if (!rate.allowed) {
      res.setHeader("Retry-After", String(rate.retryAfterSec));
      sendJson(res, 429, { error: "RATE_LIMIT_EXCEEDED", retryAfterSec: rate.retryAfterSec });
      return;
    }

    const method = req.method ?? "GET";
    const parsedUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const pathname = parsedUrl.pathname;

    try {
      if (method === "GET" && pathname === "/") {
        sendHtml(res, getIndexHtml());
        return;
      }

      if (method === "GET" && pathname === "/health") {
        const stats = store.getStats();
        sendJson(res, 200, {
          status: "ok",
          service: "saas-rbac-starter",
          uptimeSeconds: Math.floor((Date.now() - startTimeMs) / 1000),
          ...stats,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/auth/login") {
        const body = await readJsonBody(req);
        const result = store.login(asString(body["email"]), asString(body["password"]));
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/auth/refresh") {
        const body = await readJsonBody(req);
        const result = store.refreshSession(asString(body["refreshToken"]));
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/api/auth/logout") {
        const body = await readJsonBody(req);
        const revoked = store.logout(asString(body["refreshToken"]));
        sendJson(res, 200, { revoked });
        return;
      }

      if (method === "GET" && pathname === "/api/auth/me") {
        const ctx = store.authenticateBearerOrApiKey(
          req.headers.authorization,
          typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : undefined
        );
        sendJson(res, 200, {
          kind: ctx.kind,
          tenantId: ctx.tenantId,
          principalId: ctx.principalId,
          actorLabel: ctx.actorLabel,
          ...(ctx.role !== undefined ? { role: ctx.role } : {}),
          permissions: Array.from(ctx.permissions),
        });
        return;
      }

      const tenantMatch = /^\/api\/tenants\/([^/]+)(\/.*)$/.exec(pathname);
      if (tenantMatch) {
        const tenantId = decodeURIComponent(tenantMatch[1] ?? "").trim();
        const subPath = tenantMatch[2] ?? "";
        const ctx = store.authenticateBearerOrApiKey(
          req.headers.authorization,
          typeof req.headers["x-api-key"] === "string" ? req.headers["x-api-key"] : undefined
        );

        if (method === "GET" && subPath === "/projects") {
          sendJson(res, 200, { projects: store.listProjects(ctx, tenantId) });
          return;
        }

        if (method === "POST" && subPath === "/projects") {
          const body = await readJsonBody(req);
          const env = typeof body["environment"] === "string" ? body["environment"] : undefined;
          const project = store.createProject(ctx, tenantId, {
            name: asString(body["name"]),
            ...(env !== undefined ? { environment: env } : {}),
          });
          sendJson(res, 201, { project });
          return;
        }

        const delProjMatch = /^\/projects\/([^/]+)$/.exec(subPath);
        if (method === "DELETE" && delProjMatch) {
          const projectId = decodeURIComponent(delProjMatch[1] ?? "").trim();
          const deleted = store.deleteProject(ctx, tenantId, projectId);
          sendJson(res, 200, { deleted, projectId });
          return;
        }

        if (method === "GET" && subPath === "/members") {
          sendJson(res, 200, { members: store.listMembers(ctx, tenantId) });
          return;
        }

        const roleMatch = /^\/members\/([^/]+)\/role$/.exec(subPath);
        if (method === "PATCH" && roleMatch) {
          const userId = decodeURIComponent(roleMatch[1] ?? "").trim();
          const body = await readJsonBody(req);
          const member = store.updateMemberRole(ctx, tenantId, userId, body["role"]);
          sendJson(res, 200, { member });
          return;
        }

        if (method === "GET" && subPath === "/api-keys") {
          sendJson(res, 200, { apiKeys: store.listApiKeys(ctx, tenantId) });
          return;
        }

        if (method === "POST" && subPath === "/api-keys") {
          const body = await readJsonBody(req);
          const permissions = Array.isArray(body["permissions"]) ? body["permissions"] : [];
          const created = store.createApiKey(ctx, tenantId, {
            name: asString(body["name"]),
            permissions,
          });
          sendJson(res, 201, created);
          return;
        }

        const delKeyMatch = /^\/api-keys\/([^/]+)$/.exec(subPath);
        if (method === "DELETE" && delKeyMatch) {
          const keyId = decodeURIComponent(delKeyMatch[1] ?? "").trim();
          const revoked = store.revokeApiKey(ctx, tenantId, keyId);
          sendJson(res, 200, { revoked, keyId });
          return;
        }

        if (method === "GET" && subPath === "/audit") {
          sendJson(res, 200, { entries: store.listAudit(ctx, tenantId) });
          return;
        }

        if (method === "GET" && subPath === "/audit/verify") {
          sendJson(res, 200, store.verifyTenantAudit(ctx, tenantId));
          return;
        }

        if (method === "GET" && subPath === "/events") {
          store.authorize(ctx, tenantId, "tenant:read");
          applySecurityHeaders(res);
          res.statusCode = 200;
          res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
          res.setHeader("Cache-Control", "no-cache, no-transform");
          res.setHeader("Connection", "keep-alive");
          res.write(`event: connected\ndata: ${JSON.stringify({ tenantId })}\n\n`);

          const unsubscribe = store.eventBus.subscribe(tenantId, res);
          req.on("close", () => {
            unsubscribe();
          });
          return;
        }
      }

      sendJson(res, 404, { error: "NOT_FOUND", message: `Route ${method} ${pathname} not found` });
    } catch (err) {
      if (err instanceof SaasHttpError) {
        sendJson(res, err.statusCode, { error: err.code, message: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : "Unexpected server error";
      sendJson(res, 500, { error: "INTERNAL_ERROR", message });
    }
  });

  return { server, store, config };
}
