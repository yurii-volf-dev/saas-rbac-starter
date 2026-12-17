import test from "node:test";
import assert from "node:assert/strict";
import { MultiTenantStore, SaasHttpError } from "../src/core/tenantStore.js";
import {
  hashPassword,
  signJwt,
  verifyJwt,
  verifyPassword,
} from "../src/security/auth.js";

test("scrypt password hashing and RFC 7519 HS256 JWT verifier reject alg=none, tampering, and expiry", () => {
  const hash = hashPassword("CorrectHorseBatteryStaple!");
  assert.equal(verifyPassword("CorrectHorseBatteryStaple!", hash), true);
  assert.equal(verifyPassword("WrongPassword", hash), false);

  const now = 1_760_000_000;
  const secret = "unit-jwt-secret";
  const issuer = "saas-rbac-starter";

  const jwt = signJwt(
    { sub: "usr_1", tid: "org_acme", role: "owner", email: "owner@acme.demo", iss: issuer },
    secret,
    600,
    now
  );

  const ok = verifyJwt(jwt, secret, issuer, now + 10);
  assert.equal(ok.valid, true);
  if (ok.valid) {
    assert.equal(ok.claims.tid, "org_acme");
  }

  assert.equal(verifyJwt(jwt, "wrong-secret", issuer, now + 10).valid, false);
  assert.equal(verifyJwt(jwt, secret, "other-issuer", now + 10).valid, false);
  assert.equal(verifyJwt(jwt, secret, issuer, now + 700).valid, false);

  // Tampered payload rejected
  const parts = jwt.split(".");
  const tamperedPayload = Buffer.from(
    JSON.stringify({ sub: "usr_1", tid: "org_globex", role: "owner", email: "x", iss: issuer, iat: now, exp: now + 600 })
  ).toString("base64url");
  assert.equal(verifyJwt(`${parts[0]}.${tamperedPayload}.${parts[2]}`, secret, issuer, now).valid, false);

  // Explicit alg=none forgery rejected
  const noneHdr = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  assert.equal(verifyJwt(`${noneHdr}.${parts[1]}.fake`, secret, issuer, now).valid, false);
});

test("Refresh token rotation revokes entire session family on token reuse theft detection", () => {
  const now = 1_760_000_000;
  const store = new MultiTenantStore({ jwtSecret: "rot-secret", accessTokenTtlSec: 300, refreshTokenTtlSec: 3600 });

  const initial = store.login("owner@acme.demo", "DemoPassword123!", now);
  const rotated = store.refreshSession(initial.refreshToken, now + 30);
  assert.notEqual(rotated.refreshToken, initial.refreshToken);

  // Attacker replays already-used initial.refreshToken -> revokes entire family
  assert.throws(
    () => store.refreshSession(initial.refreshToken, now + 40),
    (err: unknown) => err instanceof SaasHttpError && err.code === "REFRESH_TOKEN_REUSE_DETECTED"
  );

  // Legitimate rotated token in the compromised family is now revoked too
  assert.throws(
    () => store.refreshSession(rotated.refreshToken, now + 50),
    (err: unknown) => err instanceof SaasHttpError && err.code === "REFRESH_TOKEN_REVOKED"
  );
});

test("RBAC matrix, cross-tenant isolation, last-owner guard, and non-escalating API keys are enforced", () => {
  const store = new MultiTenantStore({ jwtSecret: "rbac-secret" });
  const ownerSess = store.login("owner@acme.demo", "DemoPassword123!");
  const memberSess = store.login("member@acme.demo", "DemoPassword123!");
  const viewerSess = store.login("viewer@acme.demo", "DemoPassword123!");
  const globexSess = store.login("owner@globex.demo", "DemoPassword123!");

  const ownerCtx = store.authenticateBearerOrApiKey(`Bearer ${ownerSess.accessToken}`, undefined);
  const memberCtx = store.authenticateBearerOrApiKey(`Bearer ${memberSess.accessToken}`, undefined);
  const viewerCtx = store.authenticateBearerOrApiKey(`Bearer ${viewerSess.accessToken}`, undefined);
  const globexCtx = store.authenticateBearerOrApiKey(`Bearer ${globexSess.accessToken}`, undefined);

  // Cross-tenant access blocked even for tenant owners
  assert.throws(
    () => store.listProjects(ownerCtx, "org_globex"),
    (err: unknown) => err instanceof SaasHttpError && err.code === "TENANT_ISOLATION_VIOLATION"
  );
  assert.throws(
    () => store.listProjects(globexCtx, "org_acme"),
    (err: unknown) => err instanceof SaasHttpError && err.statusCode === 403
  );

  // Viewer can read, cannot write or inspect audit
  assert.ok(store.listProjects(viewerCtx, "org_acme").length >= 2);
  assert.throws(
    () => store.createProject(viewerCtx, "org_acme", { name: "Blocked" }),
    (err: unknown) => err instanceof SaasHttpError && err.code === "FORBIDDEN_ROLE"
  );
  assert.throws(
    () => store.listAudit(viewerCtx, "org_acme"),
    (err: unknown) => err instanceof SaasHttpError && err.code === "FORBIDDEN_ROLE"
  );

  // Member can create project, cannot delete it
  const prj = store.createProject(memberCtx, "org_acme", { name: "Worker Pipeline", environment: "staging" });
  assert.throws(
    () => store.deleteProject(memberCtx, "org_acme", prj.projectId),
    (err: unknown) => err instanceof SaasHttpError && err.code === "FORBIDDEN_ROLE"
  );

  // Last owner cannot be demoted
  assert.throws(
    () => store.updateMemberRole(ownerCtx, "org_acme", "usr_acme_owner", "admin"),
    (err: unknown) => err instanceof SaasHttpError && err.code === "LAST_OWNER_REQUIRED"
  );

  // Promote member to admin, verify admin still cannot escalate member to owner
  store.updateMemberRole(ownerCtx, "org_acme", "usr_acme_member", "admin");
  const promotedCtx = store.authenticateBearerOrApiKey(`Bearer ${memberSess.accessToken}`, undefined);
  assert.throws(
    () => store.updateMemberRole(promotedCtx, "org_acme", "usr_acme_viewer", "owner"),
    (err: unknown) => err instanceof SaasHttpError && err.code === "OWNER_ROLE_REQUIRED"
  );

  // Admin can manage scoped API keys, and a scoped key cannot mint higher-privileged keys
  const { apiKey } = store.createApiKey(promotedCtx, "org_acme", {
    name: "reader-key",
    permissions: ["projects:read", "apikeys:manage"],
  });
  const keyCtx = store.authenticateBearerOrApiKey(undefined, apiKey);
  assert.throws(
    () => store.createApiKey(keyCtx, "org_acme", { name: "escalate", permissions: ["projects:delete"] }),
    (err: unknown) => err instanceof SaasHttpError && err.code === "PRIVILEGE_ESCALATION_DENIED"
  );

  // Owner verifies SHA-256 tenant audit hash chain
  const auditVerify = store.verifyTenantAudit(ownerCtx, "org_acme");
  assert.equal(auditVerify.valid, true);
  assert.ok(auditVerify.entries >= 5);
});
