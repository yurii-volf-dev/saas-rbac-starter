import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { type AddressInfo } from "node:net";
import { createSaasServer, type SaasServerContext } from "../src/server.js";

let ctx: SaasServerContext;
let baseUrl = "";

before(async () => {
  ctx = createSaasServer({
    config: {
      host: "127.0.0.1",
      port: 0,
      jwtSecret: "http-integration-jwt-secret",
      jwtIssuer: "saas-rbac-starter",
      accessTokenTtlSec: 900,
      refreshTokenTtlSec: 86_400,
      rateLimitMax: 250,
      rateLimitWindowMs: 60_000,
      seedDemoTenants: true,
    },
  });

  await new Promise<void>((resolve) => {
    ctx.server.listen(0, "127.0.0.1", () => {
      const addr = ctx.server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

after(async () => {
  ctx.store.eventBus.closeAll();
  ctx.server.closeAllConnections();
  await new Promise<void>((resolve, reject) => {
    ctx.server.close((err) => (err ? reject(err) : resolve()));
  });
});

test("HTTP UI, security headers, rate-limit headers, health, auth flow, API keys, and audit verify work end to end", async () => {
  const uiRes = await fetch(`${baseUrl}/`);
  assert.equal(uiRes.status, 200);
  assert.equal(uiRes.headers.get("x-frame-options"), "DENY");
  assert.equal(uiRes.headers.get("x-content-type-options"), "nosniff");
  assert.ok(Number(uiRes.headers.get("x-ratelimit-limit")) > 0);
  const uiHtml = await uiRes.text();
  assert.ok(uiHtml.includes("Multi-Tenant SaaS RBAC &amp; Auth Console"));

  const healthRes = await fetch(`${baseUrl}/health`);
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as { status: string; tenants: number };
  assert.equal(health.status, "ok");
  assert.equal(health.tenants, 2);

  // Login Acme Owner & Viewer
  const ownerLogin = await (
    await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@acme.demo", password: "DemoPassword123!" }),
    })
  ).json() as { accessToken: string; refreshToken: string };

  const viewerLogin = await (
    await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "viewer@acme.demo", password: "DemoPassword123!" }),
    })
  ).json() as { accessToken: string };

  // /api/auth/me validates principal
  const meRes = await fetch(`${baseUrl}/api/auth/me`, {
    headers: { Authorization: `Bearer ${ownerLogin.accessToken}` },
  });
  assert.equal(meRes.status, 200);
  const me = (await meRes.json()) as { tenantId: string; role: string };
  assert.equal(me.tenantId, "org_acme");
  assert.equal(me.role, "owner");

  // Cross-tenant GET forbidden (403)
  const crossRes = await fetch(`${baseUrl}/api/tenants/org_globex/projects`, {
    headers: { Authorization: `Bearer ${ownerLogin.accessToken}` },
  });
  assert.equal(crossRes.status, 403);

  // Viewer POST blocked (403)
  const viewerCreate = await fetch(`${baseUrl}/api/tenants/org_acme/projects`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${viewerLogin.accessToken}`,
    },
    body: JSON.stringify({ name: "Viewer Denied Project" }),
  });
  assert.equal(viewerCreate.status, 403);

  // Owner creates scoped readonly API key -> reads projects (200) -> blocked from creating project (403) -> revoked (401)
  const keyRes = await fetch(`${baseUrl}/api/tenants/org_acme/api-keys`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${ownerLogin.accessToken}`,
    },
    body: JSON.stringify({ name: "ro-ci", permissions: ["projects:read", "tenant:read"] }),
  });
  assert.equal(keyRes.status, 201);
  const createdKey = (await keyRes.json()) as { apiKey: string; record: { keyId: string } };

  const apiKeyRead = await fetch(`${baseUrl}/api/tenants/org_acme/projects`, {
    headers: { "X-API-Key": createdKey.apiKey },
  });
  assert.equal(apiKeyRead.status, 200);

  const apiKeyWriteDenied = await fetch(`${baseUrl}/api/tenants/org_acme/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": createdKey.apiKey },
    body: JSON.stringify({ name: "Blocked By Scope" }),
  });
  assert.equal(apiKeyWriteDenied.status, 403);

  const revokeRes = await fetch(`${baseUrl}/api/tenants/org_acme/api-keys/${createdKey.record.keyId}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${ownerLogin.accessToken}` },
  });
  assert.equal(revokeRes.status, 200);

  const revokedKeyAttempt = await fetch(`${baseUrl}/api/tenants/org_acme/projects`, {
    headers: { "X-API-Key": createdKey.apiKey },
  });
  assert.equal(revokedKeyAttempt.status, 401);

  // Verify audit chain intact
  const auditVerifyRes = await fetch(`${baseUrl}/api/tenants/org_acme/audit/verify`, {
    headers: { Authorization: `Bearer ${ownerLogin.accessToken}` },
  });
  assert.equal(auditVerifyRes.status, 200);
  const auditVerify = (await auditVerifyRes.json()) as { valid: boolean };
  assert.equal(auditVerify.valid, true);
});

test("Authenticated SSE stream delivers tenant-isolated live project events and closes cleanly", async () => {
  const acmeLogin = await (
    await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@acme.demo", password: "DemoPassword123!" }),
    })
  ).json() as { accessToken: string };

  const globexLogin = await (
    await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@globex.demo", password: "DemoPassword123!" }),
    })
  ).json() as { accessToken: string };

  // Globex cannot subscribe to Acme's SSE stream
  const crossSse = await fetch(`${baseUrl}/api/tenants/org_acme/events`, {
    headers: { Authorization: `Bearer ${globexLogin.accessToken}` },
  });
  assert.equal(crossSse.status, 403);

  const abortController = new AbortController();
  const sseRes = await fetch(`${baseUrl}/api/tenants/org_acme/events`, {
    headers: { Authorization: `Bearer ${acmeLogin.accessToken}` },
    signal: abortController.signal,
  });
  assert.equal(sseRes.status, 200);
  assert.match(sseRes.headers.get("content-type") ?? "", /text\/event-stream/);

  const reader = sseRes.body?.getReader();
  assert.ok(reader);
  const decoder = new TextDecoder();

  const firstChunk = await reader.read();
  const connectedText = decoder.decode(firstChunk.value);
  assert.ok(connectedText.includes("event: connected"));

  // Publish event to org_globex (must NOT hit org_acme SSE stream), then org_acme event
  const globexProjRes = await fetch(`${baseUrl}/api/tenants/org_globex/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${globexLogin.accessToken}` },
    body: JSON.stringify({ name: "Secret Globex App" }),
  });
  assert.equal(globexProjRes.status, 201);

  const acmeProjRes = await fetch(`${baseUrl}/api/tenants/org_acme/projects`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${acmeLogin.accessToken}` },
    body: JSON.stringify({ name: "Acme Stream Event Project" }),
  });
  assert.equal(acmeProjRes.status, 201);

  const nextChunk = await reader.read();
  const eventText = decoder.decode(nextChunk.value);
  assert.ok(eventText.includes("event: PROJECT_CREATED"));
  assert.ok(eventText.includes("Acme Stream Event Project"));
  assert.ok(!eventText.includes("Secret Globex App"));

  abortController.abort();
  await reader.cancel().catch(() => {});
});
