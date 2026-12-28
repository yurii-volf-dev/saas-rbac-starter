# Multi-Tenant SaaS RBAC & Auth Starter

[![CI](https://github.com/yurii-volf-dev/saas-rbac-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/yurii-volf-dev/saas-rbac-starter/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-24%20ESM-339933?logo=nodedotjs&logoColor=white)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6?logo=typescript&logoColor=white)](tsconfig.json)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-0F766E)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-runtime-dependency Multi-Tenant SaaS Auth, RBAC & Event Stream Backend** in strict TypeScript & Node.js v24. Enforces **`scrypt` salted password hashing**, strict **RFC 7519 HS256 JWT verification**, **single-use refresh token rotation with session-family theft revocation**, **non-escalating scoped API keys**, **cross-tenant isolation**, **tenant-scoped Server-Sent Events (SSE)**, and **per-tenant SHA-256 hash-chained audit logs** with an interactive SaaS Console UI.

---

## Architecture

```mermaid
flowchart TD
    L["POST /api/auth/login<br/>(scrypt KDF verify)"] --> J["HS256 JWT + Refresh Token<br/>(familyId + SHA-256 hash)"]
    R["POST /api/auth/refresh"] --> USED{"Token Already Used?"}
    USED -->|Yes — Reuse Detected| REV["401 Revoke Entire Session Family<br/>+ Audit Event"]
    USED -->|No| ROT["Rotate New Pair & Invalidate Prior"]
    API["Tenant Request<br/>(Bearer JWT or X-API-Key)"] --> TCHK{"ctx.tid === :tenantId?"}
    TCHK -->|Mismatch| T403["403 TENANT_ISOLATION_VIOLATION"]
    TCHK -->|Match| RBAC{"Permission in<br/>Role / Scoped Key?"}
    RBAC -->|No| R403["403 FORBIDDEN_ROLE"]
    RBAC -->|Yes| EXEC["Tenant-Scoped Action + SHA-256 Audit<br/>+ Tenant-Isolated SSE Stream"]
```

---

## Security & Multi-Tenant Controls

| Control | Behavior | Source |
|---|---|---|
| **Password KDF & HS256 JWTs** | `crypto.scryptSync` per-user salt hashing plus RFC 7519 `HS256`-only JWT verification (`alg=none` and expired/tampered tokens rejected via `timingSafeEqual`). | [`src/security/auth.ts`](src/security/auth.ts) |
| **Refresh Token Family Rotation** | Single-use SHA-256-hashed refresh tokens; replaying any already-rotated token automatically revokes every token in that session `familyId`. | [`src/core/tenantStore.ts`](src/core/tenantStore.ts) |
| **RBAC & Last-Owner Guard** | Explicit role matrix (`owner`, `admin`, `member`, `viewer`) protecting projects, member role changes, API keys, and audit trails while blocking last-owner demotion. | [`src/core/rbac.ts`](src/core/rbac.ts) |
| **Scoped API Keys (Non-Escalating)** | Tenant-bound `sk_saas_...` keys stored exclusively by SHA-256 hash; callers cannot mint keys carrying permissions outside their own privilege set. | [`src/core/tenantStore.ts`](src/core/tenantStore.ts) |
| **Tenant-Isolated SSE & Rate Limits** | Authenticated `text/event-stream` feeds filtered strictly by `tenantId`, paired with sliding-window rate limits (`X-RateLimit-Remaining`, `Retry-After`). | [`src/core/eventBus.ts`](src/core/eventBus.ts), [`src/server.ts`](src/server.ts) |

---

## Quickstart

```bash
npm install
npm run typecheck
npm test
```

### Start Server & Multi-Tenant Console UI

```bash
cp .env.example .env
npm run build
npm start
# Open http://127.0.0.1:3337/
```

### Run Hardened Docker Container

```bash
docker compose up --build
```

---

## REST API Walkthrough (`curl`)

1. **Authenticate as Acme Owner (`DemoPassword123!`):**
   ```bash
   curl -s -X POST http://127.0.0.1:3337/api/auth/login \
     -H "Content-Type: application/json" \
     -d '{"email":"owner@acme.demo","password":"DemoPassword123!"}'
   ```

2. **Create a project inside `org_acme` (cross-tenant access to `org_globex` returns `403`):**
   ```bash
   curl -s -X POST http://127.0.0.1:3337/api/tenants/org_acme/projects \
     -H "Authorization: Bearer <ACCESS_TOKEN>" \
     -H "Content-Type: application/json" \
     -d '{"name":"Realtime Billing Pipeline","environment":"production"}'
   ```

3. **Verify per-tenant SHA-256 audit hash chain integrity:**
   ```bash
   curl -s http://127.0.0.1:3337/api/tenants/org_acme/audit/verify \
     -H "Authorization: Bearer <ACCESS_TOKEN>"
   ```

---

Built by **Yurii Volf** · [yuriivolf.dev](https://yuriivolf.dev) · [yurii.volf.dev@gmail.com](mailto:yurii.volf.dev@gmail.com)
