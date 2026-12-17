/**
 * Runtime configuration for Multi-Tenant SaaS RBAC Starter.
 */
export interface SaasConfig {
  readonly host: string;
  readonly port: number;
  readonly jwtSecret: string;
  readonly jwtIssuer: string;
  readonly accessTokenTtlSec: number;
  readonly refreshTokenTtlSec: number;
  readonly rateLimitMax: number;
  readonly rateLimitWindowMs: number;
  readonly seedDemoTenants: boolean;
}

function parsePositiveInt(raw: string | undefined, fallback: number, min = 1): number {
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }
  return parsed;
}

function parseBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (!raw) {
    return fallback;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  return fallback;
}

/**
 * Loads validated runtime configuration from environment variables.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): SaasConfig {
  return {
    host: env["HOST"]?.trim() || "127.0.0.1",
    port: parsePositiveInt(env["PORT"], 3337, 0),
    jwtSecret: env["JWT_SECRET"]?.trim() || "demo-jwt-secret-change-me",
    jwtIssuer: env["JWT_ISSUER"]?.trim() || "saas-rbac-starter",
    accessTokenTtlSec: parsePositiveInt(env["ACCESS_TOKEN_TTL_SEC"], 900, 10),
    refreshTokenTtlSec: parsePositiveInt(env["REFRESH_TOKEN_TTL_SEC"], 604_800, 30),
    rateLimitMax: parsePositiveInt(env["RATE_LIMIT_MAX"], 120, 1),
    rateLimitWindowMs: parsePositiveInt(env["RATE_LIMIT_WINDOW_MS"], 60_000, 1_000),
    seedDemoTenants: parseBoolean(env["SEED_DEMO_TENANTS"], true),
  };
}
