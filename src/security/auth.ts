import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

export interface JwtClaims {
  readonly sub: string;
  readonly tid: string;
  readonly role: string;
  readonly email: string;
  readonly iss: string;
  readonly iat: number;
  readonly exp: number;
}

export type JwtVerifyResult =
  | { readonly valid: true; readonly claims: JwtClaims }
  | { readonly valid: false; readonly reason: string };

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function constantTimeEquals(a: string, b: string): boolean {
  const hashA = createHash("sha256").update(a, "utf8").digest();
  const hashB = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(hashA, hashB);
}

/**
 * Generates a cryptographically strong opaque bearer/refresh/API key token.
 */
export function generateOpaqueToken(prefix = "tok"): string {
  return `${prefix}_${randomBytes(24).toString("base64url")}`;
}

/**
 * Hashes a user password with a unique 16-byte salt using Node's native scrypt KDF.
 */
export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const derived = scryptSync(password, salt, 32).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

/**
 * Verifies a plaintext password against a stored `scrypt$salt$hash` string in constant time.
 */
export function verifyPassword(password: string, encodedHash: string): boolean {
  const parts = encodedHash.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const salt = parts[1];
  const expectedHex = parts[2];
  if (!salt || !expectedHex || !/^[a-f0-9]+$/i.test(expectedHex)) {
    return false;
  }
  const derivedBuf = scryptSync(password, salt, 32);
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (derivedBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(derivedBuf, expectedBuf);
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function base64UrlDecodeJson(segment: string): unknown {
  const raw = Buffer.from(segment, "base64url").toString("utf8");
  return JSON.parse(raw);
}

/**
 * Issues a compact RFC 7519 HS256 JWT.
 */
export function signJwt(
  claimsInput: Omit<JwtClaims, "iat" | "exp">,
  secret: string,
  ttlSec: number,
  nowSec: number = Math.floor(Date.now() / 1000)
): string {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const claims: JwtClaims = {
    ...claimsInput,
    iat: nowSec,
    exp: nowSec + ttlSec,
  };
  const payload = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signature = createHmac("sha256", secret).update(signingInput, "utf8").digest("base64url");
  return `${signingInput}.${signature}`;
}

/**
 * Verifies an RFC 7519 JWT requiring strict HS256 algorithm matching, issuer match,
 * constant-time HMAC signature verification, and expiration bounds.
 */
export function verifyJwt(
  token: string,
  secret: string,
  expectedIssuer: string,
  nowSec: number = Math.floor(Date.now() / 1000)
): JwtVerifyResult {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "Malformed JWT structure" };
  }

  const headerSeg = parts[0];
  const payloadSeg = parts[1];
  const sigSeg = parts[2];
  if (!headerSeg || !payloadSeg || !sigSeg) {
    return { valid: false, reason: "JWT missing required segments" };
  }

  let headerObj: unknown;
  let payloadObj: unknown;
  try {
    headerObj = base64UrlDecodeJson(headerSeg);
    payloadObj = base64UrlDecodeJson(payloadSeg);
  } catch {
    return { valid: false, reason: "Invalid JWT base64url JSON encoding" };
  }

  if (!headerObj || typeof headerObj !== "object" || Array.isArray(headerObj)) {
    return { valid: false, reason: "Invalid JWT header" };
  }
  const hdr = headerObj as Record<string, unknown>;
  // Reject alg=none, asymmetric confusion, or non-HS256 headers
  if (hdr["alg"] !== "HS256" || (hdr["typ"] !== undefined && hdr["typ"] !== "JWT")) {
    return { valid: false, reason: `Rejected JWT algorithm "${String(hdr["alg"])}" (only HS256 accepted)` };
  }

  const expectedSig = createHmac("sha256", secret)
    .update(`${headerSeg}.${payloadSeg}`, "utf8")
    .digest();
  let actualSig: Buffer;
  try {
    actualSig = Buffer.from(sigSeg, "base64url");
  } catch {
    return { valid: false, reason: "Invalid JWT signature encoding" };
  }

  if (actualSig.length !== expectedSig.length || !timingSafeEqual(actualSig, expectedSig)) {
    return { valid: false, reason: "JWT signature mismatch" };
  }

  if (!payloadObj || typeof payloadObj !== "object" || Array.isArray(payloadObj)) {
    return { valid: false, reason: "Invalid JWT payload object" };
  }
  const c = payloadObj as Record<string, unknown>;
  if (
    typeof c["sub"] !== "string" ||
    typeof c["tid"] !== "string" ||
    typeof c["role"] !== "string" ||
    typeof c["email"] !== "string" ||
    typeof c["iss"] !== "string" ||
    typeof c["iat"] !== "number" ||
    typeof c["exp"] !== "number"
  ) {
    return { valid: false, reason: "JWT payload missing mandatory claims" };
  }

  if (c["iss"] !== expectedIssuer) {
    return { valid: false, reason: `JWT issuer mismatch (expected ${expectedIssuer})` };
  }
  if (nowSec >= c["exp"]) {
    return { valid: false, reason: "JWT access token expired" };
  }

  return {
    valid: true,
    claims: {
      sub: c["sub"],
      tid: c["tid"],
      role: c["role"],
      email: c["email"],
      iss: c["iss"],
      iat: c["iat"],
      exp: c["exp"],
    },
  };
}
