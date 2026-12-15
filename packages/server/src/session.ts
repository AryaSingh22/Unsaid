// Session tokens and the cookie (SPEC §8.5, §10.5): 32 CSPRNG bytes, cookie value base64url
// without padding (43 chars), stored only as SHA-256.

import { createHash, randomBytes } from "node:crypto";

/** The cookie name. `__Host-` forbids `Domain` and requires `Secure` and `Path=/` (D-027). */
export const SESSION_COOKIE = "__Host-unsaid_session";

const TOKEN_BYTES = 32;
const TOKEN_CHARS = 43;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** A fresh token: the cookie value and the hash to store. The raw bytes are wiped. */
export function newSessionToken(): { value: string; hash: string } {
  const bytes = randomBytes(TOKEN_BYTES);
  const value = bytes.toString("base64url");
  const hash = createHash("sha256").update(bytes).digest("base64url");
  bytes.fill(0);
  return { value, hash };
}

/**
 * The stored hash of a cookie value, or `null` unless the value is strict canonical base64url
 * of exactly 32 bytes (no padding, no non-zero trailing bits).
 */
export function sessionTokenHash(value: string): string | null {
  if (value.length !== TOKEN_CHARS || !BASE64URL.test(value)) return null;
  const bytes = Buffer.from(value, "base64url");
  const canonical = bytes.length === TOKEN_BYTES && bytes.toString("base64url") === value;
  const hash = canonical ? createHash("sha256").update(bytes).digest("base64url") : null;
  bytes.fill(0);
  return hash;
}

/**
 * The session cookie value of a `Cookie` header, or `null` if it is absent or present more than
 * once (ambiguous: refuse rather than guess).
 */
export function readSessionCookie(header: string | undefined, name = SESSION_COOKIE): string | null {
  if (header === undefined) return null;
  let found: string | null = null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    if (found !== null) return null;
    found = part.slice(eq + 1).trim();
  }
  return found;
}

/** `Set-Cookie` for a new session. */
export function sessionCookie(value: string, maxAgeSecs: number, name = SESSION_COOKIE): string {
  return `${name}=${value}; Path=/; Max-Age=${maxAgeSecs}; HttpOnly; Secure; SameSite=Lax`;
}

/** `Set-Cookie` that deletes the session cookie. */
export function clearedSessionCookie(name = SESSION_COOKIE): string {
  return `${name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}
