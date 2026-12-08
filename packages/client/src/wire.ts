/**
 * Strict decoding of server responses (SPEC §8.4, §8.5). A response is untrusted input: any
 * missing, extra or mistyped field is `invalid_response`. The bindings decode the byte values
 * (salt, challenge id, nonce, KDF parameters) again, strictly, before using them.
 */

import { UnsaidClientError } from "./errors";
import type { LoginChallenge } from "./engine";

/** The record mode this client version can log in to (D-042 (2): only `schnorr-v1` until S18). */
export const SUPPORTED_MODE = "schnorr-v1";

const B64URL = /^[A-Za-z0-9_-]+$/;
const RFC3339_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

function invalid(): UnsaidClientError {
  return new UnsaidClientError("invalid_response");
}

/** A plain JSON object (not `null`, not an array). */
export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Requires exactly the `required` keys, plus any of `optional`. */
function exactKeys(o: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): void {
  for (const k of required) {
    if (!Object.hasOwn(o, k)) throw invalid();
  }
  for (const k of Object.keys(o)) {
    if (!required.includes(k) && !optional.includes(k)) throw invalid();
  }
}

/** Unpadded base64url text of exactly `bytes` bytes. */
function b64url(v: unknown, bytes: number): string {
  if (typeof v !== "string" || v.length !== Math.ceil((bytes * 4) / 3) || !B64URL.test(v)) {
    throw invalid();
  }
  return v;
}

/** Encodes bytes as base64url without padding (CLAUDE.md conventions). */
export function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The `login/start` answer, minus the realm (which comes from the client's configuration). */
export type LoginStart = Omit<LoginChallenge, "realm">;

/** Decodes `200 {challenge_id, nonce, salt, kdf, mode, expires_at, bcrypt?}` (SPEC §8.4). */
export function decodeLoginStart(body: unknown): LoginStart {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["challenge_id", "nonce", "salt", "kdf", "mode", "expires_at"], ["bcrypt"]);
  const challengeId = b64url(body["challenge_id"], 16);
  const nonce = b64url(body["nonce"], 32);
  const salt = b64url(body["salt"], 16);
  const kdf = body["kdf"];
  if (!isObject(kdf)) throw invalid();
  const mode = body["mode"];
  if (typeof mode !== "string") throw invalid();
  // `expires_at` is informational (the server's clock decides, SPEC §8.5); only its form is checked.
  const expiresAt = body["expires_at"];
  if (typeof expiresAt !== "string" || !RFC3339_UTC.test(expiresAt)) throw invalid();
  // Wrap records (`bcrypt`, SPEC §9.6) need a bcrypt pre-hash this version does not have.
  if (mode !== SUPPORTED_MODE || Object.hasOwn(body, "bcrypt")) {
    throw new UnsaidClientError("unsupported_mode");
  }
  return { challengeId, nonce, salt, kdf: JSON.stringify(kdf), mode };
}

/** The outcome of a successful `login/finish` (SPEC §8.5). */
export type LoginResult = { readonly status: "ok" } | { readonly status: "second_factor_required" };

/**
 * Decodes `200 {"status":"ok", upgrade?}` or `200 {"status":"second_factor_required"}`.
 * The `upgrade` offer is accepted but not acted on until S16 (SPEC §9.5).
 */
export function decodeLoginFinish(body: unknown): LoginResult {
  if (!isObject(body)) throw invalid();
  const status = body["status"];
  if (status === "ok") {
    exactKeys(body, ["status"], ["upgrade"]);
    return { status: "ok" };
  }
  if (status === "second_factor_required") {
    exactKeys(body, ["status"]);
    return { status: "second_factor_required" };
  }
  throw invalid();
}

/** The outcome of a successful `password/change` (SPEC §8.5, §9.3). */
export type ChangePasswordResult = { readonly status: "ok" };

/** Decodes `200 {"status":"ok"}` of `password/change`. */
export function decodeChangePassword(body: unknown): ChangePasswordResult {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["status"]);
  if (body["status"] !== "ok") throw invalid();
  return { status: "ok" };
}

/** The outcome of `register` (SPEC §8.4, §10.3): always the same, taken name or not. */
export type RegisterResult = { readonly status: "check_email" };

/** Decodes `202 {"status":"check_email"}`. */
export function decodeRegister(body: unknown): RegisterResult {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["status"]);
  if (body["status"] !== "check_email") throw invalid();
  return { status: "check_email" };
}

/** The outcome of `password/reset/request` (SPEC §9.4, §10.3): always the same, known address or not. */
export type RequestResetResult = { readonly status: "check_email" };

/** Decodes `202 {"status":"check_email"}` of `password/reset/request`. */
export function decodeRequestReset(body: unknown): RequestResetResult {
  return decodeRegister(body);
}

/** The outcome of a successful `password/reset/complete` (SPEC §8.5, §9.4). */
export type CompleteResetResult = { readonly status: "ok" };

/** Decodes `200 {"status":"ok"}` of `password/reset/complete`. */
export function decodeCompleteReset(body: unknown): CompleteResetResult {
  return decodeChangePassword(body);
}

/** What a reset link's fragment carries (D-052). */
export interface ResetLink {
  /** The reset token (base64url, 32 bytes). */
  readonly token: string;
  /** The account's normalized username. */
  readonly username: string;
}

/**
 * Reads the token and username from a reset link's fragment, `#t=<token>&u=<username>` (D-052).
 * Accepts the fragment with or without `#`, or a whole URL. Returns `null` if either is missing
 * or the token is not 43 base64url characters.
 */
export function parseResetLink(link: string): ResetLink | null {
  if (typeof link !== "string") return null;
  const hash = link.includes("#") ? link.slice(link.indexOf("#") + 1) : link;
  const p = new URLSearchParams(hash);
  const token = p.get("t");
  const username = p.get("u");
  if (token === null || username === null || username === "" || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
    return null;
  }
  return { token, username };
}
