/**
 * Strict decoding of server responses (SPEC §8.4, §8.5). A response is untrusted input: any
 * missing, extra or mistyped field is `invalid_response`. The bindings decode the byte values
 * (salt, challenge id, nonce, KDF parameters) again, strictly, before using them.
 */

import { UnsaidClientError } from "./errors.js";
import type { LoginChallenge } from "./engine.js";

/**
 * The Schnorr record mode: new and upgraded records have it, and it is the one `changePassword`
 * proves against with a Schnorr proof (an {@link OPAQUE_MODE} account changes through OPAQUE).
 */
export const SUPPORTED_MODE = "schnorr-v1";

/**
 * A legacy account wrapped by `tools/migrate-bcrypt` (SPEC §9.6 instant wrapping, D-055): `login`
 * proves with a key derived from bcrypt of the password as typed, then upgrades to
 * {@link SUPPORTED_MODE}.
 */
export const WRAP_MODE = "schnorr-bcrypt-wrap-v1";

/**
 * An OPAQUE account (SPEC §11, Mode 3): `login/start` answers this mode, and the client then logs
 * in through `/opaque/login/start|finish` (D-063). A client created with `mode: "opaque-v1"`
 * also registers new accounts in it.
 */
export const OPAQUE_MODE = "opaque-v1";

/** OPAQUE message lengths in bytes (D-062): `RegistrationResponse`, `CredentialResponse`. */
const OPAQUE_REGISTRATION_RESPONSE_BYTES = 64;
const OPAQUE_CREDENTIAL_RESPONSE_BYTES = 320;

/** bcrypt costs a client accepts in a wrap answer (SPEC §6: `4 ≤ bcrypt.cost ≤ 16`). */
const BCRYPT_COST_MIN = 4;
const BCRYPT_COST_MAX = 16;

/**
 * An imported account not yet migrated (SPEC §9.6): it logs in once through `legacy/login` with
 * the password as typed, then upgrades to {@link SUPPORTED_MODE}.
 */
export const LEGACY_MODE = "legacy-bcrypt";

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

/**
 * Decodes `200 {challenge_id, nonce, salt, kdf, mode, expires_at, bcrypt?}` (SPEC §8.4).
 * `bcrypt` must be present exactly for {@link WRAP_MODE}, as `{cost, salt}` with an integer cost
 * in `4..16` (SPEC §6) and a 16-byte salt; anything else is `invalid_response`, before anything
 * is derived. An unknown mode is `unsupported_mode`.
 */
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
  if (mode !== SUPPORTED_MODE && mode !== LEGACY_MODE && mode !== WRAP_MODE && mode !== OPAQUE_MODE) {
    throw new UnsaidClientError("unsupported_mode");
  }
  const hasBcrypt = Object.hasOwn(body, "bcrypt");
  if (hasBcrypt !== (mode === WRAP_MODE)) throw invalid();
  const out = { challengeId, nonce, salt, kdf: JSON.stringify(kdf), mode };
  if (!hasBcrypt) return out;
  const b = body["bcrypt"];
  if (!isObject(b)) throw invalid();
  exactKeys(b, ["cost", "salt"]);
  const cost = b["cost"];
  if (typeof cost !== "number" || !Number.isInteger(cost) || cost < BCRYPT_COST_MIN || cost > BCRYPT_COST_MAX) {
    throw invalid();
  }
  return { ...out, bcrypt: { cost, salt: b64url(b["salt"], 16) } };
}

/** Decodes `200 {response}` of `/opaque/register/start` (SPEC §11, D-063). */
export function decodeOpaqueRegisterStart(body: unknown): { readonly response: string } {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["response"]);
  return { response: b64url(body["response"], OPAQUE_REGISTRATION_RESPONSE_BYTES) };
}

/** An `/opaque/login/start` answer (SPEC §11, D-063). All values public. */
export interface OpaqueLoginStart {
  /** base64url, 16 bytes. */
  readonly challengeId: string;
  /** The `CredentialResponse`, base64url, 320 bytes. */
  readonly response: string;
}

/** Decodes `200 {challenge_id, response, expires_at}` of `/opaque/login/start`. */
export function decodeOpaqueLoginStart(body: unknown): OpaqueLoginStart {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["challenge_id", "response", "expires_at"]);
  const challengeId = b64url(body["challenge_id"], 16);
  const response = b64url(body["response"], OPAQUE_CREDENTIAL_RESPONSE_BYTES);
  const expiresAt = body["expires_at"];
  if (typeof expiresAt !== "string" || !RFC3339_UTC.test(expiresAt)) throw invalid();
  return { challengeId, response };
}

/** An `/opaque/password/change/start` answer (SPEC §9.3, §11, D-064). All values public. */
export interface OpaqueChangeStart extends OpaqueLoginStart {
  /** The new password's `RegistrationResponse`, base64url, 64 bytes. */
  readonly registrationResponse: string;
}

/** Decodes `200 {challenge_id, response, registration_response, expires_at}`. */
export function decodeOpaqueChangeStart(body: unknown): OpaqueChangeStart {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["challenge_id", "response", "registration_response", "expires_at"]);
  const challengeId = b64url(body["challenge_id"], 16);
  const response = b64url(body["response"], OPAQUE_CREDENTIAL_RESPONSE_BYTES);
  const registrationResponse = b64url(body["registration_response"], OPAQUE_REGISTRATION_RESPONSE_BYTES);
  const expiresAt = body["expires_at"];
  if (typeof expiresAt !== "string" || !RFC3339_UTC.test(expiresAt)) throw invalid();
  return { challengeId, response, registrationResponse };
}

/**
 * Decodes `200 {"status":"ok"}` or `200 {"status":"second_factor_required"}` of
 * `/opaque/login/finish`. An OPAQUE record is never offered an upgrade (D-063).
 */
export function decodeOpaqueLoginFinish(body: unknown): LoginResult {
  if (!isObject(body)) throw invalid();
  exactKeys(body, ["status"]);
  const status = body["status"];
  if (status !== "ok" && status !== "second_factor_required") throw invalid();
  return { status };
}

/** The outcome of a successful `login/finish` (SPEC §8.5). */
export type LoginResult = { readonly status: "ok" } | { readonly status: "second_factor_required" };

/** A decoded `login/finish` answer: the result, and the raw `upgrade` offer if one came. */
export interface LoginFinish {
  readonly result: LoginResult;
  /** Undecoded: a bad offer must not fail a login that succeeded ({@link decodeUpgradeOffer}). */
  readonly upgrade: unknown;
}

/**
 * Decodes `200 {"status":"ok", upgrade?}` or `200 {"status":"second_factor_required"}`.
 * The `upgrade` value is returned as is, for {@link decodeUpgradeOffer} (SPEC §9.5).
 */
export function decodeLoginFinish(body: unknown): LoginFinish {
  if (!isObject(body)) throw invalid();
  const status = body["status"];
  if (status === "ok") {
    exactKeys(body, ["status"], ["upgrade"]);
    return { result: { status: "ok" }, upgrade: body["upgrade"] };
  }
  if (status === "second_factor_required") {
    exactKeys(body, ["status"]);
    return { result: { status: "second_factor_required" }, upgrade: undefined };
  }
  throw invalid();
}

/** An `upgrade` offer (SPEC §9.5, OQ-17). All values public. */
export interface UpgradeOffer {
  /** The new record's KDF parameters as JSON; checked against the window before deriving. */
  readonly kdf: string;
  /** base64url, 16 bytes. */
  readonly challengeId: string;
  /** base64url, 32 bytes. */
  readonly nonce: string;
}

/**
 * Decodes the `upgrade` object of a `login/finish` answer: exactly
 * `{kdf, mode, challenge_id, nonce, expires_at}`, with `mode` `schnorr-v1`. Throws
 * `invalid_response` otherwise (`unsupported_mode` for another mode).
 */
export function decodeUpgradeOffer(v: unknown): UpgradeOffer {
  if (!isObject(v)) throw invalid();
  exactKeys(v, ["kdf", "mode", "challenge_id", "nonce", "expires_at"]);
  const kdf = v["kdf"];
  if (!isObject(kdf)) throw invalid();
  const challengeId = b64url(v["challenge_id"], 16);
  const nonce = b64url(v["nonce"], 32);
  const expiresAt = v["expires_at"];
  if (typeof expiresAt !== "string" || !RFC3339_UTC.test(expiresAt)) throw invalid();
  if (v["mode"] !== SUPPORTED_MODE) throw new UnsaidClientError("unsupported_mode");
  return { kdf: JSON.stringify(kdf), challengeId, nonce };
}

/**
 * Decodes `200 {"status":"ok", upgrade}` or `200 {"status":"second_factor_required", upgrade}`
 * of `legacy/login` (SPEC §9.6 step 3; the token comes with a second factor too, D-058). The
 * `upgrade` value is returned as is, for {@link decodeLegacyUpgradeOffer}: a bad or missing
 * offer must not fail a login that succeeded.
 */
export function decodeLegacyLogin(body: unknown): LoginFinish {
  if (!isObject(body)) throw invalid();
  const status = body["status"];
  if (status !== "ok" && status !== "second_factor_required") throw invalid();
  exactKeys(body, ["status"], ["upgrade"]);
  return { result: { status }, upgrade: body["upgrade"] };
}

/** A token-authorized `upgrade` offer (SPEC §9.6 step 3). */
export interface LegacyUpgradeOffer {
  /** The new record's KDF parameters as JSON; checked against the window before deriving. */
  readonly kdf: string;
  /** The single-use upgrade token, base64url, 32 bytes. A secret: sent only to `upgrade`. */
  readonly upgradeToken: string;
}

/**
 * Decodes the `upgrade` object of a `legacy/login` answer: exactly
 * `{kdf, upgrade_token, expires_at, mode}`, with `mode` `schnorr-v1`. Throws `invalid_response`
 * otherwise (`unsupported_mode` for another mode).
 */
export function decodeLegacyUpgradeOffer(v: unknown): LegacyUpgradeOffer {
  if (!isObject(v)) throw invalid();
  exactKeys(v, ["kdf", "upgrade_token", "expires_at", "mode"]);
  const kdf = v["kdf"];
  if (!isObject(kdf)) throw invalid();
  const upgradeToken = b64url(v["upgrade_token"], 32);
  const expiresAt = v["expires_at"];
  if (typeof expiresAt !== "string" || !RFC3339_UTC.test(expiresAt)) throw invalid();
  if (v["mode"] !== SUPPORTED_MODE) throw new UnsaidClientError("unsupported_mode");
  return { kdf: JSON.stringify(kdf), upgradeToken };
}

/** Decodes `200 {"status":"ok"}` of `upgrade`. */
export function decodeUpgrade(body: unknown): { readonly status: "ok" } {
  return decodeChangePassword(body);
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
