/**
 * Every failure of `@unsaid/client` is an {@link UnsaidClientError} with a stable `code`.
 *
 * Errors are data-free: no message, code or field ever contains a password, a key, a
 * username or a server response body (CLAUDE.md rule 3).
 */

/**
 * The stable error codes.
 *
 * - Server answers (SPEC §8.5): `invalid_request` (400), `invalid_credentials` (401, every
 *   authentication failure, `changePassword` without a live session, and an invalid, used or
 *   expired reset link), `forbidden_origin` (403), `conflict` (409: the record changed during
 *   `changePassword` or `completeReset`; start again),
 *   `rate_limited` (429,
 *   see `retryAfter`), `server_error` (5xx).
 * - Transport: `network_error` (the request did not complete), `invalid_response` (the server
 *   answered something that does not decode strictly), `unsupported_mode` (a record mode this
 *   client version cannot log in to).
 * - Input, from RFC 8265 normalization (SPEC §5, §7.1); `field` says which input (`username`,
 *   `password`, or `newPassword` in `changePassword` and `completeReset`): `empty_string`,
 *   `disallowed_code_point`, `invalid_string`, `too_long`; and
 *   `invalid_email` (`field: "email"`), the server's email rule checked before `register` or
 *   `requestReset` sends anything (SPEC §7, R2 M7).
 * - Password policy proof (SPEC §12.3, D-083), from `register` with a proof (`field:
 *   "password"`): `password_too_short` (fewer characters than the policy's minimum),
 *   `password_blocklisted` (the password is on the blocklist); `policy_unavailable` (the circuit
 *   or the blocklist tree could not be loaded, or the tree does not match the configured root).
 * - Client-side password checks (SPEC §12.1–12.2, D-084), from `register`, `changePassword` and
 *   `completeReset` with the `passwordCheck` option (`field: "password"`, or
 *   `"newPassword"`): `password_too_short`; `password_breached` (Have I Been Pwned lists the
 *   password; only with `passwordCheck.breached`). `passwordGuidance()` words them for users.
 * - KDF (SPEC §6): `kdf_params_out_of_window` (the server asked for parameters outside the
 *   accepted window; nothing was derived or sent), `kdf_failed` (e.g. out of memory).
 * - `changePassword` without a username and no earlier successful `login` on this client, or
 *   `completeReset` without a string `token` and `username`: `invalid_config`.
 * - Environment: `worker_error` (the Web Worker could not start or crashed),
 *   `invalid_config` (bad {@link UnsaidClientOptions}), `internal_error` (a bug).
 */
export type UnsaidErrorCode =
  | "invalid_request"
  | "invalid_credentials"
  | "forbidden_origin"
  | "conflict"
  | "rate_limited"
  | "server_error"
  | "network_error"
  | "invalid_response"
  | "unsupported_mode"
  | "empty_string"
  | "disallowed_code_point"
  | "invalid_string"
  | "too_long"
  | "invalid_email"
  | "password_too_short"
  | "password_blocklisted"
  | "password_breached"
  | "policy_unavailable"
  | "kdf_params_out_of_window"
  | "kdf_failed"
  | "worker_error"
  | "invalid_config"
  | "internal_error";

/** The input a normalization error refers to. */
export type UnsaidErrorField = "username" | "password" | "newPassword" | "email";

/** Optional details of an {@link UnsaidClientError}. */
export interface UnsaidClientErrorDetails {
  /** The input that failed normalization. */
  readonly field?: UnsaidErrorField;
  /** The HTTP status, for errors the server answered. */
  readonly status?: number;
  /** Seconds to wait, from `Retry-After`, for `rate_limited`. */
  readonly retryAfter?: number;
}

/** The error every `@unsaid/client` function rejects with. `message` equals `code`. */
export class UnsaidClientError extends Error {
  /** The stable code. */
  readonly code: UnsaidErrorCode;
  /** The input that failed normalization, if any. */
  readonly field: UnsaidErrorField | undefined;
  /** The HTTP status, for errors the server answered. */
  readonly status: number | undefined;
  /** Seconds to wait before retrying, for `rate_limited` when the server sent `Retry-After`. */
  readonly retryAfter: number | undefined;

  /** Builds an error with `code` as its message. */
  constructor(code: UnsaidErrorCode, details: UnsaidClientErrorDetails = {}) {
    super(code);
    this.name = "UnsaidClientError";
    this.code = code;
    this.field = details.field;
    this.status = details.status;
    this.retryAfter = details.retryAfter;
  }
}

/** Whether `value` is an {@link UnsaidClientError}. */
export function isUnsaidClientError(value: unknown): value is UnsaidClientError {
  return value instanceof UnsaidClientError;
}

const CODES: ReadonlySet<string> = new Set<UnsaidErrorCode>([
  "invalid_request",
  "invalid_credentials",
  "forbidden_origin",
  "conflict",
  "rate_limited",
  "server_error",
  "network_error",
  "invalid_response",
  "unsupported_mode",
  "empty_string",
  "disallowed_code_point",
  "invalid_string",
  "too_long",
  "invalid_email",
  "password_too_short",
  "password_blocklisted",
  "password_breached",
  "policy_unavailable",
  "kdf_params_out_of_window",
  "kdf_failed",
  "worker_error",
  "invalid_config",
  "internal_error",
]);

/** Narrows a code that crossed the worker boundary; anything unknown is `internal_error`. */
export function toErrorCode(code: string): UnsaidErrorCode {
  return CODES.has(code) ? (code as UnsaidErrorCode) : "internal_error";
}
