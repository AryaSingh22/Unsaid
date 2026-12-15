// Storage interfaces of the Unsaid router (SPEC §9.1, §9.3, §9.4, §10.4, §10.5, §10.7). `mongoStores` implements
// them on MongoDB; any other backend must keep the same atomicity, noted per method.

/**
 * A stored user record (SPEC §7), exactly as `decodeUserRecord` accepts it. A `schnorr-v1`
 * record has `salt`, `kdf` and `public_key`; an imported `legacy-bcrypt` record has
 * `legacy_hash` (the bcrypt modular-crypt string) and none of the three (SPEC §9.6, D-054); an
 * `opaque-v1` record has `opaque_record` and none of the others (SPEC §11, D-063).
 */
export interface UserRecordDoc {
  record_version: number;
  mode: string;
  username: string;
  user_id: string;
  salt?: string;
  kdf?: Record<string, unknown>;
  public_key?: string;
  legacy_hash?: string;
  /** `schnorr-bcrypt-wrap-v1` only: the old hash's public parameters and the wrap time (D-055). */
  bcrypt?: Record<string, unknown>;
  /** `opaque-v1` only: opaque-ke's `ServerRegistration`, base64url (192 bytes, D-063). */
  opaque_record?: string;
  email: string;
  status: string;
  record_rev: number;
  created_at: string;
  updated_at: string;
}

/** The verification state stored with a new `pending_verification` record (SPEC §9.1, D-028). */
export interface PendingVerification {
  /** base64url SHA-256 of the emailed 32-byte token. The token itself is never stored. */
  tokenHash: string;
  /** RFC 3339: `created_at` + 24 h. The record and its token are dead from this instant on. */
  expiresAt: string;
}

/**
 * A Schnorr record's credentials: the `new` payload of a password change, reset or upgrade
 * (SPEC §9.3–9.6), as validated by WASM `newRecord`. Swapped in, the record is `schnorr-v1`.
 */
export interface SchnorrCredentials {
  salt: string;
  kdf: Record<string, unknown>;
  public_key: string;
}

/**
 * An OPAQUE record's credentials (SPEC §11, D-064): the validated `upload` of an OPAQUE password
 * change or reset, as WASM `newRecord` returns it (base64url, 192 bytes). Swapped in, the record
 * is `opaque-v1`.
 */
export interface OpaqueCredentials {
  opaque_record: string;
}

/**
 * What a swap or reset writes (D-064): Schnorr credentials, or OPAQUE credentials (told apart by
 * `opaque_record`). Implementations must set the matching `mode` and remove every field of the
 * other kind, so the record carries exactly one credential kind (D-063 (2)).
 */
export type NewCredentials = SchnorrCredentials | OpaqueCredentials;

/** Whether `next` is OPAQUE credentials. */
export function isOpaqueCredentials(next: NewCredentials): next is OpaqueCredentials {
  return Object.hasOwn(next, "opaque_record");
}

/** An upgrade token as stored (SPEC §9.6 step 3). */
export interface UpgradeToken {
  /** base64url SHA-256 of the 32-byte token. The token itself is never stored. */
  tokenHash: string;
  /** RFC 3339: legacy login time + 15 min (`upgradeTokenTtlSecs()`). Dead from this instant on. */
  expiresAt: string;
}

/** What `registerPending` did (D-050). It picks the mail; it never changes the response. */
export type RegisterOutcome = "created" | "email_taken" | "username_taken";

/** A reset token as stored (SPEC §9.4, D-052). */
export interface ResetToken {
  /** base64url SHA-256 of the emailed 32-byte token. The token itself is never stored. */
  tokenHash: string;
  /** RFC 3339: request time + 15 min (`resetTtlSecs()`). The token is dead from this instant on. */
  expiresAt: string;
}

/** What `issueReset` did (D-052). It decides whether a mail is queued; never the response. */
export type ResetIssue =
  | { kind: "issued"; username: string; userId: string }
  | { kind: "capped" }
  | { kind: "unknown" };

/**
 * User records, keyed by normalized username, with a unique normalized email (SPEC §7, §9.1).
 *
 * Every write that changes a record's credentials or status (`activate`, `lock`, the swaps)
 * increments `record_rev` in the same atomic step, and is durable before it resolves: the router
 * binds each new session to the revision it verified and re-reads it after creating the session
 * (R3 I1, D-056), so a swap followed by `revokeAllForUser` ends every session verified before it.
 * `setUpgradeToken` does not change credentials and leaves `record_rev` alone.
 */
export interface UserStore {
  /** The record of `username`, or `null`. The router decodes it strictly before use. */
  findByUsername(username: string): Promise<UserRecordDoc | null>;
  /** The record whose `user_id` is `userId` (a session's user), or `null`. */
  findByUserId(userId: string): Promise<UserRecordDoc | null>;
  /**
   * Registers the `pending_verification` `record` with `pending`, following SPEC §9.1 and the
   * rules of `unsaid-server`'s `UserStore::register_pending` (D-050). "Now" is
   * `record.created_at`; a pending record whose deadline is at or before it counts as absent.
   * In order:
   * 1. a present record with `record.email` that is not pending → `"email_taken"`;
   * 2. a present record with `record.username` that is not pending, or is pending with another
   *    email → `"username_taken"`;
   * 3. otherwise remove the records holding the username or the email (pending or expired),
   *    store `record` → `"created"`. A replaced record's token dies with it.
   *
   * Equal work (SPEC §10.3, R2 I1): the same kind and number of store operations on every
   * path, and every path writes (same durability wait). Taken paths leave the record unchanged.
   */
  registerPending(record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome>;
  /** Match registration work when mail is capped, without changing credentials or pending links. */
  noteSuppressedRegistration?(record: UserRecordDoc): Promise<void>;
  /**
   * Email verification (SPEC §9.1), one atomic step: the `pending_verification` record holding
   * `tokenHash`, if its deadline is after `now` (RFC 3339), becomes `active`, `record_rev` + 1,
   * `updated_at` = `now`, and loses its verification state (single use). Resolves its
   * `user_id`, or `null` (and changes nothing) for an unknown, used, replaced or expired token.
   */
  activate(tokenHash: string, now: string): Promise<string | null>;
  /**
   * Locks `username` after too many failures (SPEC §10.4, D-041): an `active` record becomes
   * `locked`, `record_rev` + 1, `updated_at` = `now`. One keyed update; a missing, pending or
   * already-locked record is unchanged.
   */
  lock(username: string, now: string): Promise<void>;
  /**
   * The password-change and upgrade swap (SPEC §9.3, §9.5, M5), one atomic compare-and-swap: if
   * the record of `userId` is `active` and its `record_rev` is still `expectedRev` (read when the
   * proof was verified), set `salt`, `kdf`, `public_key` from `next`, `mode = "schnorr-v1"`,
   * `record_version = 1`, `record_rev` + 1, `updated_at = now` (RFC 3339), delete `bcrypt` (a
   * wrapped record's parameters, SPEC §9.6), any legacy (`legacy_hash`) or OPAQUE data and any
   * upgrade token (R3 M2), and resolve `true`; otherwise change nothing and resolve `false` (the
   * router answers `409 conflict`). For OPAQUE credentials (`/opaque/password/change`, D-064) the
   * same, except that it sets `opaque_record`, `mode = "opaque-v1"` and deletes `salt`, `kdf` and
   * `public_key` instead.
   */
  swapCredentials(userId: string, expectedRev: number, next: NewCredentials, now: string): Promise<boolean>;
  /**
   * `password/reset/request` (SPEC §9.4, §10.3, §10.4), with the rules of `unsaid-server`'s
   * `UserStore::issue_reset` (D-052). "Now" is `now` (RFC 3339); a pending record past its
   * deadline counts as absent. Keeps one reset entry per `email` (account or not): opens a new
   * mail window (one hour, `resetMailWindowSecs()`) if none is open and drops dead tokens; then,
   * if a present record of any status has `email` and fewer than `resetMailsPerWindow()` (3)
   * tokens were issued in the window, stores `token` for its `user_id` and resolves `issued`;
   * otherwise `capped` or `unknown`, with no usable token stored.
   *
   * Equal work (SPEC §10.3): one record read and one write of the address's entry on every
   * path (a request that issues nothing may store its token *dead*, bound to no account).
   */
  issueReset(email: string, token: ResetToken, now: string): Promise<ResetIssue>;
  /**
   * The unlock step of `login/finish` (SPEC §10.2, §10.4, D-093), with the rules of
   * `unsaid-server`'s `UserStore::issue_unlock`: one call on **every** counted 401, so the cases
   * cannot be told apart by store work. One write of the reset entry `key` with `issueReset`'s
   * window, cap and dead-token rules and no record read (the router already read it): if
   * `userId` is non-null (the proof was correct for that `locked` account) and fewer than
   * `resetMailsPerWindow()` tokens were issued in the window, store `token` for `userId` and
   * resolve `true` (queue the unlock mail); otherwise store it dead and resolve `false`.
   *
   * `key` is the record's address (so the unlock mail shares the address's reset cap), or, for
   * a username without a record, `unknown/<logUserRef>`, which contains no `@` and so is never
   * an address.
   */
  issueUnlock(key: string, userId: string | null, token: ResetToken, now: string): Promise<boolean>;
  /**
   * One atomic step (SPEC §9.4): if a token with `tokenHash` is live at `now` (RFC 3339) and
   * bound to an account, removes it **and every other token of its address**, and resolves the
   * `user_id` it was issued for; otherwise changes nothing and resolves `null`.
   */
  consumeReset(tokenHash: string, now: string): Promise<string | null>;
  /**
   * `opaque/password/reset/start` (SPEC §9.4, §11, R4 C1, D-066): the `user_id` a token with
   * `tokenHash` was issued for, if it is live at `now` (RFC 3339) and bound to an account, as
   * `consumeReset` would match it; otherwise `null`. **Changes nothing**: the token stays usable
   * for `reset/complete`. One indexed read.
   */
  findResetUser(tokenHash: string, now: string): Promise<string | null>;
  /**
   * The reset replacement (SPEC §9.4), one atomic compare-and-swap: if the record of `userId`
   * is not a pending record past its deadline at `now` and its `record_rev` is still
   * `expectedRev`, set `salt`, `kdf`, `public_key` from `next`, `mode = "schnorr-v1"`,
   * `record_version = 1`, **`status = "active"`** (from any status), `record_rev` + 1,
   * `updated_at = now`, drop its verification state, any legacy (`bcrypt`, `legacy_hash`) or
   * OPAQUE data and any upgrade token, and resolve `true`; otherwise change nothing and resolve
   * `false` (`409`). For OPAQUE credentials (`/opaque/password/reset/complete`, D-064) the same,
   * except that it sets `opaque_record`, `mode = "opaque-v1"` and deletes `salt`, `kdf` and
   * `public_key` instead.
   */
  resetCredentials(userId: string, expectedRev: number, next: NewCredentials, now: string): Promise<boolean>;
  /**
   * After a successful `legacy/login` (SPEC §9.6 step 3), one atomic step: if the record of
   * `userId` is `legacy-bcrypt` and `active`, store `token` on it (replacing any earlier one, so
   * at most one is live) and resolve `true`; otherwise change nothing and resolve `false` (the
   * record changed since the password check: `409`). `now` is RFC 3339.
   */
  setUpgradeToken(userId: string, token: UpgradeToken, now: string): Promise<boolean>;
  /**
   * The token-authorized upgrade (SPEC §9.6 step 4, D-024), **one atomic single-document
   * update**: if the record of `userId` is `legacy-bcrypt`, `active`, and holds an upgrade token
   * with `tokenHash` live at `now` (RFC 3339), set `salt`, `kdf`, `public_key` from `next`,
   * `mode = "schnorr-v1"`, `record_version = 1`, `record_rev` + 1, `updated_at = now`, **delete
   * `legacy_hash`** and the token (single use), and resolve `true`; otherwise change nothing and
   * resolve `false` (the uniform `401`).
   */
  upgradeLegacy(userId: string, tokenHash: string, next: SchnorrCredentials, now: string): Promise<boolean>;
}

/**
 * What a challenge is for: the Schnorr transcript purposes (SPEC §8.1), or an OPAQUE login
 * (`opaque-login`, SPEC §11, D-063) or password change (`opaque-change`, D-064), which have no
 * transcript.
 */
export type ChallengePurpose = "login" | "change-password" | "upgrade" | "opaque-login" | "opaque-change";

/** A stored challenge (SPEC §8.4). */
export interface StoredChallengeDoc {
  /** base64url, 16 bytes. */
  id: string;
  /** base64url, 32 bytes. */
  nonce: string;
  /** The normalized username it was issued for. */
  username: string;
  purpose: ChallengePurpose;
  /** Unix seconds; valid while `now < expiresAt`. */
  expiresAt: number;
  /**
   * `opaque-login` and `opaque-change` only (D-063, D-064): the server's OPAQUE login state and
   * the `record_rev` read at `opaque/login/start` or `opaque/password/change/start` (`null` for an
   * unknown username). The state is **sealed** in WASM (base64url of `nonce || ciphertext || tag`,
   * XChaCha20-Poly1305 under a key derived from `server_secret`, bound to this challenge's `id`,
   * `purpose`, `username` and `recordRev`; R4 I1, D-067): reading the store does not reveal the
   * expected client MAC inside, and a state moved to another challenge or edited does not open.
   * Store all four fields exactly as given. Still never log it.
   */
  opaque?: { state: string; recordRev: number | null };
}

/** Challenges (SPEC §10.7). */
export interface ChallengeStore {
  /** Stores a fresh challenge. Rejects if the id exists. */
  put(challenge: StoredChallengeDoc): Promise<void>;
  /** Removes and returns the challenge in **one atomic step** (delete-on-read). */
  consume(id: string): Promise<StoredChallengeDoc | null>;
}

/** A new session row (SPEC §10.5). Times are unix milliseconds. */
export interface NewSession {
  /** base64url SHA-256 of the 32-byte token. The token itself is never stored. */
  tokenHash: string;
  userId: string;
  createdAt: number;
  absoluteExpiresAt: number;
  idleExpiresAt: number;
}

/** Sessions, keyed by token hash (SPEC §10.5). */
export interface SessionStore {
  create(session: NewSession): Promise<void>;
  /**
   * If the session exists and neither deadline has passed at `now`, atomically extends its
   * idle deadline to `min(now + idleMs, absolute)` and resolves its user id; otherwise `null`.
   */
  touch(tokenHash: string, now: number, idleMs: number): Promise<string | null>;
  /** Deletes one session. */
  revoke(tokenHash: string): Promise<void>;
  /** Deletes every session of `userId`; resolves how many. */
  revokeAllForUser(userId: string): Promise<number>;
}

/**
 * Endpoints with a per-IP token bucket (D-041, SPEC §10.4). `opaque/register/finish` shares
 * `register`; `opaque/register/start` (an OPRF evaluation) has its own (D-063), and so have
 * `opaque/password/reset/start` (R4 C1, D-066) and `opaque/login/start` (R4 M2, D-069: an OPAQUE
 * login also passes `login/start`, so a shared bucket halved OPAQUE logins per address).
 */
export type IpEndpoint =
  | "register"
  | "login_start"
  | "reset_request"
  | "legacy_login"
  | "opaque_register_start"
  | "opaque_reset_start"
  | "opaque_login_start";

/** Per-IP bucket size: `capacity` requests per `periodSecs` (SPEC §10.4). */
export interface IpRate {
  capacity: number;
  periodSecs: number;
}

/** `beginAttempt`'s decision (D-041). */
export type Attempt =
  | { kind: "verify"; lockIfRejected: boolean }
  | { kind: "limited"; retryAfterSecs: number };

/** `takeIpToken`'s decision. */
export type Admission = { kind: "proceed" } | { kind: "limited"; retryAfterSecs: number };

/** Rate limits and lockout (SPEC §10.4) with the contract of `unsaid-server`'s `RateLimiter`. */
export interface RateLimitStore {
  /**
   * One atomic step per proof verification of `username`: during backoff, `limited` and no
   * change; otherwise count the attempt as a failure **before** verifying, stamp it `now`
   * (unix seconds) and say whether a rejection must lock the record. A counter whose last counted
   * attempt is 30 days (`accountCounterTtlSecs()`) or more before `now` starts from zero, and the
   * store may delete it from then on (D-048).
   */
  beginAttempt(username: string, now: number): Promise<Attempt>;
  /** Clears the counter after a success. */
  recordSuccess(username: string): Promise<void>;
  /** Called by every `register` with the same store work; clears only when `created`. */
  recordRegistration(username: string, created: boolean): Promise<void>;
  /**
   * The per-recipient registration mail cap (SPEC §10.4, R3 I4, D-059), with the rules of
   * `unsaid-server`'s `RateLimiter::take_registration_mail`. Called once by every `register`, on
   * every path, with the same store work (one upsert of `email`'s entry): opens a new window of
   * one hour (`registrationMailWindowSecs()`) if none is open at `now` (unix seconds); then, if
   * fewer than `registrationMailsPerWindow()` (3) mails were allowed in it, counts one and
   * resolves `true` (queue the mail), otherwise `false` (queue nothing; the answer stays `202`).
   */
  takeRegistrationMail(email: string, now: number): Promise<boolean>;
  /** Takes one token from the (`endpoint`, `ipKey`) bucket, refilled up to `now` (seconds). */
  takeIpToken(endpoint: IpEndpoint, ipKey: string, now: number, rate: IpRate): Promise<Admission>;
}

/** Everything the router stores. */
export interface UnsaidStores {
  users: UserStore;
  challenges: ChallengeStore;
  sessions: SessionStore;
  limits: RateLimitStore;
}
