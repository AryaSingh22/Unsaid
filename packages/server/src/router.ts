// `unsaidRouter()` and `requireSession()` (SPEC §8.4, §8.5, §9.1, §9.3–9.5, §10.1, §10.3–10.7,
// §15.2).
//
// Protocol work happens in WASM (`unsaid-wasm`'s stateless server helpers, D-042), storage here.
// This is the deployed server; `unsaid-server`'s Rust `Server` is the reference model (fuzzing,
// timing baseline) and follows the same order.
//
// Check order — the single normative description (R2 M6; D-040 (6), D-042 and the WASM module
// docs point here):
// - Every POST: Origin in `allowedOrigins` (403) → Content-Type exactly `application/json` (400)
//   → body ≤ 64 KiB (400). After a WASM trap, every request is a 500 (D-049).
// - `register`: per-IP bucket (429) → strict decode, normalization, KDF window (400) → with
//   `policy.requireProof`, the policy proof: present and valid for the server's `min_len`,
//   blocklist root and the `reg_binding` of this body (400 otherwise; SPEC §9.1, §12.3, D-083;
//   the result depends on the request only, never on an account) → a fresh
//   verification token on every path → reserve a registration mail slot (3 per hour per
//   recipient). With a slot, registerPending may create or replace a record and queue a
//   mail. Otherwise match the store work without replacing any pending record (D-104).
//   Reset counters only if created. The same 202 check_email, headers and log on all paths.
// - `verify`: strict decode (400) → the token, strictly decoded and hashed in WASM (a bad token
//   is 401) → one atomic `activate` (401 for an unknown, used, replaced or expired token) → 200
//   `ok`, no session (SPEC §9.1).
// - `login/start`: per-IP bucket (429) → strict decode (400) → one record parse in WASM on both
//   paths, the record's or the fake template's parameters (D-046) → store the challenge → 200
//   (with `bcrypt: {cost, salt}` for a `schnorr-bcrypt-wrap-v1` record, SPEC §9.6).
// - `login/finish`: strict decode (400; a malformed challenge id is 401) → consume the challenge
//   atomically (401) → expiry, username and purpose (401) → count the attempt before verifying
//   (429 during backoff, D-041) → load the record → client binding, strict `R`/`s`, equal-work
//   verification (401; a wrapped record past `wrap.maxAgeDays` fails like an inactive one, here
//   and on `password/change` and `upgrade`, SPEC §9.6) → on **every** counted 401, the unlock
//   step: a fresh reset token and one `issueUnlock` upsert (the record's address entry, or
//   `unknown/<user_ref>` without a record), which issues only when the proof was correct for a
//   `locked` Schnorr record and the address is under the reset cap (3 per hour, shared with
//   `password/reset/request`), and then queues the `unlock_account` mail (SPEC §10.2, D-093;
//   the answer, headers and log line never change) → on a counted 401 at the threshold, lock
//   the record → on success, clear
//   the counter, ask `onPrimaryAuthSuccess` → if `done` and the verified record is older than
//   the defaults (`upgradeParams`, SPEC §9.5), store an `upgrade` challenge for its username →
//   replace any session → 200 `ok`, with `upgrade: {kdf, mode, challenge_id, nonce, expires_at}`
//   when offered (never with `second_factor_required`: `/upgrade` needs the session).
// - `password/change/start`: strict decode, exactly `{}` (400) → live session (401) → the
//   session user's record (401 if none) → its parameters → store a `change-password` challenge
//   for its username → 200 in the `login/start` shape. No per-IP bucket (a session is required);
//   challenges keep coming during backoff (SPEC §10.4).
// - `password/change`: strict decode with `new` validated first, KDF window included (400,
//   nothing consumed; a malformed challenge id is 401) → live session (401) → the session user's
//   record (401 if none) → consume the challenge atomically (401) → expiry, the session user's
//   username and purpose `change-password` (401) → count the attempt (429 during backoff) →
//   re-read the record by user id → client binding, strict `R`/`s`, equal-work verification with
//   the new record as `ACTION` (401) → on a counted 401 at the threshold, lock → clear the
//   counter → compare-and-swap on the `record_rev` just verified (409 if lost) → revoke every
//   session of the user, then a new session for this browser → 200 + new cookie (SPEC §9.3).
// - `upgrade`: strict decode with `new` validated first, the KDF window and every cost at least
//   the default included, and exactly one of the proof form and the token form (400, nothing
//   consumed; a malformed challenge id or token is 401) → live session (401). Proof form: the
//   session user's record (401 if none) → consume the challenge atomically (401) → expiry, the
//   session user's username and purpose `upgrade` (401) → count the attempt (429 during backoff)
//   → re-read the record by user id → client binding, strict `R`/`s`, equal-work verification of
//   the *old* key with the new record as `ACTION` (401) → on a counted 401 at the threshold, lock
//   → clear the counter → compare-and-swap on the `record_rev` just verified (409 if lost; a
//   wrapped record's `bcrypt` is deleted in the same update) → 200 `ok`; sessions are kept
//   (SPEC §9.5, D-053). Token form (SPEC §9.6 step 4; only with `legacy.enabled`, otherwise
//   the uniform 401, R3 I5, D-060): the token hashed in
//   WASM → one atomic `upgradeLegacy` on the session user's record: the live token matches, the
//   record becomes `schnorr-v1`, `legacy_hash` and the token are deleted, all in one update (401
//   otherwise; not a proof verification, so not counted) → 200 `ok`; sessions are kept.
// - `legacy/login` (SPEC §9.6 lazy path, D-024, D-054; mounted only with `legacy.enabled`,
//   otherwise 404, R3 I5, D-060): per-IP bucket (429) → a process-wide slot for the bcrypt check
//   (at most 2 in flight; over that the uniform 429 with `Retry-After: 1`, the same for every
//   username; released right after the check) → strict decode,
//   username normalization (400; the password goes into WASM and the body bytes are wiped) →
//   count the attempt (429 during backoff, exactly as `login/finish`) → load the record → one
//   bcrypt with equal work: the record's `legacy_hash`, or a dummy hash of `legacy.dummyCost` for
//   unknown and non-legacy users (401; inactive records fail too) → on a counted 401 at the
//   threshold, lock → clear the counter, ask `onPrimaryAuthSuccess` → store an upgrade token's
//   hash on the record (15 min; 409 if the record is no longer legacy and active) → if the hook
//   asked for a second factor: 200 `second_factor_required` with the same `upgrade` object and
//   no cookie (R3 I3, D-058: the token form of `/upgrade` needs the token user's session, which
//   exists only once the second factor is done) → otherwise replace any session → 200 `ok` with
//   `upgrade: {kdf, upgrade_token, expires_at, mode}`.
// - `opaque/register/start` (SPEC §11, D-063; mounted only with `opaqueServerSetup`, as are the
//   other OPAQUE routes, otherwise 404): per-IP bucket `opaque_register_start` (429) → strict
//   decode, normalization, the `RegistrationRequest`'s base64url (400) → read the username's
//   record (one read on every path) → one record parse in WASM; the OPRF evaluation runs under the
//   account's own key only for a free name or a `pending_verification` record, and under a stable
//   per-name fake key for any other record, so this uncounted route is no oracle for a login key
//   (R4 C1, D-066); the same work on every path (a bad `RegistrationRequest` is 400) → 200
//   `{response}`. Nothing is stored.
// - `opaque/register/finish`: per-IP bucket `register` (429) → strict decode, normalization, the
//   `RegistrationUpload` (400) → then exactly `register`'s path from the fresh verification token
//   on, with an `opaque-v1` record (`opaque_record`) → 202 `check_email`.
// - `opaque/login/start`: per-IP bucket `opaque_login_start` (429; its own, R4 M2, D-069) → strict decode, normalization, the
//   `CredentialRequest`'s encoding (400) → **count the attempt here** (429 during backoff; the
//   start that reaches the lock threshold locks the record first), because an OPAQUE client
//   checks the password itself and a guesser never needs `finish` (D-063) → load the record →
//   one record parse in WASM on both paths; only an active `opaque-v1` record is used, every
//   other case gets opaque-ke's dummy record (same shape) → store an `opaque-login` challenge
//   under the id WASM made, holding the login state **sealed** in WASM to that id, the purpose,
//   the username and the `record_rev` read (XChaCha20-Poly1305, key from `server_secret`; R4 I1,
//   D-067), and that `record_rev` → 200 `{challenge_id, response, expires_at}`.
// - `opaque/login/finish`: strict decode (400; a malformed challenge id is 401) → consume the
//   challenge atomically (401; one that is not `opaque-login` is 401) → expiry, username,
//   purpose, the sealed state opened under this challenge (401 if it does not open), the
//   client's MAC against it, an active `opaque-v1` record (401; not counted again) → the record's `record_rev` still the one read at start (401) → clear the
//   counter, ask `onPrimaryAuthSuccess` (as `login/finish`; never an upgrade offer) → replace any
//   session → 200 `ok`.
// - `opaque/password/change/start` (SPEC §9.3, §11, D-064): strict decode, both messages'
//   base64url (400) → live session (401) → the session user's record (401 if none) → **count the
//   attempt** exactly as `opaque/login/start` (429 during backoff; at the threshold lock first)
//   → re-read the record by user id → one record parse in WASM; only an active `opaque-v1`
//   record is used, every other case gets the dummy (same shape) → the OPRF evaluation of the
//   new password's `registration_request` (a message that does not decode is 400) → store an
//   `opaque-change` challenge for the session user under the id WASM made, with the sealed login
//   state and the `record_rev` read (as `opaque/login/start`) → 200 `{challenge_id, response, registration_response, expires_at}`.
// - `opaque/password/change`: strict decode with the new `upload` checked by opaque-ke first
//   (400, nothing consumed; a malformed challenge id is 401) → live session (401) → the session
//   user's record (401 if none) → consume the challenge atomically (401; one without OPAQUE state
//   is 401) → expiry, the session user's username, purpose `opaque-change`, the client's MAC, an
//   active `opaque-v1` record (401; not counted again) → the record's `record_rev` still the one
//   read at start (401) → clear the counter → compare-and-swap to the new `opaque_record` on that
//   revision (409 if lost) → revoke every session of the user, then a new session for this
//   browser → 200 + new cookie (as `password/change`).
// - `opaque/password/reset/start` (SPEC §9.4, §11, R4 C1, D-066): per-IP bucket
//   `opaque_reset_start` (429) → strict decode, the `RegistrationRequest`'s base64url (400) → the
//   token, strictly decoded and hashed in WASM (401) → `findResetUser`: the token live and bound to
//   an account, **not consumed** (401 otherwise) → that account's record by user id (401 if gone)
//   → the OPRF evaluation under **its** username's key (never a username from the body; a bad
//   `RegistrationRequest` is 400) → 200 `{response}`. Nothing is stored, nothing counted: the
//   token is the authorization, as at `reset/complete`.
// - `opaque/password/reset/complete` (SPEC §9.4, D-064): strict decode with the `upload` checked
//   first (400, token not consumed) → the token, strictly decoded and hashed in WASM (401) → then
//   exactly `password/reset/complete`'s path, writing an `opaque-v1` record → 200 `ok`, no
//   session. The client makes the `upload` with `opaque/password/reset/start` (R4 C1).
//   Schnorr endpoints that consume an `opaque-login` or `opaque-change` challenge answer the
//   uniform 401; `opaque/login/finish` and `opaque/password/change` refuse each other's (purpose).
// - `password/reset/request`: per-IP bucket (429) → strict decode, email normalization (400) → a
//   fresh reset token on every path → one `issueReset` (one record read and one upsert of the
//   address's reset entry on every path; 3 mails per address per hour; D-052) → queue the reset
//   mail only if a token was issued → 202 `check_email`. Whether the address has an account
//   never changes the answer, its headers or the log line.
// - `password/reset/complete`: strict decode with `new` validated first, KDF window included
//   (400, token not consumed) → the token, strictly decoded and hashed in WASM (a bad token is
//   401) → reject a Schnorr reset of an OPAQUE account (409) → one atomic `consumeReset` (401 for an unknown, used or expired token; every other link
//   of the address dies too) → the token's record by user id (401 if gone) → compare-and-swap on
//   its `record_rev`, setting `active` (409 if lost; the token stays consumed) → clear the
//   counter → revoke every session of the user → 200 `ok`, no session (SPEC §9.4, OQ-22).
//
// Sessions and record swaps (R3 I1, D-056). Every new session is bound to the `record_rev` its
// request verified (`login/finish`, `legacy/login`) or wrote (`password/change`: the swapped
// revision): after `sessions.create` the router re-reads the record by `user_id`, and if the
// revision moved (a change, reset, upgrade or lock landed meanwhile) it revokes the new session
// and answers the uniform 401, so the cookie never leaves the server. Every swap bumps
// `record_rev` before its `revokeAllForUser`, so a session either exists when that revocation
// runs or sees the new revision: no session verified against an old password survives the swap.
// After a successful swap, `revokeAllForUser` is retried (3 attempts) before answering; if it
// still fails, the answer is a 500 with reason `session revocation failed after swap`. The Rust
// `Server` has no sessions, so this rule belongs to the transports, i.e. here.

import { randomBytes } from "node:crypto";

import express, {
  type ErrorRequestHandler,
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from "express";
import {
  ServerContext,
  StoredChallenge,
  decodeLegacyLoginRequest,
  decodeLoginFinishRequest,
  decodeLoginStartRequest,
  decodeOpaqueLoginFinishRequest,
  decodeOpaqueLoginStartRequest,
  decodeOpaquePasswordChangeStartRequest,
  decodeOpaqueRegisterStartRequest,
  decodeOpaqueResetStartRequest,
  decodePasswordChangeStartRequest,
  decodeResetRequest,
  decodeUserRecord,
  decodeVerifyRequest,
  pendingTtlSecs,
  resetTtlSecs,
  upgradeTokenTtlSecs,
  type LegacyLogin,
  type OpaquePasswordChange,
  type OpaqueResetComplete,
  type PasswordChange,
  type ResetComplete,
  type Upgrade,
} from "@unsaid/wasm/node";

import { registrationBinding } from "@unsaid/policy-circuit/binding";
import { BLOCKLIST_ROOT } from "@unsaid/policy-circuit/blocklist";
import { PolicyVerifier } from "@unsaid/policy-circuit/verifier";

import {
  coarseIp,
  defaultLog,
  ipRateKey,
  type UnsaidLogEvent,
  type UnsaidLogEventType,
  type UnsaidLogResult,
} from "./log.js";
import {
  checkMailUrl,
  mailQueue,
  newVerificationToken,
  resetFragment,
  type UnsaidMail,
  type UnsaidMailer,
} from "./mail.js";
import {
  SESSION_COOKIE,
  clearedSessionCookie,
  newSessionToken,
  readSessionCookie,
  sessionCookie,
  sessionTokenHash,
} from "./session.js";
import type {
  IpEndpoint,
  IpRate,
  NewCredentials,
  RegisterOutcome,
  SchnorrCredentials,
  SessionStore,
  StoredChallengeDoc,
  UnsaidStores,
  UserRecordDoc,
} from "./stores.js";

/** The user handed to `onPrimaryAuthSuccess`. */
export interface AuthenticatedUser {
  /** base64url `user_id` (SPEC §7). */
  userId: string;
  /** The normalized username. */
  username: string;
}

/** Argon2id parameters (SPEC §6), as in a record's `kdf`. */
export interface UnsaidKdfParams {
  /** Always `"argon2id"`. */
  alg: "argon2id";
  /** Memory in KiB. */
  m_kib: number;
  /** Iterations. */
  t: number;
  /** Parallelism. */
  p: number;
}

/**
 * Password policy on the server (SPEC §12, D-083). The server never sees the password: it can
 * only check a ZK policy proof (SPEC §12.3), and does so on `POST /register` when
 * `requireProof` is on.
 *
 * Known limitation (SPEC §12.4): the proof shows that the client knows *a* password that meets
 * the policy, not that it is the password behind the registered key `X`. A modified client can
 * prove a compliant throwaway password and register a weak one (`reg_binding` covers `X`, not
 * the proven password). The proof catches honest-client bugs and makes the policy auditable; it
 * does not enforce the policy against a client that cheats.
 */
export interface UnsaidPolicyOptions {
  /**
   * Minimum length in characters (Unicode code points of the OpaqueString-normalized password,
   * as NIST SP 800-63B counts them), the proof's public `min_len`. Integer 0…256, default 15
   * (SPEC §12.1, password as the only factor). Checked only through the proof. At 15 the
   * blocklist part of the proof adds little: only 72 of the list's 100,000 entries are that long
   * (R7 M1, `tools/blocklist/README.md`); it matters at 8.
   */
  minLength?: number;
  /**
   * Require a valid policy proof on `POST /register` (SPEC §9.1): a request without one, or with
   * one that does not verify for `minLength`, `blocklistRoot` and this request's `reg_binding`,
   * is `400 invalid_request`. Default `false` (a proof that is sent is then ignored).
   *
   * Covers `register` only. `password/change`, `password/reset/complete`, `upgrade` and the
   * OPAQUE routes do not take a proof in v0.1 (D-083, D-085, SPEC §2.4), so they set a new
   * password without one.
   *
   * Even on `register`, this checks an honest client, not a cheating one (SPEC §12.4, see
   * {@link UnsaidPolicyOptions}).
   */
  requireProof?: boolean;
  /**
   * Root of the blocklist tree (`0x` + 64 hex digits), the proof's public `blocklist_root`.
   * Default: the committed `tools/blocklist/root.json`. Clients must prove against the same
   * tree file.
   */
  blocklistRoot?: string;
}

/** `onPrimaryAuthSuccess`'s answer (SPEC §10.5). */
export type PrimaryAuthDecision = "done" | "require_second_factor";

/** Options of {@link unsaidRouter} (SPEC §15.2). */
export interface UnsaidRouterOptions {
  /** The deployment's permanent `REALM` (SPEC §8.1). */
  realm: string;
  /** The site origin, e.g. `https://example.com` (SPEC §13.3): the `origin:` binding. */
  expectedOrigin: string;
  /** Origins allowed to `POST` (SPEC §10.5 CSRF check). Default: `[expectedOrigin]`. */
  allowedOrigins?: readonly string[];
  /**
   * `server_secret` (SPEC §7.2): 32 bytes, or their base64url (43 chars). Copied into WASM; the
   * router wipes its own copy. Wipe a `Uint8Array` you pass once this returns.
   */
  serverSecret: string | Uint8Array;
  /** Storage, e.g. `mongoStores(db)`. */
  stores: UnsaidStores;
  /**
   * Account mail (SPEC §9.1, §9.4, D-050, D-052): where verification and reset links point and
   * how mail is sent. Required: without it no account could ever be verified or reset.
   */
  mail: UnsaidMailer;
  /** Refuse `web-unbound` proofs (SPEC §13.3). Default `false`. */
  requireOriginBinding?: boolean;
  /**
   * KDF parameters (SPEC §6, §9.5, D-053). `default` is the current default: the unknown-user
   * template of `login/start` shows it, and a record with any cost below it is offered an
   * upgrade to it at login. Default `kdf_v1` (`{alg: "argon2id", m_kib: 19456, t: 2, p: 1}`).
   * `ceiling` is the top of the accepted window (default `m_kib` 262144, `t` 10, `p` 4); the
   * default must lie inside the window. Raise `default` only together with the clients' own
   * `kdf` option, or every new record is upgraded at its first login.
   */
  kdf?: { default?: UnsaidKdfParams; ceiling?: UnsaidKdfParams };
  /**
   * Per-IP buckets on `register`, `login/start`, `password/reset/request` and `legacy/login`
   * (SPEC §10.4), one bucket per endpoint. Default 30 per 60 s.
   */
  rateLimit?: { ip?: IpRate };
  /**
   * The lazy bcrypt migration (SPEC §9.6, D-054, D-060). Off by default: `POST /legacy/login` is
   * mounted, and the token form of `POST /upgrade` accepted, only with `enabled: true` (without
   * it the route is a plain 404, which says nothing about any account). Turn it on only while
   * imported `legacy-bcrypt` accounts remain (clients need `legacyLogin: true` too, D-057).
   * `dummyCost` is the bcrypt cost of the dummy hash that `legacy/login` checks unknown and
   * non-legacy usernames against; set it to the cost of your imported hashes so both take the
   * same time. Integer 4…16, default 12; only together with `enabled: true`.
   */
  legacy?: { enabled?: boolean; dummyCost?: number };
  /**
   * Instant bcrypt wrapping (SPEC §9.6, D-055). `maxAgeDays`: how long a record wrapped by
   * `tools/migrate-bcrypt` may wait for its upgrade to `schnorr-v1` (which happens at its first
   * login); after that it no longer logs in and its owner must reset. Integer ≥ 1, default 180.
   */
  wrap?: { maxAgeDays?: number };
  /** Session lifetimes (absolute 24 h, idle 2 h) and optional distinct __Host- cookie name. */
  sessions?: { absoluteSecs?: number; idleSecs?: number; cookieName?: string };
  /**
   * `opaque_server_setup` (SPEC §7.2, §11, D-063): 128 bytes, or their base64url (171 chars),
   * from the secret store; never from the user DB. With it the router mounts the OPAQUE routes
   * (`/opaque/register/start|finish`, `/opaque/login/start|finish`,
   * `/opaque/password/change/start`, `/opaque/password/change`,
   * `/opaque/password/reset/start`, `/opaque/password/reset/complete`); without them they are a
   * plain `404`. Copied into WASM; the router wipes its own copy. Wipe a `Uint8Array` you pass once this
   * returns. Generate one with `generateOpaqueServerSetup()` of `unsaid-wasm`.
   */
  opaqueServerSetup?: string | Uint8Array;
  /** Password policy (SPEC §12, D-083). Default: no proof required. */
  policy?: UnsaidPolicyOptions;
  /** Second-factor hook (SPEC §10.5). Default: always `"done"`. */
  onPrimaryAuthSuccess?: (user: AuthenticatedUser) => Promise<PrimaryAuthDecision>;
  /** Log sink (SPEC §10.6). Default: JSON lines on stdout. */
  log?: (event: UnsaidLogEvent) => void;
  /** Clock in unix milliseconds (tests). Default `Date.now`. */
  now?: () => number;
}

/** The authenticated session `requireSession()` attaches to the request. */
export interface UnsaidSession {
  userId: string;
}

declare global {
  namespace Express {
    interface Request {
      /** Set by `requireSession()`. */
      unsaidSession?: UnsaidSession;
    }
  }
}

/** The mountable Unsaid app plus the revocation API (SPEC §10.5). */
export interface UnsaidRouter extends Express {
  /** Revokes the request's session (if any) and clears its cookie (logout). */
  revokeSession(req: Request, res: Response): Promise<void>;
  /** Revokes every session of `userId`; resolves how many. */
  revokeAllSessions(userId: string): Promise<number>;
  /** Resolves when every queued mail has been handed to `mail.send` (tests, graceful shutdown). */
  mailIdle(): Promise<void>;
  /**
   * Releases what the router holds outside the event loop: the policy verifier's Barretenberg
   * instance (`policy.requireProof`, D-083). Call it on shutdown; `register` answers 500 after it.
   * Idempotent.
   */
  close(): Promise<void>;
}

/** Challenge lifetime (SPEC §8.4, `DEFAULT_CHALLENGE_TTL_SECS`). */
const CHALLENGE_TTL_SECS = 60;
/** Pending record and verification token lifetime (SPEC §9.1: 24 h), from `unsaid-server`. */
const PENDING_TTL_SECS = pendingTtlSecs();
/** Reset token lifetime (SPEC §9.4: 15 min), from `unsaid-server`. */
const RESET_TTL_SECS = resetTtlSecs();
/** Upgrade token lifetime (SPEC §9.6 step 3: 15 min, D-058), from `unsaid-server`. */
const UPGRADE_TOKEN_TTL_SECS = upgradeTokenTtlSecs();
/**
 * Request bodies (SPEC §8.5). The same 64 KiB for `register` with a `policy_proof`: the proof
 * is 14,656 bytes (19,542 in base64url), so SPEC's 256 KiB allowance is not needed (D-083).
 */
const BODY_LIMIT_BYTES = 64 * 1024;
/** BN254 scalar field modulus: `policy.blocklistRoot` must be below it. */
const BN254_FR_MODULUS = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
/** Default `policy.minLength` (SPEC §12.1: 15 characters when the password is the only factor). */
const DEFAULT_MIN_LENGTH = 15;
const DEFAULT_IP_RATE: IpRate = { capacity: 30, periodSecs: 60 };
const DEFAULT_ABSOLUTE_SECS = 24 * 60 * 60;
const DEFAULT_IDLE_SECS = 2 * 60 * 60;
/** Bounds that keep the bucket arithmetic exact in a double (capacity · period < 2^53). */
const MAX_RATE_FIELD = 1_000_000;
const MAX_SESSION_SECS = 366 * 24 * 60 * 60;
/** Attempts at `revokeAllForUser` after a successful swap before answering 500 (R3 I1). */
const REVOKE_ATTEMPTS = 3;
/**
 * Most `legacy/login` bcrypt checks in flight per process (R3 I5, D-060). Each is one synchronous
 * bcrypt in WASM on the event loop (cost 12 ≈ 250 ms), so this bounds how much bcrypt work can be
 * queued ahead of every other request.
 */
const LEGACY_MAX_IN_FLIGHT = 2;
/** `Retry-After` of a `legacy/login` refused for lack of a slot. */
const LEGACY_RETRY_AFTER_SECS = 1;

/** What `requireSession()` needs from a router. */
interface SessionHandle {
  cookieName: string;
  sessions: SessionStore;
  idleMs: number;
  now: () => number;
}

/** Each router's own handle, for `requireSession(router)` and `readSession(req, res, router)`. */
const handles = new WeakMap<object, SessionHandle>();

/** Marks an app that has more than one router mounted on it (R8 M6, D-102). */
const AMBIGUOUS = Symbol("several unsaidRouters");

/**
 * The router mounted on each app, for `requireSession()` without an argument; {@link AMBIGUOUS}
 * once a second, different router mounts on the same app, so that lookup throws instead of
 * silently taking the router mounted last.
 */
const mounted = new WeakMap<object, SessionHandle | typeof AMBIGUOUS>();

/** A failure the router raises itself (not from WASM). */
class Fault extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly reason: string,
    readonly retryAfterSecs?: number,
  ) {
    super(code);
  }
}

/** The shape of a thrown `UnsaidError` (D-042). */
interface WasmFault {
  code: string;
  status: number | undefined;
  reason: string;
}

function asWasmFault(e: unknown): WasmFault | null {
  if (!(e instanceof Error) || e.name !== "UnsaidError") return null;
  const { code, status, reason } = e as Error & { code?: unknown; status?: unknown; reason?: unknown };
  if (typeof code !== "string") return null;
  return {
    code,
    status: typeof status === "number" ? status : undefined,
    reason: typeof reason === "string" ? reason : code,
  };
}

/** Exit code after a WASM trap (EX_SOFTWARE, sysexits.h). */
export const WASM_TRAP_EXIT_CODE = 70;
/** Grace period for the trap's own `500` to be written before the process exits anyway. */
const TRAP_EXIT_GRACE_MS = 1_000;

/**
 * Set once the WASM module has trapped (R2 I5, D-049). The module instance is shared by every
 * router in the process, so this is process-wide: after a trap its state (shadow stack, borrow
 * flags) is undefined, and a verifier must stop rather than keep answering on it.
 */
let wasmTrapped = false;

/**
 * `legacy/login` bcrypt checks in flight, process-wide (R3 I5, D-060): every router in the
 * process shares the one event loop and WASM instance that run them.
 */
let legacyInFlight = 0;

/**
 * A trap inside the WASM module: a Rust panic (`unreachable` under `panic = "abort"`), an
 * out-of-bounds access, or OOM all surface as `WebAssembly.RuntimeError`.
 */
function isWasmTrap(e: unknown): boolean {
  const ctor = (globalThis as { WebAssembly?: { RuntimeError?: unknown } }).WebAssembly?.RuntimeError;
  if (typeof ctor === "function" && e instanceof ctor) return true;
  return e instanceof Error && e.name === "RuntimeError";
}

/** Exits the process once `res` is done (or after a grace period): fail closed (D-049). */
function exitAfter(res: Response): void {
  let done = false;
  const exit = (): void => {
    if (done) return;
    done = true;
    process.exit(WASM_TRAP_EXIT_CODE);
  };
  res.once("finish", exit);
  res.once("close", exit);
  setTimeout(exit, TRAP_EXIT_GRACE_MS).unref();
}

/** The response and log result of any thrown value. Never echoes the reason (SPEC §8.5). */
function classify(e: unknown): Fault {
  if (e instanceof Fault) return e;
  if (isWasmTrap(e)) return new Fault(500, "internal_error", "wasm_trap");
  const w = asWasmFault(e);
  if (w !== null && w.status !== undefined && w.status !== 500) {
    return new Fault(w.status, w.code, w.reason);
  }
  if (w !== null) return new Fault(500, "internal_error", w.reason);
  // Backend errors may quote stored values (a duplicate key names the username): log none of
  // it (SPEC §10.6).
  return new Fault(500, "internal_error", "backend failure");
}

function logResult(status: number): UnsaidLogResult {
  switch (status) {
    case 400:
      return "invalid_request";
    case 401:
      return "invalid_credentials";
    case 403:
      return "forbidden_origin";
    case 409:
      return "conflict";
    case 429:
      return "rate_limited";
    default:
      return "internal_error";
  }
}

/** The one mail a registration queues, always to the request's address (D-050). */
function registrationMail(
  outcome: RegisterOutcome,
  reg: { username: string; email: string },
  link: string,
  expiresAt: string,
): UnsaidMail {
  switch (outcome) {
    case "created":
      return { kind: "verify_email", to: reg.email, username: reg.username, link, expiresAt };
    case "email_taken":
      return { kind: "account_exists", to: reg.email };
    case "username_taken":
      return { kind: "username_taken", to: reg.email, username: reg.username };
  }
}

/** RFC 3339 UTC at second precision (SPEC §8.5). */
function rfc3339(secs: number): string {
  return new Date(secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** What `loginStartParams` returns (SPEC §8.4): `bcrypt` only for a wrapped record (SPEC §9.6). */
interface StartParams {
  salt: string;
  kdf: unknown;
  mode: string;
  bcrypt?: { cost: number; salt: string };
}

/**
 * The `login/start`-shaped body (SPEC §8.4): `{challenge_id, nonce, salt, kdf, mode, expires_at}`
 * plus `bcrypt` when the parameters carry it.
 */
function startBody(id: string, nonce: string, p: StartParams, expiresAt: number): Record<string, unknown> {
  const body: Record<string, unknown> = {
    challenge_id: id,
    nonce,
    salt: p.salt,
    kdf: p.kdf,
    mode: p.mode,
    expires_at: rfc3339(expiresAt),
  };
  if (p.bcrypt !== undefined) body["bcrypt"] = p.bcrypt;
  return body;
}

function randomB64(n: number): string {
  return randomBytes(n).toString("base64url");
}

function decodeSecret(secret: string | Uint8Array): Uint8Array {
  if (typeof secret !== "string") return Uint8Array.from(secret);
  const bytes = Buffer.from(secret, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== secret) {
    bytes.fill(0);
    throw new TypeError("unsaidRouter: serverSecret must be 32 bytes or their base64url");
  }
  const out = Uint8Array.from(bytes);
  bytes.fill(0);
  return out;
}

/** OPAQUE server setup length in bytes (D-062). */
const OPAQUE_SETUP_BYTES = 128;

function decodeOpaqueSetup(setup: string | Uint8Array): Uint8Array {
  if (typeof setup !== "string") return Uint8Array.from(setup);
  const bytes = Buffer.from(setup, "base64url");
  if (bytes.length !== OPAQUE_SETUP_BYTES || bytes.toString("base64url") !== setup) {
    bytes.fill(0);
    throw new TypeError("unsaidRouter: opaqueServerSetup must be 128 bytes or their base64url");
  }
  const out = Uint8Array.from(bytes);
  bytes.fill(0);
  return out;
}

function checkOrigin(origin: string, what: string): string {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new TypeError(`unsaidRouter: ${what} is not an origin`);
  }
  if (parsed.origin !== origin) throw new TypeError(`unsaidRouter: ${what} is not an origin`);
  return origin;
}

function positiveInt(n: number, what: string, max: number): number {
  if (!Number.isSafeInteger(n) || n <= 0 || n > max) {
    throw new TypeError(`unsaidRouter: ${what} must be an integer in 1..${max}`);
  }
  return n;
}

/**
 * The accepted option keys (R2 I3): TypeScript checks only object literals, so a plain-JS app, a
 * loosely typed options object or a typo would otherwise start a router that silently ignores a
 * setting (e.g. `requireOriginBindings`, or `policy.requireProof` misspelt). Later cards that add an
 * option add it here.
 */
const OPTION_KEYS = {
  top: [
    "realm",
    "expectedOrigin",
    "allowedOrigins",
    "serverSecret",
    "stores",
    "mail",
    "requireOriginBinding",
    "kdf",
    "rateLimit",
    "legacy",
    "wrap",
    "opaqueServerSetup",
    "sessions",
    "policy",
    "onPrimaryAuthSuccess",
    "log",
    "now",
  ],
  mail: ["verifyUrl", "resetUrl", "send", "timeoutMs"],
  kdf: ["default", "ceiling"],
  legacy: ["enabled", "dummyCost"],
  wrap: ["maxAgeDays"],
  rateLimit: ["ip"],
  "rateLimit.ip": ["capacity", "periodSecs"],
  sessions: ["absoluteSecs", "idleSecs", "cookieName"],
  policy: ["minLength", "requireProof", "blocklistRoot"],
} as const satisfies Record<string, readonly string[]>;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Throws a data-free `TypeError` naming the first key of `obj` not in `allowed`. */
function onlyKnownKeys(obj: unknown, allowed: readonly string[], where: string): void {
  if (!isPlainObject(obj)) throw new TypeError(`unsaidRouter: ${where} must be an object`);
  const prefix = where === "options" ? "" : `${where}.`;
  for (const k of Reflect.ownKeys(obj)) {
    if (typeof k !== "string" || !allowed.includes(k)) {
      throw new TypeError(`unsaidRouter: unknown option ${prefix}${String(k)}`);
    }
  }
}

/** Runtime shape check of {@link UnsaidRouterOptions}: unknown keys and wrong types throw. */
function checkOptionShape(options: unknown): void {
  onlyKnownKeys(options, OPTION_KEYS.top, "options");
  const o = options as Record<string, unknown>;
  if (o["rateLimit"] !== undefined) {
    onlyKnownKeys(o["rateLimit"], OPTION_KEYS.rateLimit, "rateLimit");
    const ip = (o["rateLimit"] as Record<string, unknown>)["ip"];
    if (ip !== undefined) onlyKnownKeys(ip, OPTION_KEYS["rateLimit.ip"], "rateLimit.ip");
  }
  if (o["sessions"] !== undefined) onlyKnownKeys(o["sessions"], OPTION_KEYS.sessions, "sessions");
  if (o["policy"] !== undefined) {
    onlyKnownKeys(o["policy"], OPTION_KEYS.policy, "policy");
    const policy = o["policy"] as Record<string, unknown>;
    if (policy["requireProof"] !== undefined && typeof policy["requireProof"] !== "boolean") {
      throw new TypeError("unsaidRouter: policy.requireProof must be a boolean");
    }
    const min = policy["minLength"];
    if (min !== undefined && (typeof min !== "number" || !Number.isInteger(min) || min < 0 || min > 256)) {
      throw new TypeError("unsaidRouter: policy.minLength must be an integer in 0..256");
    }
    const root = policy["blocklistRoot"];
    if (root !== undefined && (typeof root !== "string" || !/^0x[0-9a-f]{64}$/.test(root))) {
      throw new TypeError("unsaidRouter: policy.blocklistRoot must be 0x and 64 lowercase hex digits");
    }
  }
  if (o["legacy"] !== undefined) {
    onlyKnownKeys(o["legacy"], OPTION_KEYS.legacy, "legacy");
    const legacy = o["legacy"] as Record<string, unknown>;
    const cost = legacy["dummyCost"];
    if (cost !== undefined && typeof cost !== "number") {
      throw new TypeError("unsaidRouter: legacy.dummyCost must be a number");
    }
    const enabled = legacy["enabled"];
    if (enabled !== undefined && typeof enabled !== "boolean") {
      throw new TypeError("unsaidRouter: legacy.enabled must be a boolean");
    }
    // A cost for a route that is not mounted is a misconfiguration, not a no-op (R2 I3).
    if (cost !== undefined && enabled !== true) {
      throw new TypeError("unsaidRouter: legacy.dummyCost needs legacy.enabled: true");
    }
  }
  if (o["wrap"] !== undefined) {
    onlyKnownKeys(o["wrap"], OPTION_KEYS.wrap, "wrap");
    const days = (o["wrap"] as Record<string, unknown>)["maxAgeDays"];
    if (days !== undefined && typeof days !== "number") {
      throw new TypeError("unsaidRouter: wrap.maxAgeDays must be a number");
    }
  }
  if (o["kdf"] !== undefined) {
    onlyKnownKeys(o["kdf"], OPTION_KEYS.kdf, "kdf");
    const kdf = o["kdf"] as Record<string, unknown>;
    for (const k of ["default", "ceiling"] as const) {
      if (kdf[k] !== undefined) onlyKnownKeys(kdf[k], ["alg", "m_kib", "t", "p"], `kdf.${k}`);
    }
  }
  for (const k of ["realm", "expectedOrigin"] as const) {
    if (typeof o[k] !== "string") throw new TypeError(`unsaidRouter: ${k} must be a string`);
  }
  if (o["allowedOrigins"] !== undefined && !Array.isArray(o["allowedOrigins"])) {
    throw new TypeError("unsaidRouter: allowedOrigins must be an array");
  }
  if (!isPlainObject(o["stores"])) throw new TypeError("unsaidRouter: stores must be an object");
  onlyKnownKeys(o["mail"], OPTION_KEYS.mail, "mail");
  const mail = o["mail"] as Record<string, unknown>;
  if (typeof mail["verifyUrl"] !== "string") throw new TypeError("unsaidRouter: mail.verifyUrl must be a string");
  if (typeof mail["resetUrl"] !== "string") throw new TypeError("unsaidRouter: mail.resetUrl must be a string");
  if (typeof mail["send"] !== "function") throw new TypeError("unsaidRouter: mail.send must be a function");
  if (o["requireOriginBinding"] !== undefined && typeof o["requireOriginBinding"] !== "boolean") {
    throw new TypeError("unsaidRouter: requireOriginBinding must be a boolean");
  }
  const setup = o["opaqueServerSetup"];
  if (setup !== undefined && typeof setup !== "string" && !(setup instanceof Uint8Array)) {
    throw new TypeError("unsaidRouter: opaqueServerSetup must be a string or a Uint8Array");
  }
  for (const k of ["onPrimaryAuthSuccess", "log", "now"] as const) {
    if (o[k] !== undefined && typeof o[k] !== "function") {
      throw new TypeError(`unsaidRouter: ${k} must be a function`);
    }
  }
}

/** Per-request state for the log line. */
interface Ctx {
  event: UnsaidLogEventType;
  ip: string | undefined;
  userRef?: string;
  /** The session's user, once a session-authenticated endpoint has checked it. */
  userId?: string;
}

/**
 * The Unsaid endpoints of SPEC §8.4 that exist so far (`register`, `verify`, `login/start`,
 * `login/finish`, `password/change/start`, `password/change`, `password/reset/request`,
 * `password/reset/complete`, `upgrade`, `legacy/login`) and, with `opaqueServerSetup`, the
 * OPAQUE ones of SPEC §11 (`opaque/register/start`, `opaque/register/finish`,
 * `opaque/login/start`, `opaque/login/finish`, `opaque/password/change/start`,
 * `opaque/password/change`, `opaque/password/reset/start`, `opaque/password/reset/complete`),
 * as an Express sub-app:
 * `app.use("/unsaid", unsaidRouter({...}))`.
 * Mounting it also lets `requireSession()` (no argument) find its session store. With several
 * routers on one app, pass the router to `requireSession()` / `readSession()`: the no-argument
 * lookup then throws (R8 M6). Routers that share a user store accept whatever the most permissive
 * of them accepts (`docs/security.md` §5).
 *
 * After a WASM trap the router fails closed (D-049): it answers that request and every later one
 * with `500`, and exits the process with code {@link WASM_TRAP_EXIT_CODE} once the response is
 * sent, so run it under a supervisor that restarts it (systemd, a container runtime, pm2).
 *
 * Options are checked at runtime too: an unknown key (at the top level or in `rateLimit`,
 * `rateLimit.ip`, `sessions`, `kdf`, `kdf.default`, `kdf.ceiling`, `policy`) or a value of the wrong type
 * throws a `TypeError`; KDF parameters outside the window throw the WASM `UnsaidError`.
 */
export function unsaidRouter(options: UnsaidRouterOptions): UnsaidRouter {
  checkOptionShape(options);
  const expectedOrigin = checkOrigin(options.expectedOrigin, "expectedOrigin");
  const allowedOrigins = new Set(
    (options.allowedOrigins ?? [expectedOrigin]).map((o) => checkOrigin(o, "allowedOrigins")),
  );
  const ipRate = options.rateLimit?.ip ?? DEFAULT_IP_RATE;
  positiveInt(ipRate.capacity, "rateLimit.ip.capacity", MAX_RATE_FIELD);
  positiveInt(ipRate.periodSecs, "rateLimit.ip.periodSecs", MAX_RATE_FIELD);
  const cookieName = options.sessions?.cookieName === undefined ? SESSION_COOKIE : options.sessions.cookieName;
  if (typeof cookieName !== "string" || !/^__Host-[A-Za-z0-9_-]{1,64}$/.test(cookieName)) {
    throw new TypeError("unsaidRouter: sessions.cookieName must be a __Host- cookie name");
  }
  const absoluteSecs = positiveInt(
    options.sessions?.absoluteSecs ?? DEFAULT_ABSOLUTE_SECS,
    "sessions.absoluteSecs",
    MAX_SESSION_SECS,
  );
  const idleSecs = positiveInt(
    options.sessions?.idleSecs ?? DEFAULT_IDLE_SECS,
    "sessions.idleSecs",
    MAX_SESSION_SECS,
  );
  const { users, challenges, sessions, limits } = options.stores;
  const now = options.now ?? Date.now;
  const log = options.log ?? defaultLog;
  const onPrimaryAuthSuccess = options.onPrimaryAuthSuccess ?? (async () => "done" as const);
  const verifyUrl = checkMailUrl(options.mail.verifyUrl, "verifyUrl", allowedOrigins);
  const resetUrl = checkMailUrl(options.mail.resetUrl, "resetUrl", allowedOrigins);
  const send = options.mail.send.bind(options.mail);

  const secret = decodeSecret(options.serverSecret);
  let ctx: ServerContext;
  try {
    const kdfJson = (k: UnsaidKdfParams | undefined): string | undefined =>
      k === undefined ? undefined : JSON.stringify({ alg: k.alg, m_kib: k.m_kib, t: k.t, p: k.p });
    ctx = new ServerContext(
      options.realm,
      expectedOrigin,
      options.requireOriginBinding ?? false,
      secret,
      kdfJson(options.kdf?.ceiling),
      kdfJson(options.kdf?.default),
    );
  } finally {
    secret.fill(0);
  }
  const legacyEnabled = options.legacy?.enabled === true;
  const dummyCost = options.legacy?.dummyCost;
  if (dummyCost !== undefined) {
    if (!Number.isInteger(dummyCost) || dummyCost < 0 || dummyCost > 0xffff_ffff) {
      throw new TypeError("unsaidRouter: legacy.dummyCost must be an integer in 4..16");
    }
    // Outside 4..16 this throws the WASM `UnsaidError` (`invalid_config`).
    ctx.setLegacyDummyCost(dummyCost);
  }
  const wrapDays = options.wrap?.maxAgeDays;
  if (wrapDays !== undefined) {
    if (!Number.isInteger(wrapDays) || wrapDays < 1 || wrapDays > 100 * 365) {
      throw new TypeError("unsaidRouter: wrap.maxAgeDays must be an integer in 1..36500");
    }
    ctx.setWrapMaxAgeSecs(wrapDays * 86_400);
  }
  if (options.opaqueServerSetup !== undefined) {
    const setup = decodeOpaqueSetup(options.opaqueServerSetup);
    try {
      // A setup that does not decode throws the WASM `UnsaidError` (`invalid_config`).
      ctx.setOpaqueServerSetup(setup);
    } finally {
      setup.fill(0);
    }
  }
  const opaqueEnabled = ctx.opaqueEnabled;

  // The policy proof (SPEC §12.3, D-083): the server's own public inputs, the committed vk.
  const minLength = options.policy?.minLength ?? DEFAULT_MIN_LENGTH;
  const blocklistRoot = options.policy?.blocklistRoot === undefined ? BLOCKLIST_ROOT : BigInt(options.policy.blocklistRoot);
  if (blocklistRoot >= BN254_FR_MODULUS) {
    throw new TypeError("unsaidRouter: policy.blocklistRoot is not a BN254 field element");
  }
  const policyVerifier: Promise<PolicyVerifier> | undefined =
    options.policy?.requireProof === true ? PolicyVerifier.create() : undefined;
  /** Set by `close()`: no proof is checked after it (the verifier is gone). */
  let routerClosed = false;

  const nowSecs = (): number => Math.floor(now() / 1000);

  const emit = (c: Ctx, result: UnsaidLogResult, extra: { userId?: string; reason?: string } = {}) => {
    const event: UnsaidLogEvent = { event: c.event, result, at: rfc3339(nowSecs()), ip: coarseIp(c.ip) };
    const userId = extra.userId ?? c.userId;
    if (userId !== undefined) event.user_id = userId;
    else if (c.userRef !== undefined) event.user_ref = c.userRef;
    if (extra.reason !== undefined) event.reason = extra.reason;
    try {
      log(event);
    } catch {
      // A failing log sink must not change the response.
    }
  };

  // Mail leaves after the response, one at a time (SPEC §10.3, D-050).
  const mails = mailQueue(
    send,
    (reason) => emit({ event: "mail", ip: undefined }, "internal_error", { reason }),
    positiveInt(options.mail.timeoutMs ?? 15_000, "mail.timeoutMs", 300_000),
  );
  // A failed verifier start surfaces as a 500 on each `register`, not as an unhandled rejection,
  // and is logged once with the error's class only (R7 M4): never its message, which could carry
  // a path or library detail.
  policyVerifier?.catch((err: unknown) => {
    const kind = err instanceof Error && /^[A-Za-z]{1,64}$/.test(err.name) ? err.name : "unknown";
    emit({ event: "policy_verifier", ip: undefined }, "internal_error", { reason: `policy verifier failed to start: ${kind}` });
  });

  const fail = (res: Response, c: Ctx, e: unknown): void => {
    const f = classify(e);
    if (isWasmTrap(e) && !wasmTrapped) {
      // Fail closed (D-049): this answer, then every request is a 500 until the process exits.
      wasmTrapped = true;
      exitAfter(res);
    }
    if (f.status === 429 && f.retryAfterSecs !== undefined) {
      res.setHeader("Retry-After", String(f.retryAfterSecs));
    }
    emit(c, logResult(f.status), { reason: f.reason });
    res.status(f.status).json({ error: f.code });
  };

  const takeIpToken = async (endpoint: IpEndpoint, c: Ctx): Promise<void> => {
    const a = await limits.takeIpToken(endpoint, ipRateKey(c.ip), nowSecs(), ipRate);
    if (a.kind === "limited") {
      throw new Fault(429, "rate_limited", "per-IP bucket empty", a.retryAfterSecs);
    }
  };

  /** The user of the request's live session (sliding its idle deadline), or the uniform 401. */
  const sessionUser = async (req: Request, c: Ctx): Promise<string> => {
    const hash = sessionTokenHash(readSessionCookie(req.headers.cookie, cookieName) ?? "");
    const userId = hash === null ? null : await sessions.touch(hash, now(), idleSecs * 1000);
    if (userId === null) throw new Fault(401, "invalid_credentials", "no live session");
    c.userId = userId;
    return userId;
  };

  /** The session user's record, or the uniform 401 (an account removed under a live session). */
  const sessionRecord = async (userId: string): Promise<UserRecordDoc> => {
    const record = await users.findByUserId(userId);
    if (record === null) throw new Fault(401, "invalid_credentials", "session user has no record");
    return record;
  };

  /**
   * A fresh session for `userId`, bound to the record revision `rev` the request verified or
   * wrote (R3 I1, D-056): stores the session, then re-reads the record; if `record_rev` is no
   * longer `rev` (a change, reset, upgrade or lock landed meanwhile), revokes the session and
   * throws the uniform 401. Returns the `Set-Cookie` value.
   */
  const newSessionAt = async (userId: string, rev: number): Promise<string> => {
    const token = newSessionToken();
    const t = now();
    await sessions.create({
      tokenHash: token.hash,
      userId,
      createdAt: t,
      absoluteExpiresAt: t + absoluteSecs * 1000,
      idleExpiresAt: t + idleSecs * 1000,
    });
    const current = await users.findByUserId(userId);
    if (current === null || current.record_rev !== rev) {
      await sessions.revoke(token.hash);
      throw new Fault(401, "invalid_credentials", "record changed during authentication");
    }
    return sessionCookie(token.value, absoluteSecs, cookieName);
  };

  /**
   * Every session of `userId` ends after a successful swap (SPEC §9.3 M8, §9.4). Retried, because
   * the swap is already done: answering without it would leave old sessions alive (R3 I1).
   */
  const revokeAllAfterSwap = async (userId: string): Promise<void> => {
    for (let i = 1; ; i++) {
      try {
        await sessions.revokeAllForUser(userId);
        return;
      } catch {
        if (i >= REVOKE_ATTEMPTS) throw new Fault(500, "internal_error", "session revocation failed after swap");
      }
    }
  };

  /**
   * A consumed challenge for a Schnorr endpoint. One issued for an OPAQUE login or change carries
   * no nonce for a transcript: the uniform 401, before the attempt is counted (as a purpose
   * mismatch).
   */
  const schnorrChallenge = (stored: StoredChallengeDoc): StoredChallenge => {
    if (stored.purpose === "opaque-login" || stored.purpose === "opaque-change" || stored.opaque !== undefined) {
      throw new Fault(401, "invalid_credentials", "challenge issued for another purpose");
    }
    return new StoredChallenge(stored.id, stored.nonce, stored.username, stored.purpose, stored.expiresAt);
  };

  const app = express() as UnsaidRouter;
  app.disable("x-powered-by");
  app.set("etag", false);
  app.on("mount", (parent: object) => {
    const current = mounted.get(parent);
    mounted.set(parent, current === undefined || current === handle ? handle : AMBIGUOUS);
  });

  const handle: SessionHandle = { sessions, cookieName, idleMs: idleSecs * 1000, now };
  handles.set(app, handle);
  mounted.set(app, handle); // routes added to the router itself find it too

  // CSRF and shape guard for every POST (SPEC §10.5, §8.5): Origin, then Content-Type.
  const guard =
    (event: UnsaidLogEventType): RequestHandler =>
    (req, res, next) => {
      res.setHeader("Cache-Control", "no-store");
      res.locals["unsaidCtx"] = { event, ip: req.ip } satisfies Ctx;
      const c = res.locals["unsaidCtx"] as Ctx;
      if (wasmTrapped) {
        fail(res, c, new Fault(500, "internal_error", "wasm_trap"));
        return;
      }
      const origin = req.headers.origin;
      if (origin === undefined || !allowedOrigins.has(origin)) {
        fail(res, c, new Fault(403, "forbidden_origin", "missing or foreign Origin"));
        return;
      }
      const type = req.headers["content-type"];
      if (type === undefined || type.toLowerCase() !== "application/json") {
        fail(res, c, new Fault(400, "invalid_request", "Content-Type is not application/json"));
        return;
      }
      next();
    };
  const rawBody = express.raw({ type: () => true, limit: BODY_LIMIT_BYTES, inflate: false });

  const post = (
    path: string,
    event: UnsaidLogEventType,
    handler: (body: Uint8Array, c: Ctx, req: Request, res: Response) => Promise<void>,
  ): void => {
    app.post(path, guard(event), rawBody, async (req: Request, res: Response) => {
      const c = res.locals["unsaidCtx"] as Ctx;
      const body: unknown = req.body;
      const bytes = Buffer.isBuffer(body) ? new Uint8Array(body) : new Uint8Array(0);
      try {
        await handler(bytes, c, req, res);
      } catch (e) {
        fail(res, c, e);
      }
    });
  };

  // POST /register (SPEC §8.4, §9.1, §10.3): always 202 check_email; the same work on every path
  // (R2 I1, D-050); exactly one mail, sent after the response.
  post("/register", "register", async (body, c, _req, res) => {
    await takeIpToken("register", c);
    const reg = JSON.parse(ctx.decodeRegisterRequest(body)) as Pick<UserRecordDoc, "username" | "email"> &
      SchnorrCredentials & { policy_proof?: string };
    if (policyVerifier !== undefined) await checkPolicyProof(body, reg.policy_proof, policyVerifier);
    const credentials = { mode: "schnorr-v1", salt: reg.salt, kdf: reg.kdf, public_key: reg.public_key };
    await registerPending(c, res, reg, credentials);
  });

  /**
   * `policy.requireProof` (SPEC §9.1, §12.3, D-083): `proof` (already strict base64url, from
   * the WASM decoder) must verify for the server's `min_len` and blocklist root and for the
   * `reg_binding` of `body` (a strictly decoded `register` body), so it cannot be replayed onto
   * another registration. Missing or invalid is `400 invalid_request`. Depends on the request
   * only, never on an account.
   */
  async function checkPolicyProof(
    body: Uint8Array,
    proof: string | undefined,
    verifier: Promise<PolicyVerifier>,
  ): Promise<void> {
    if (routerClosed) throw new Fault(500, "internal_error", "router closed");
    if (proof === undefined) throw new Fault(400, "invalid_request", "policy proof missing");
    const payload = JSON.parse(Buffer.from(body).toString("utf8")) as Record<string, unknown>;
    const regBinding = await registrationBinding(payload);
    if (regBinding === 0n) throw new Fault(400, "invalid_request", "policy proof rejected");
    const ok = await (await verifier).verify(new Uint8Array(Buffer.from(proof, "base64url")), {
      minLen: minLength,
      blocklistRoot,
      regBinding,
    });
    if (!ok) throw new Fault(400, "invalid_request", "policy proof rejected");
  }

  /**
   * `register`'s path from the log reference on (SPEC §9.1, §10.3, D-050, D-059), for a validated
   * request and the new record's credential fields (`mode` plus the Schnorr or OPAQUE fields).
   */
  async function registerPending(
    c: Ctx,
    res: Response,
    reg: Pick<UserRecordDoc, "username" | "email">,
    credentials: Pick<UserRecordDoc, "mode" | "salt" | "kdf" | "public_key" | "opaque_record">,
  ): Promise<void> {
    c.userRef = ctx.logUserRef(reg.username);
    const t = nowSecs();
    const at = rfc3339(t);
    const expiresAt = rfc3339(t + PENDING_TTL_SECS);
    // Drawn on every path (equal work); only a created record's token is ever mailed.
    const token = newVerificationToken();
    const { mode, ...fields } = credentials;
    const record: UserRecordDoc = {
      record_version: 1,
      mode,
      username: reg.username,
      user_id: randomB64(16),
      ...fields,
      email: reg.email,
      status: "pending_verification",
      record_rev: 0,
      created_at: at,
      updated_at: at,
    };
    decodeUserRecord(JSON.stringify(record));
    // Reserve delivery first. A suppressed retry must leave the last mailed link usable.
    const mayMail = await limits.takeRegistrationMail(reg.email, t);
    if (mayMail) {
      const outcome = await users.registerPending(record, { tokenHash: token.hash, expiresAt });
      await limits.recordRegistration(reg.username, outcome === "created");
      mails.push(registrationMail(outcome, reg, `${verifyUrl}#t=${token.value}`, expiresAt));
    } else {
      if (users.noteSuppressedRegistration) await users.noteSuppressedRegistration(record);
      else await users.findByUsername(reg.username);
      await limits.recordRegistration(reg.username, false);
    }
    emit(c, "check_email");
    res.status(202).json({ status: "check_email" });
  }

  // POST /verify (SPEC §8.4, §9.1): activates the pending record; no session.
  post("/verify", "verify", async (body, c, _req, res) => {
    const tokenHash = decodeVerifyRequest(body);
    const userId = await users.activate(tokenHash, rfc3339(nowSecs()));
    if (userId === null) throw new Fault(401, "invalid_credentials", "unknown, used or expired verification token");
    // No `user_id`: it is logged only after authentication (SPEC §10.6), and this is not one.
    emit(c, "ok");
    res.status(200).json({ status: "ok" });
  });

  // POST /login/start (SPEC §8.4, §10.2): the record's parameters or the fake template.
  post("/login/start", "login_start", async (body, c, _req, res) => {
    await takeIpToken("login_start", c);
    const username = decodeLoginStartRequest(body);
    c.userRef = ctx.logUserRef(username);
    // Equal work (SPEC §10.2, R2 I1): one stringify and one strict record parse in WASM on both
    // paths; an unknown name gets the fake template (fake salt, default KDF).
    const stored = await users.findByUsername(username);
    const json = JSON.stringify(stored);
    const params = JSON.parse(ctx.loginStartParams(username, stored === null ? undefined : json)) as StartParams;
    const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
    const challenge = { id: randomB64(16), nonce: randomB64(32), username, purpose: "login" as const, expiresAt };
    await challenges.put(challenge);
    emit(c, "ok");
    res.status(200).json(startBody(challenge.id, challenge.nonce, params, expiresAt));
  });

  // POST /login/finish (SPEC §8.3, §8.4, §10.1, §10.4).
  post("/login/finish", "login_finish", async (body, c, req, res) => {
    const finish = decodeLoginFinishRequest(body);
    let challenge: StoredChallenge | undefined;
    try {
      const username = finish.username;
      c.userRef = ctx.logUserRef(username);
      const stored = await challenges.consume(finish.challengeId);
      if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
      challenge = schnorrChallenge(stored);
      ctx.checkLoginChallenge(finish, challenge, nowSecs());
      const attempt = await limits.beginAttempt(username, nowSecs());
      if (attempt.kind === "limited") {
        throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
      }
      let userId: string;
      let verifiedJson: string;
      let verifiedRev: number;
      let record: UserRecordDoc | null = null;
      // The unlock bit (SPEC §10.2, D-093): the proof was correct for a `locked` record. A
      // password oracle: never logged, only handed to the store as data.
      let unlock = false;
      try {
        // One stringify and one record parse on both paths (R2 I1).
        record = await users.findByUsername(username);
        const json = JSON.stringify(record);
        const verdict = ctx.verifyLoginAttempt(finish, challenge, record === null ? undefined : json, nowSecs());
        try {
          unlock = verdict.unlock;
          userId = verdict.userIdOrThrow();
        } finally {
          verdict.free();
        }
        // `verifyLoginAttempt` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        verifiedJson = json;
        // The session below is bound to this revision (R3 I1).
        verifiedRev = record.record_rev;
      } catch (e) {
        if (classify(e).status === 401) {
          // Every counted rejection makes the same one reset-entry write (D-093); only a correct
          // proof for a locked record, under the address's cap, issues a token and a mail.
          await unlockStep(c, username, record, unlock);
          // A counted rejection at the threshold locks the record, known name or not (D-041).
          if (attempt.lockIfRejected) await users.lock(username, rfc3339(nowSecs()));
        }
        throw e;
      }
      await limits.recordSuccess(username);

      const decision = await onPrimaryAuthSuccess({ userId, username });
      if (decision === "require_second_factor") {
        emit(c, "second_factor_required", { userId });
        res.status(200).json({ status: "second_factor_required" });
        return;
      }
      if (decision !== "done") throw new Fault(500, "internal_error", "bad onPrimaryAuthSuccess result");

      // A record older than the defaults is offered an upgrade (SPEC §9.5): its own challenge,
      // usable only with the session this login creates.
      const params = ctx.upgradeParams(verifiedJson);
      let upgrade: Record<string, unknown> | undefined;
      if (params !== undefined) {
        const { kdf, mode } = JSON.parse(params) as { kdf: unknown; mode: string };
        const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
        const offer = { id: randomB64(16), nonce: randomB64(32), username, purpose: "upgrade" as const, expiresAt };
        await challenges.put(offer);
        upgrade = { kdf, mode, challenge_id: offer.id, nonce: offer.nonce, expires_at: rfc3339(expiresAt) };
      }

      // A fresh token on every login; a session the browser already had is revoked.
      const previous = sessionTokenHash(readSessionCookie(req.headers.cookie, cookieName) ?? "");
      if (previous !== null) await sessions.revoke(previous);
      const cookie = await newSessionAt(userId, verifiedRev);
      emit(c, "ok", { userId });
      res.setHeader("Set-Cookie", cookie);
      res.status(200).json(upgrade === undefined ? { status: "ok" } : { status: "ok", upgrade });
    } finally {
      challenge?.free();
      finish.free();
    }
  });

  // POST /password/change/start (SPEC §9.3, OQ-8): a change-password challenge for the session's
  // user, in the login/start shape.
  post("/password/change/start", "password_change_start", async (body, c, req, res) => {
    decodePasswordChangeStartRequest(body);
    const userId = await sessionUser(req, c);
    const stored = await sessionRecord(userId);
    const username = stored.username;
    const params = JSON.parse(ctx.loginStartParams(username, JSON.stringify(stored))) as StartParams;
    const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
    const challenge = {
      id: randomB64(16),
      nonce: randomB64(32),
      username,
      purpose: "change-password" as const,
      expiresAt,
    };
    await challenges.put(challenge);
    emit(c, "ok");
    res.status(200).json(startBody(challenge.id, challenge.nonce, params, expiresAt));
  });

  // POST /password/change (SPEC §9.3, §8.5, §10.4): verify against the current record, swap it
  // with one compare-and-swap, revoke every session, issue a new one.
  post("/password/change", "password_change", async (body, c, req, res) => {
    // `new` first: an invalid one is a 400 that consumes nothing (SPEC §8.5).
    const change: PasswordChange = ctx.decodePasswordChangeRequest(body);
    let challenge: StoredChallenge | undefined;
    try {
      const userId = await sessionUser(req, c);
      const username = (await sessionRecord(userId)).username;
      const stored = await challenges.consume(change.challengeId);
      if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
      challenge = schnorrChallenge(stored);
      ctx.checkChangeChallenge(change, challenge, username, nowSecs());
      // Every proof verification counts, so a stolen session gets no free guesses (SPEC §10.4).
      const attempt = await limits.beginAttempt(username, nowSecs());
      if (attempt.kind === "limited") {
        throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
      }
      let expectedRev: number;
      try {
        // The record as it is now; its `record_rev` is the compare-and-swap key.
        const record = await users.findByUserId(userId);
        ctx.verifyChangeProof(
          change,
          challenge,
          username,
          record === null ? undefined : JSON.stringify(record),
          nowSecs(),
        );
        // `verifyChangeProof` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        expectedRev = record.record_rev;
      } catch (e) {
        if (attempt.lockIfRejected && classify(e).status === 401) {
          await users.lock(username, rfc3339(nowSecs()));
        }
        throw e;
      }
      await limits.recordSuccess(username);
      const next = JSON.parse(change.newRecord) as NewCredentials;
      if (!(await users.swapCredentials(userId, expectedRev, next, rfc3339(nowSecs())))) {
        throw new Fault(409, "conflict", "record changed since verification");
      }
      // Every session of the user ends, this one included; this browser gets a new token (M8),
      // bound to the revision just written, so a reset landing now still ends it (R3 I1).
      await revokeAllAfterSwap(userId);
      const cookie = await newSessionAt(userId, expectedRev + 1);
      emit(c, "ok");
      res.setHeader("Set-Cookie", cookie);
      res.status(200).json({ status: "ok" });
    } finally {
      challenge?.free();
      change.free();
    }
  });

  // POST /upgrade (SPEC §9.5, §9.6, §8.5, §10.4). Proof form: verify the old key against the
  // current record, swap it with one compare-and-swap. Token form (a `legacy-bcrypt` record):
  // consume the token and swap in one update. Sessions stay (the password did not change).
  post("/upgrade", "upgrade", async (body, c, req, res) => {
    // `new` first: an invalid one is a 400 that consumes nothing (SPEC §8.5).
    const up: Upgrade = ctx.decodeUpgradeRequest(body);
    let challenge: StoredChallenge | undefined;
    try {
      // OQ-10: the session the offering login created (its user's challenge or token, below).
      const userId = await sessionUser(req, c);
      if (up.form === "token") {
        // Without the lazy migration no token was ever issued (R3 I5, D-060).
        if (!legacyEnabled) throw new Fault(401, "invalid_credentials", "legacy migration not enabled");
        // SPEC §9.6 step 4: bound to this user; consumed in the same update that swaps the
        // record to schnorr-v1 and deletes the bcrypt hash.
        const next = JSON.parse(up.newRecord) as SchnorrCredentials;
        if (!(await users.upgradeLegacy(userId, up.tokenHash, next, rfc3339(nowSecs())))) {
          throw new Fault(401, "invalid_credentials", "unknown, used or expired upgrade token");
        }
        emit(c, "ok");
        res.status(200).json({ status: "ok" });
        return;
      }
      const username = (await sessionRecord(userId)).username;
      const stored = await challenges.consume(up.challengeId);
      if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
      challenge = schnorrChallenge(stored);
      ctx.checkUpgradeChallenge(up, challenge, username, nowSecs());
      // Every proof verification counts (SPEC §10.4).
      const attempt = await limits.beginAttempt(username, nowSecs());
      if (attempt.kind === "limited") {
        throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
      }
      let expectedRev: number;
      try {
        // The record as it is now; its `record_rev` is the compare-and-swap key.
        const record = await users.findByUserId(userId);
        ctx.verifyUpgradeProof(up, challenge, username, record === null ? undefined : JSON.stringify(record), nowSecs());
        // `verifyUpgradeProof` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        expectedRev = record.record_rev;
      } catch (e) {
        if (attempt.lockIfRejected && classify(e).status === 401) {
          await users.lock(username, rfc3339(nowSecs()));
        }
        throw e;
      }
      await limits.recordSuccess(username);
      const next = JSON.parse(up.newRecord) as NewCredentials;
      if (!(await users.swapCredentials(userId, expectedRev, next, rfc3339(nowSecs())))) {
        throw new Fault(409, "conflict", "record changed since verification");
      }
      emit(c, "ok");
      res.status(200).json({ status: "ok" });
    } finally {
      challenge?.free();
      up.free();
    }
  });

  // POST /legacy/login (SPEC §9.6 lazy path, D-024, D-054): an imported account's password,
  // once; on success a session and a token-authorized upgrade offer. Mounted only with
  // `legacy.enabled` (R3 I5, D-060).
  if (legacyEnabled) post("/legacy/login", "legacy_login", async (body, c, req, res) => {
    await takeIpToken("legacy_login", c);
    // A process-wide slot for the synchronous bcrypt below, before anything depends on the
    // username: over the cap, the same 429 for everyone (D-060).
    if (legacyInFlight >= LEGACY_MAX_IN_FLIGHT) {
      throw new Fault(429, "rate_limited", "legacy checks at capacity", LEGACY_RETRY_AFTER_SECS);
    }
    legacyInFlight++;
    let slot = true;
    const releaseSlot = (): void => {
      if (slot) {
        slot = false;
        legacyInFlight--;
      }
    };
    try {
      await legacyLogin(body, c, req, res, releaseSlot);
    } finally {
      releaseSlot();
    }
  });

  /** `legacy/login` after the per-IP bucket and the slot; calls `releaseSlot` after bcrypt. */
  async function legacyLogin(
    body: Uint8Array,
    c: Ctx,
    req: Request,
    res: Response,
    releaseSlot: () => void,
  ): Promise<void> {
    let login: LegacyLogin;
    try {
      // The password goes into WASM (wiped there); never a JS string here.
      login = decodeLegacyLoginRequest(body);
    } finally {
      // Best effort: the body copies JS holds (the parser's chunks are not reachable).
      body.fill(0);
      if (Buffer.isBuffer(req.body)) req.body.fill(0);
    }
    try {
      const username = login.username;
      c.userRef = ctx.logUserRef(username);
      // Counted exactly as `login/finish` (SPEC §9.6, §10.4).
      const attempt = await limits.beginAttempt(username, nowSecs());
      if (attempt.kind === "limited") {
        throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
      }
      let userId: string;
      let verifiedRev: number;
      try {
        // One stringify and one record parse on both paths; one bcrypt (dummy or real).
        const record = await users.findByUsername(username);
        try {
          userId = ctx.verifyLegacyLogin(login, record === null ? undefined : JSON.stringify(record));
        } finally {
          releaseSlot();
        }
        // `verifyLegacyLogin` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        // The session below is bound to this revision (R3 I1).
        verifiedRev = record.record_rev;
      } catch (e) {
        if (attempt.lockIfRejected && classify(e).status === 401) {
          await users.lock(username, rfc3339(nowSecs()));
        }
        throw e;
      }
      await limits.recordSuccess(username);

      const decision = await onPrimaryAuthSuccess({ userId, username });
      if (decision !== "done" && decision !== "require_second_factor") {
        throw new Fault(500, "internal_error", "bad onPrimaryAuthSuccess result");
      }

      // The upgrade token (SPEC §9.6 step 3): its hash on the record, bound to this user. Issued
      // with a second factor too (R3 I3, D-058), or such accounts would never migrate; it is
      // usable only under the token user's session, which the second factor has to create.
      const t = nowSecs();
      const token = newVerificationToken();
      const expiresAt = rfc3339(t + UPGRADE_TOKEN_TTL_SECS);
      if (!(await users.setUpgradeToken(userId, { tokenHash: token.hash, expiresAt }, rfc3339(t)))) {
        throw new Fault(409, "conflict", "record changed since the password check");
      }
      const upgrade = {
        kdf: JSON.parse(ctx.defaultKdf) as unknown,
        upgrade_token: token.value,
        expires_at: expiresAt,
        mode: "schnorr-v1",
      };
      if (decision === "require_second_factor") {
        emit(c, "second_factor_required", { userId });
        res.status(200).json({ status: "second_factor_required", upgrade });
        return;
      }

      const previous = sessionTokenHash(readSessionCookie(req.headers.cookie, cookieName) ?? "");
      if (previous !== null) await sessions.revoke(previous);
      const cookie = await newSessionAt(userId, verifiedRev);
      emit(c, "ok", { userId });
      res.setHeader("Set-Cookie", cookie);
      res.status(200).json({ status: "ok", upgrade });
    } finally {
      login.free();
    }
  }

  // The OPAQUE routes (SPEC §11, D-063), only with `opaqueServerSetup`.
  if (opaqueEnabled) {
    // POST /opaque/register/start: the OPRF evaluation; stateless. The account's key only for a
    // free or pending name, a per-name fake key for a taken one (R4 C1, D-066).
    post("/opaque/register/start", "opaque_register_start", async (body, c, _req, res) => {
      await takeIpToken("opaque_register_start", c);
      const start = decodeOpaqueRegisterStartRequest(body);
      try {
        c.userRef = ctx.logUserRef(start.username);
        // One read and one stringify on every path; WASM parses the record or the template.
        const stored = await users.findByUsername(start.username);
        const response = ctx.opaqueRegisterStart(start, stored === null ? undefined : JSON.stringify(stored));
        emit(c, "ok");
        res.status(200).json({ response });
      } finally {
        start.free();
      }
    });

    // POST /opaque/password/reset/start (SPEC §9.4, §11, R4 C1, D-066): the OPRF evaluation for a
    // reset, under the key of the live token's account; the token is not consumed.
    post("/opaque/password/reset/start", "opaque_reset_start", async (body, c, _req, res) => {
      await takeIpToken("opaque_reset_start", c);
      const start = decodeOpaqueResetStartRequest(body);
      try {
        const userId = await users.findResetUser(start.tokenHash, rfc3339(nowSecs()));
        if (userId === null) throw new Fault(401, "invalid_credentials", "unknown, used or expired reset token");
        const record = await users.findByUserId(userId);
        if (record === null) throw new Fault(401, "invalid_credentials", "reset token's account no longer exists");
        const response = ctx.opaqueResetStart(start, record.username);
        // No `user_ref` or `user_id`, as `reset_complete` (SPEC §10.6).
        emit(c, "ok");
        res.status(200).json({ response });
      } finally {
        start.free();
      }
    });

    // POST /opaque/register/finish: `register` with an `opaque-v1` record (SPEC §9.1).
    post("/opaque/register/finish", "opaque_register_finish", async (body, c, _req, res) => {
      await takeIpToken("register", c);
      const reg = JSON.parse(ctx.decodeOpaqueRegisterFinishRequest(body)) as Pick<UserRecordDoc, "username" | "email"> & {
        opaque_record: string;
      };
      await registerPending(c, res, reg, { mode: "opaque-v1", opaque_record: reg.opaque_record });
    });

    // POST /opaque/login/start: counted here (D-063); the record's or the dummy's response.
    post("/opaque/login/start", "opaque_login_start", async (body, c, _req, res) => {
      // Its own bucket: the client already spent a `login_start` token on `/login/start` (R4 M2).
      await takeIpToken("opaque_login_start", c);
      const start = decodeOpaqueLoginStartRequest(body);
      try {
        const username = start.username;
        c.userRef = ctx.logUserRef(username);
        // The response lets the client test its password offline, so this is the guess.
        const attempt = await limits.beginAttempt(username, nowSecs());
        if (attempt.kind === "limited") {
          throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
        }
        // Lock first: the locked record is then answered from the dummy (D-063).
        if (attempt.lockIfRejected) await users.lock(username, rfc3339(nowSecs()));
        const stored = await users.findByUsername(username);
        const json = JSON.stringify(stored);
        const started = ctx.opaqueLoginStart(start, stored === null ? undefined : json);
        try {
          const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
          const challenge: StoredChallengeDoc = {
            // The sealed state opens only under this id (R4 I1, D-067).
            id: started.challengeId,
            nonce: randomB64(32),
            username,
            purpose: "opaque-login",
            expiresAt,
            opaque: { state: started.state, recordRev: stored === null ? null : stored.record_rev },
          };
          await challenges.put(challenge);
          emit(c, "ok");
          res.status(200).json({ challenge_id: challenge.id, response: started.response, expires_at: rfc3339(expiresAt) });
        } finally {
          started.free();
        }
      } finally {
        start.free();
      }
    });

    // POST /opaque/login/finish: the client's MAC; a session as `login/finish`.
    post("/opaque/login/finish", "opaque_login_finish", async (body, c, req, res) => {
      const finish = decodeOpaqueLoginFinishRequest(body);
      try {
        const username = finish.username;
        c.userRef = ctx.logUserRef(username);
        const stored = await challenges.consume(finish.challengeId);
        if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
        if (stored.opaque === undefined) {
          throw new Fault(401, "invalid_credentials", "challenge issued for another purpose");
        }
        // One stringify and one record parse on both paths (R2 I1).
        const record = await users.findByUsername(username);
        const json = JSON.stringify(record);
        const userId = ctx.verifyOpaqueLogin(
          finish,
          stored.id,
          stored.username,
          stored.purpose,
          stored.expiresAt,
          stored.opaque.state,
          stored.opaque.recordRev,
          record === null ? undefined : json,
          nowSecs(),
        );
        // `verifyOpaqueLogin` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        // The MAC was checked against the record read at start; a swap since then ends it here.
        if (record.record_rev !== stored.opaque.recordRev) {
          throw new Fault(401, "invalid_credentials", "record changed since login start");
        }
        await limits.recordSuccess(username);

        const decision = await onPrimaryAuthSuccess({ userId, username });
        if (decision === "require_second_factor") {
          emit(c, "second_factor_required", { userId });
          res.status(200).json({ status: "second_factor_required" });
          return;
        }
        if (decision !== "done") throw new Fault(500, "internal_error", "bad onPrimaryAuthSuccess result");

        const previous = sessionTokenHash(readSessionCookie(req.headers.cookie, cookieName) ?? "");
        if (previous !== null) await sessions.revoke(previous);
        // Bound to the revision the MAC was verified against (R3 I1).
        const cookie = await newSessionAt(userId, record.record_rev);
        emit(c, "ok", { userId });
        res.setHeader("Set-Cookie", cookie);
        res.status(200).json({ status: "ok" });
      } finally {
        finish.free();
      }
    });

    // POST /opaque/password/change/start (SPEC §9.3, §11, D-064): an OPAQUE login start for the
    // session user's current password, counted here as `opaque/login/start`, plus the OPRF
    // evaluation of the new password.
    post("/opaque/password/change/start", "opaque_password_change_start", async (body, c, req, res) => {
      const start = decodeOpaquePasswordChangeStartRequest(body);
      try {
        const userId = await sessionUser(req, c);
        const username = (await sessionRecord(userId)).username;
        // The response lets the client test its password offline, so this is the guess (D-063).
        const attempt = await limits.beginAttempt(username, nowSecs());
        if (attempt.kind === "limited") {
          throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
        }
        // Lock first: the locked record is then answered from the dummy (D-063).
        if (attempt.lockIfRejected) await users.lock(username, rfc3339(nowSecs()));
        const stored = await users.findByUserId(userId);
        const started = ctx.opaqueChangeStart(start, username, stored === null ? undefined : JSON.stringify(stored));
        try {
          const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
          const challenge: StoredChallengeDoc = {
            id: started.challengeId,
            nonce: randomB64(32),
            username,
            purpose: "opaque-change",
            expiresAt,
            opaque: { state: started.state, recordRev: stored === null ? null : stored.record_rev },
          };
          await challenges.put(challenge);
          emit(c, "ok");
          res.status(200).json({
            challenge_id: challenge.id,
            response: started.response,
            registration_response: started.registrationResponse,
            expires_at: rfc3339(expiresAt),
          });
        } finally {
          started.free();
        }
      } finally {
        start.free();
      }
    });

    // POST /opaque/password/change (SPEC §9.3, §11, D-064): the client's MAC for the current
    // password, then the new `opaque_record` swapped in with one compare-and-swap; every session
    // revoked, a new one for this browser.
    post("/opaque/password/change", "opaque_password_change", async (body, c, req, res) => {
      // `upload` first: an invalid one is a 400 that consumes nothing (SPEC §8.5).
      const change: OpaquePasswordChange = ctx.decodeOpaquePasswordChangeRequest(body);
      try {
        const userId = await sessionUser(req, c);
        const username = (await sessionRecord(userId)).username;
        const stored = await challenges.consume(change.challengeId);
        if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
        if (stored.opaque === undefined) {
          throw new Fault(401, "invalid_credentials", "challenge issued for another purpose");
        }
        // The record as it is now (one stringify and one record parse on both paths).
        const record = await users.findByUserId(userId);
        ctx.verifyOpaqueChange(
          change,
          username,
          stored.id,
          stored.username,
          stored.purpose,
          stored.expiresAt,
          stored.opaque.state,
          stored.opaque.recordRev,
          record === null ? undefined : JSON.stringify(record),
          nowSecs(),
        );
        // `verifyOpaqueChange` never accepts a missing record.
        if (record === null) throw new Fault(500, "internal_error", "verified without a record");
        // The MAC was checked against the record read at start; a swap since then ends it here.
        if (record.record_rev !== stored.opaque.recordRev) {
          throw new Fault(401, "invalid_credentials", "record changed since change start");
        }
        await limits.recordSuccess(username);
        const next = JSON.parse(change.newRecord) as NewCredentials;
        if (!(await users.swapCredentials(userId, record.record_rev, next, rfc3339(nowSecs())))) {
          throw new Fault(409, "conflict", "record changed since verification");
        }
        // As `password/change` (M8, R3 I1): every session ends; this browser gets a new token
        // bound to the revision just written.
        await revokeAllAfterSwap(userId);
        const cookie = await newSessionAt(userId, record.record_rev + 1);
        emit(c, "ok");
        res.setHeader("Set-Cookie", cookie);
        res.status(200).json({ status: "ok" });
      } finally {
        change.free();
      }
    });

    // POST /opaque/password/reset/complete (SPEC §9.4, §11, D-064): `password/reset/complete` with
    // an OPAQUE `upload` (made through `/opaque/password/reset/start`, R4 C1).
    post("/opaque/password/reset/complete", "opaque_reset_complete", async (body, c, req, res) => {
      // `upload` first: an invalid one is a 400 that does not consume the token (SPEC §8.5).
      const reset: OpaqueResetComplete = ctx.decodeOpaqueResetCompleteRequest(body);
      try {
        await completeReset(c, req, res, reset.tokenHash, JSON.parse(reset.newRecord) as NewCredentials);
      } finally {
        reset.free();
      }
    });
  }

  /**
   * `login/finish`'s unlock step (SPEC §10.2, §10.4, D-093), run on every counted 401: a fresh
   * reset token on every path, then one `issueUnlock` on the record's address entry (issuing for
   * the account only when `unlock` is set and the address is under the reset cap) or, without a
   * record, on the username's own entry (`unknown/<user_ref>`, never an address). An issued token
   * queues the `unlock_account` mail. Nothing here changes the answer, its headers or the log.
   */
  async function unlockStep(c: Ctx, username: string, record: UserRecordDoc | null, unlock: boolean): Promise<void> {
    const t = nowSecs();
    const expiresAt = rfc3339(t + RESET_TTL_SECS);
    const token = newVerificationToken();
    const key = record === null ? `unknown/${c.userRef ?? ctx.logUserRef(username)}` : record.email;
    const owner = record !== null && unlock ? record.user_id : null;
    const issued = await users.issueUnlock(key, owner, { tokenHash: token.hash, expiresAt }, rfc3339(t));
    if (issued && record !== null) {
      mails.push({
        kind: "unlock_account",
        to: record.email,
        username: record.username,
        link: `${resetUrl}#${resetFragment(token.value, record.username)}`,
        expiresAt,
      });
    }
  }

  // POST /password/reset/request (SPEC §8.4, §9.4, §10.3, §10.4): always 202 check_email; the
  // same work on every path; a mail only when a token was issued (D-052).
  post("/password/reset/request", "reset_request", async (body, c, _req, res) => {
    await takeIpToken("reset_request", c);
    const email = decodeResetRequest(body);
    c.userRef = ctx.logEmailRef(email);
    const t = nowSecs();
    const expiresAt = rfc3339(t + RESET_TTL_SECS);
    // Drawn on every path (equal work); only an issued token is ever mailed.
    const token = newVerificationToken();
    const issue = await users.issueReset(email, { tokenHash: token.hash, expiresAt }, rfc3339(t));
    if (issue.kind === "issued") {
      mails.push({
        kind: "reset_password",
        to: email,
        username: issue.username,
        link: `${resetUrl}#${resetFragment(token.value, issue.username)}`,
        expiresAt,
      });
    }
    emit(c, "check_email");
    res.status(202).json({ status: "check_email" });
  });

  // POST /password/reset/complete (SPEC §8.4, §9.4, OQ-21, OQ-22): replaces the record, makes it
  // active, revokes every session; no session is created.
  post("/password/reset/complete", "reset_complete", async (body, c, req, res) => {
    // `new` first: an invalid one is a 400 that does not consume the token (SPEC §8.5).
    const reset: ResetComplete = ctx.decodeResetCompleteRequest(body);
    try {
      await completeReset(c, req, res, reset.tokenHash, JSON.parse(reset.newRecord) as NewCredentials);
    } finally {
      reset.free();
    }
  });

  /**
   * `password/reset/complete`'s path from the token on (SPEC §9.4), shared with
   * `opaque/password/reset/complete` (D-064): `next` is the validated new credentials of either
   * kind, and the record becomes that kind.
   */
  async function completeReset(c: Ctx, req: Request, res: Response, tokenHash: string, next: NewCredentials): Promise<void> {
    const at = rfc3339(nowSecs());
    // Reject a stale client or mismatched reset before using up a valid link.
    if (!("opaque_record" in next) && options.opaqueServerSetup !== undefined) {
      const owner = await users.findResetUser(tokenHash, at);
      if (owner !== null && (await users.findByUserId(owner))?.mode === "opaque-v1") {
        throw new Fault(409, "conflict", "reset requires OPAQUE");
      }
    }
    const userId = await users.consumeReset(tokenHash, at);
    if (userId === null) throw new Fault(401, "invalid_credentials", "unknown, used or expired reset token");
    const record = await users.findByUserId(userId);
    if (record === null) throw new Fault(401, "invalid_credentials", "reset token's account no longer exists");
    // Recheck against the exact revision used by the compare-and-swap.
    if (record.mode === "opaque-v1" && !("opaque_record" in next)) {
      throw new Fault(409, "conflict", "reset requires OPAQUE");
    }
    if (!(await users.resetCredentials(userId, record.record_rev, next, at))) {
      throw new Fault(409, "conflict", "record changed since the token was consumed");
    }
    // Reset is the email flow that unlocks the account (SPEC §10.4).
    await limits.recordSuccess(record.username);
    await revokeAllAfterSwap(userId);
    // No `user_id`: this is not an authentication (SPEC §10.6), as for `verify`.
    emit(c, "ok");
    // This browser's session (if any) was just revoked: clear its cookie too (R2 M5).
    if (readSessionCookie(req.headers.cookie, cookieName) !== null) res.append("Set-Cookie", clearedSessionCookie(cookieName));
    res.status(200).json({ status: "ok" });
  }

  // Body-reader failures (size, encoding, aborted): the request is malformed (SPEC §8.5).
  const onError: ErrorRequestHandler = (err: unknown, _req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const c = (res.locals["unsaidCtx"] as Ctx | undefined) ?? { event: "register", ip: undefined };
    const status = (err as { status?: unknown }).status;
    const isClient = typeof status === "number" && status >= 400 && status < 500;
    fail(res, c, isClient ? new Fault(400, "invalid_request", "unreadable body") : err);
  };
  app.use(onError);

  app.revokeSession = async (req: Request, res: Response): Promise<void> => {
    const hash = sessionTokenHash(readSessionCookie(req.headers.cookie, cookieName) ?? "");
    if (hash !== null) await sessions.revoke(hash);
    res.append("Set-Cookie", clearedSessionCookie(cookieName));
  };
  app.revokeAllSessions = (userId: string): Promise<number> => sessions.revokeAllForUser(userId);
  app.mailIdle = (): Promise<void> => mails.idle();
  let closed: Promise<void> | undefined;
  app.close = (): Promise<void> => {
    routerClosed = true;
    closed ??= (async () => {
      const verifier = await policyVerifier?.catch(() => undefined);
      await verifier?.destroy();
    })();
    return closed;
  };

  return app;
}

/**
 * Express middleware that admits only requests with a live session (SPEC §10.5) and sets
 * `req.unsaidSession`. Anything else is the uniform `401 {"error":"invalid_credentials"}`.
 * Without an argument it uses the router mounted on the same app; if several are mounted there,
 * every request is a 500 (pass the router).
 */
export function requireSession(router?: UnsaidRouter): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    let session: UnsaidSession | null;
    try {
      session = await readSession(req, res, router);
    } catch (e) {
      next(e);
      return;
    }
    if (session === null) {
      res.status(401).json({ error: "invalid_credentials" });
      return;
    }
    req.unsaidSession = session;
    next();
  };
}

/**
 * The request's live session (SPEC §10.5), or `null`; the lookup behind `requireSession()`, for
 * other integrations such as `passport-unsaid` (S34). Reading it extends the session's idle
 * deadline. On `null` it sets `Cache-Control: no-store` and clears a dead session cookie
 * (expired, revoked, malformed; R2 M5) on `res`, and the caller answers the uniform 401 (SPEC
 * §10.1); it never says why. Without `router` it uses the router mounted on `req.app`, and
 * rejects if there is none or more than one (R8 M6).
 */
export async function readSession(req: Request, res: Response, router?: UnsaidRouter): Promise<UnsaidSession | null> {
  const h = router !== undefined ? handles.get(router) : mounted.get(req.app);
  if (h === undefined) {
    throw new Error(router !== undefined ? "not an unsaidRouter" : "no unsaidRouter is mounted on this app");
  }
  if (h === AMBIGUOUS) {
    throw new Error("several unsaidRouters are mounted on this app: pass the router to requireSession() / readSession()");
  }
  const hash = sessionTokenHash(readSessionCookie(req.headers.cookie, h.cookieName) ?? "");
  const userId = hash === null ? null : await h.sessions.touch(hash, h.now(), h.idleMs);
  if (userId === null) {
    res.setHeader("Cache-Control", "no-store");
    // A dead cookie is cleared, so the browser stops sending it and paying a store lookup per
    // request (R2 M5).
    if (req.headers.cookie?.includes(`${h.cookieName}=`)) {
      res.append("Set-Cookie", clearedSessionCookie(h.cookieName));
    }
    return null;
  }
  return { userId };
}
