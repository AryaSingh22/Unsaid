// Storage interfaces of the Unsaid router (SPEC §10.4, §10.5, §10.7). `mongoStores` implements
// them on MongoDB; any other backend must keep the same atomicity, noted per method.

/** A stored user record (SPEC §7), exactly as `decodeUserRecord` accepts it. */
export interface UserRecordDoc {
  record_version: number;
  mode: string;
  username: string;
  user_id: string;
  salt: string;
  kdf: Record<string, unknown>;
  public_key: string;
  email: string;
  status: string;
  record_rev: number;
  created_at: string;
  updated_at: string;
}

/** User records, keyed by normalized username. */
export interface UserStore {
  /** The record of `username`, or `null`. The router decodes it strictly before use. */
  findByUsername(username: string): Promise<UserRecordDoc | null>;
  /**
   * Stores `record` unless its username is taken, as **one** atomic write on both paths
   * (SPEC §10.3): a taken name must cost a write too (same durability wait, R2 I1) and leave
   * the record unchanged. Resolves `true` if it was stored.
   */
  insertIfAbsent(record: UserRecordDoc): Promise<boolean>;
  /**
   * Locks `username` after too many failures (SPEC §10.4, D-041): an `active` record becomes
   * `locked`, `record_rev` + 1, `updated_at` = `now`. One keyed update; a missing, pending or
   * already-locked record is unchanged.
   */
  lock(username: string, now: string): Promise<void>;
}

/** What a challenge is for (the transcript purposes, SPEC §8.1). */
export type ChallengePurpose = "login" | "change-password" | "upgrade";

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

/** Endpoints with a per-IP token bucket (D-041). */
export type IpEndpoint = "register" | "login_start";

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
