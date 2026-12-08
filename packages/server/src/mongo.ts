// MongoDB implementations of the store interfaces (SPEC §9.1, §10.4, §10.5, §10.7, D-041, D-044,
// D-050).
//
// Every state change that must be atomic is one single-document operation: `findOneAndDelete`
// for challenges, an aggregation-pipeline `findOneAndUpdate` for the account counter and the IP
// buckets, a filtered `updateOne` for `lock` and for the password-change compare-and-swap
// (`swapCredentials`, filtered on `record_rev`), a filtered `findOneAndUpdate` for `activate`.
// `registerPending` spans up to two records (the name's and the address's), so it reads both,
// decides, and writes with filters that re-check what it read; the unique `username` and `email`
// indexes turn any race into a retry. Expired challenges, sessions, idle buckets, pending
// records (24 h) and account counters 30 days after their last counted attempt (D-048) are
// removed by TTL indexes; the router and the stores still check every deadline against their
// own clock, because the TTL monitor runs only about once a minute.
//
// Those guarantees also need durable writes and fresh reads, so every collection is opened with
// `COLLECTION_OPTIONS` (R2 I2, D-047) whatever the `MongoClient` or connection string says.

import {
  MongoServerError,
  ReadPreference,
  type AnyBulkWriteOperation,
  type Collection,
  type CollectionOptions,
  type Db,
} from "mongodb";
import { accountCounterTtlSecs, backoffSecs, lockAfterFailures } from "unsaid-wasm";

import type {
  Admission,
  Attempt,
  ChallengePurpose,
  ChallengeStore,
  IpEndpoint,
  IpRate,
  NewCredentials,
  NewSession,
  PendingVerification,
  RateLimitStore,
  RegisterOutcome,
  SessionStore,
  StoredChallengeDoc,
  UnsaidStores,
  UserRecordDoc,
  UserStore,
} from "./stores.js";

/** Options of {@link mongoStores}. */
export interface MongoStoresOptions {
  /** Prefix of every collection name. Default `"unsaid_"`. */
  collectionPrefix?: string;
}

/** The stores plus `ready`, which settles once every index exists. */
export interface MongoStores extends UnsaidStores {
  /** Resolves when the indexes are created; every store call waits for it too. */
  readonly ready: Promise<void>;
}

/**
 * A `users` document: the SPEC §7 record plus fields the router never sees (projected out of
 * every read):
 * - `last_register_attempt`, which `register` sets on every path so a taken name writes (and
 *   waits for replication) like a free one (R2 I1);
 * - while `pending_verification`: `verify_token_hash` (SHA-256 of the emailed token) and
 *   `pending_expires_at`, the TTL index field (D-050).
 */
interface UserRow extends UserRecordDoc {
  last_register_attempt?: string;
  verify_token_hash?: string;
  pending_expires_at?: Date;
}

/** Fields of `UserRow` that are not part of the record. */
const HIDDEN_USER_FIELDS = { _id: 0, last_register_attempt: 0, verify_token_hash: 0, pending_expires_at: 0 } as const;

const PENDING = "pending_verification";

/**
 * Attempts of one `registerPending` when concurrent registrations of the same name or address
 * race (each round lets at least one writer win, so this bounds a burst of that many).
 */
const REGISTER_ATTEMPTS = 8;

/** `registerPending`'s write found the state changed since its read: read again. */
class LostRace extends Error {}

interface ChallengeRow {
  _id: string;
  nonce: string;
  username: string;
  purpose: ChallengePurpose;
  expires_at: Date;
}

interface SessionRow {
  _id: string;
  user_id: string;
  created_at: Date;
  absolute_expires_at: Date;
  idle_expires_at: Date;
  /** `min(absolute, idle)`: the TTL index field. */
  expires_at: Date;
}

interface AttemptRow {
  _id: string;
  failures: number;
  last_attempt: number;
  allowed: boolean;
  /** `last_attempt` + 30 days (D-048): the TTL index field. */
  expires_at: Date;
}

interface BucketRow {
  _id: string;
  level: number;
  updated: number;
  proceed: boolean;
  expires_at: Date;
}

/**
 * Options of every Unsaid collection (D-047). Majority writes: a consumed challenge, a counted
 * attempt or a `lock` survives a failover instead of being rolled back (a replayable challenge,
 * a lost count). Majority reads from the primary: an app-wide `secondaryPreferred` cannot hand
 * `login/finish` a stale `active` record after `lock`, or `login/start` a pre-change salt.
 */
export const COLLECTION_OPTIONS: Readonly<CollectionOptions> = Object.freeze<CollectionOptions>({
  writeConcern: { w: "majority" },
  readConcern: { level: "majority" },
  readPreference: ReadPreference.primary,
});

const DUPLICATE_KEY = 11000;

function isDuplicateKey(e: unknown): boolean {
  return e instanceof MongoServerError && e.code === DUPLICATE_KEY;
}

/** The backoff for 0…15 failures; 15 and more all wait the 900 s cap (D-041). */
const BACKOFF_CAP_INDEX = 15;
const BACKOFF_TABLE: readonly number[] = Array.from({ length: BACKOFF_CAP_INDEX + 1 }, (_, i) =>
  backoffSecs(i),
);
const LOCK_AFTER = lockAfterFailures();
/** An account counter's lifetime after its last counted attempt, seconds (D-048). */
const COUNTER_TTL_SECS = accountCounterTtlSecs();

/**
 * MongoDB stores for {@link UnsaidStores}. Collections: `users`, `challenges`, `sessions`,
 * `attempts`, `ip_buckets` (each with the prefix), each opened with {@link COLLECTION_OPTIONS}:
 * `w: "majority"`, `readConcern: "majority"`, `readPreference: "primary"`, overriding the
 * client's defaults (D-047). Index creation starts immediately; await `ready` at startup to fail
 * fast.
 */
export function mongoStores(db: Db, options: MongoStoresOptions = {}): MongoStores {
  const prefix = options.collectionPrefix ?? "unsaid_";
  const users = db.collection<UserRow>(`${prefix}users`, COLLECTION_OPTIONS);
  const challenges = db.collection<ChallengeRow>(`${prefix}challenges`, COLLECTION_OPTIONS);
  const sessions = db.collection<SessionRow>(`${prefix}sessions`, COLLECTION_OPTIONS);
  const attempts = db.collection<AttemptRow>(`${prefix}attempts`, COLLECTION_OPTIONS);
  const buckets = db.collection<BucketRow>(`${prefix}ip_buckets`, COLLECTION_OPTIONS);

  const ready = (async () => {
    await users.createIndex({ username: 1 }, { unique: true });
    await users.createIndex({ email: 1 }, { unique: true });
    // Sessions name their user by id (password change, SPEC §9.3).
    await users.createIndex({ user_id: 1 }, { unique: true });
    await users.createIndex(
      { verify_token_hash: 1 },
      { unique: true, partialFilterExpression: { verify_token_hash: { $type: "string" } } },
    );
    // Only pending records carry the field, so only they expire (SPEC §9.1 step 5).
    await users.createIndex({ pending_expires_at: 1 }, { expireAfterSeconds: 0 });
    await challenges.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await sessions.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await sessions.createIndex({ user_id: 1 });
    await buckets.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await attempts.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
  })();
  // Callers that never await `ready` still see the failure on their first store call.
  ready.catch(() => undefined);

  return {
    ready,
    users: new MongoUserStore(users, ready),
    challenges: new MongoChallengeStore(challenges, ready),
    sessions: new MongoSessionStore(sessions, ready),
    limits: new MongoRateLimitStore(attempts, buckets, ready),
  };
}

class MongoUserStore implements UserStore {
  constructor(
    private readonly col: Collection<UserRow>,
    private readonly ready: Promise<void>,
  ) {}

  async findByUsername(username: string): Promise<UserRecordDoc | null> {
    await this.ready;
    return this.col.findOne<UserRecordDoc>({ username }, { projection: HIDDEN_USER_FIELDS });
  }

  async findByUserId(userId: string): Promise<UserRecordDoc | null> {
    await this.ready;
    return this.col.findOne<UserRecordDoc>({ user_id: userId }, { projection: HIDDEN_USER_FIELDS });
  }

  async swapCredentials(userId: string, expectedRev: number, next: NewCredentials, now: string): Promise<boolean> {
    await this.ready;
    // One filtered single-document update: of two changes verified against the same revision,
    // exactly one matches (SPEC §9.3).
    const r = await this.col.updateOne(
      { user_id: userId, status: "active", record_rev: expectedRev },
      {
        $set: {
          salt: next.salt,
          kdf: next.kdf,
          public_key: next.public_key,
          mode: "schnorr-v1",
          record_version: 1,
          updated_at: now,
        },
        $inc: { record_rev: 1 },
      },
    );
    return r.matchedCount === 1;
  }

  async registerPending(record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome> {
    await this.ready;
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.registerOnce(record, pending);
      } catch (e) {
        // A concurrent registration of the same name or address got there first: re-read.
        if (attempt >= REGISTER_ATTEMPTS || !(e instanceof LostRace || isDuplicateKey(e))) throw e;
      }
    }
  }

  /**
   * One read and one two-operation ordered bulk write on every path (SPEC §10.3, R2 I1): the
   * read finds the records holding the name or the address; the write deletes the ones being
   * replaced (none on a taken path) and then inserts the new record (created) or stamps
   * `last_register_attempt` on the record that blocked it (taken).
   */
  private async registerOnce(record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome> {
    const now = new Date(record.created_at);
    const rows = await this.col
      .find(
        { $or: [{ username: record.username }, { email: record.email }] },
        { projection: { _id: 1, username: 1, email: 1, status: 1, pending_expires_at: 1 } },
      )
      .toArray();
    // A pending record past its deadline counts as absent, before the TTL monitor deletes it.
    const present = rows.filter(
      (r) => !(r.status === PENDING && r.pending_expires_at instanceof Date && r.pending_expires_at <= now),
    );
    const byEmail = present.find((r) => r.email === record.email);
    const byName = present.find((r) => r.username === record.username);
    let outcome: RegisterOutcome = "created";
    let blocker = byName;
    if (byEmail !== undefined && byEmail.status !== PENDING) {
      outcome = "email_taken";
      blocker = byEmail;
    } else if (byName !== undefined && (byName.status !== PENDING || byName.email !== record.email)) {
      outcome = "username_taken";
    }
    const stamp = { last_register_attempt: record.created_at };
    let write: AnyBulkWriteOperation<UserRow>;
    if (outcome === "created") {
      write = {
        updateOne: {
          filter: { username: record.username },
          update: {
            $setOnInsert: {
              ...record,
              verify_token_hash: pending.tokenHash,
              pending_expires_at: new Date(pending.expiresAt),
            },
            $set: stamp,
          },
          upsert: true,
        },
      };
    } else {
      // A taken outcome always has the record that blocked it.
      if (blocker === undefined) throw new LostRace();
      write = { updateOne: { filter: { _id: blocker._id }, update: { $set: stamp } } };
    }
    // Every row read on the created path is pending or expired (rules 1 and 2); the status filter
    // keeps a record that was activated meanwhile, and the insert then fails the unique index.
    const removable = outcome === "created" ? rows.map((r) => r._id) : [];
    const r = await this.col.bulkWrite(
      [{ deleteMany: { filter: { _id: { $in: removable }, status: PENDING } } }, write],
      { ordered: true },
    );
    if (outcome === "created" && r.upsertedCount !== 1) throw new LostRace();
    if (outcome !== "created" && r.matchedCount !== 1) throw new LostRace();
    return outcome;
  }

  async activate(tokenHash: string, now: string): Promise<string | null> {
    await this.ready;
    const row = await this.col.findOneAndUpdate(
      { verify_token_hash: tokenHash, status: PENDING, pending_expires_at: { $gt: new Date(now) } },
      {
        $set: { status: "active", updated_at: now },
        $inc: { record_rev: 1 },
        $unset: { verify_token_hash: "", pending_expires_at: "" },
      },
      { projection: { user_id: 1 } },
    );
    return row === null ? null : row.user_id;
  }

  async lock(username: string, now: string): Promise<void> {
    await this.ready;
    await this.col.updateOne(
      { username, status: "active" },
      { $set: { status: "locked", updated_at: now }, $inc: { record_rev: 1 } },
    );
  }
}

class MongoChallengeStore implements ChallengeStore {
  constructor(
    private readonly col: Collection<ChallengeRow>,
    private readonly ready: Promise<void>,
  ) {}

  async put(c: StoredChallengeDoc): Promise<void> {
    await this.ready;
    await this.col.insertOne({
      _id: c.id,
      nonce: c.nonce,
      username: c.username,
      purpose: c.purpose,
      expires_at: new Date(c.expiresAt * 1000),
    });
  }

  async consume(id: string): Promise<StoredChallengeDoc | null> {
    await this.ready;
    // Delete-on-read: of two concurrent finishes, exactly one gets the document (SPEC §10.7).
    const row = await this.col.findOneAndDelete({ _id: id });
    if (row === null) return null;
    return {
      id: row._id,
      nonce: row.nonce,
      username: row.username,
      purpose: row.purpose,
      expiresAt: Math.floor(row.expires_at.getTime() / 1000),
    };
  }
}

class MongoSessionStore implements SessionStore {
  constructor(
    private readonly col: Collection<SessionRow>,
    private readonly ready: Promise<void>,
  ) {}

  async create(s: NewSession): Promise<void> {
    await this.ready;
    await this.col.insertOne({
      _id: s.tokenHash,
      user_id: s.userId,
      created_at: new Date(s.createdAt),
      absolute_expires_at: new Date(s.absoluteExpiresAt),
      idle_expires_at: new Date(s.idleExpiresAt),
      expires_at: new Date(Math.min(s.absoluteExpiresAt, s.idleExpiresAt)),
    });
  }

  async touch(tokenHash: string, now: number, idleMs: number): Promise<string | null> {
    await this.ready;
    const at = new Date(now);
    const idle = new Date(now + idleMs);
    const row = await this.col.findOneAndUpdate(
      { _id: tokenHash, absolute_expires_at: { $gt: at }, idle_expires_at: { $gt: at } },
      [
        { $set: { idle_expires_at: { $min: ["$absolute_expires_at", { $literal: idle }] } } },
        { $set: { expires_at: "$idle_expires_at" } },
      ],
      { returnDocument: "after", projection: { user_id: 1 } },
    );
    return row === null ? null : row.user_id;
  }

  async revoke(tokenHash: string): Promise<void> {
    await this.ready;
    await this.col.deleteOne({ _id: tokenHash });
  }

  async revokeAllForUser(userId: string): Promise<number> {
    await this.ready;
    const r = await this.col.deleteMany({ user_id: userId });
    return r.deletedCount;
  }
}

class MongoRateLimitStore implements RateLimitStore {
  constructor(
    private readonly attempts: Collection<AttemptRow>,
    private readonly buckets: Collection<BucketRow>,
    private readonly ready: Promise<void>,
  ) {}

  async beginAttempt(username: string, now: number): Promise<Attempt> {
    await this.ready;
    const wait = { $arrayElemAt: [BACKOFF_TABLE, { $min: ["$failures", BACKOFF_CAP_INDEX] }] };
    // One atomic document update (D-041): check the backoff and, if none is active, count.
    const pipeline = [
      {
        $set: {
          failures: { $ifNull: ["$failures", 0] },
          last_attempt: { $ifNull: ["$last_attempt", 0] },
        },
      },
      // A counter with no counted attempt for 30 days starts from zero (D-048), even before the
      // TTL monitor deletes it.
      { $set: { expired: { $gte: [now, { $add: ["$last_attempt", COUNTER_TTL_SECS] }] } } },
      {
        $set: {
          failures: { $cond: ["$expired", 0, "$failures"] },
          last_attempt: { $cond: ["$expired", 0, "$last_attempt"] },
        },
      },
      { $unset: "expired" },
      { $set: { allowed: { $gte: [now, { $add: ["$last_attempt", wait] }] } } },
      {
        $set: {
          failures: { $cond: ["$allowed", { $add: ["$failures", 1] }, "$failures"] },
          last_attempt: { $cond: ["$allowed", { $max: ["$last_attempt", now] }, "$last_attempt"] },
        },
      },
      { $set: { expires_at: { $toDate: { $multiply: [{ $add: ["$last_attempt", COUNTER_TTL_SECS] }, 1000] } } } },
    ];
    const row = await upsertRetry(() =>
      this.attempts.findOneAndUpdate({ _id: username }, pipeline, {
        upsert: true,
        returnDocument: "after",
      }),
    );
    if (row === null) throw new Error("rate limiter returned no document");
    if (row.allowed) return { kind: "verify", lockIfRejected: row.failures >= LOCK_AFTER };
    const until = row.last_attempt + (BACKOFF_TABLE[Math.min(row.failures, BACKOFF_CAP_INDEX)] ?? 0);
    return { kind: "limited", retryAfterSecs: Math.max(1, until - now) };
  }

  async recordSuccess(username: string): Promise<void> {
    await this.ready;
    await this.attempts.deleteOne({ _id: username });
  }

  async recordRegistration(username: string, created: boolean): Promise<void> {
    await this.ready;
    // The same keyed delete on both paths; it matches only when `created` (D-041 (5)).
    await this.attempts.deleteOne({ _id: username, $expr: { $literal: created } });
  }

  async takeIpToken(endpoint: IpEndpoint, ipKey: string, now: number, rate: IpRate): Promise<Admission> {
    await this.ready;
    // Levels in units of 1/periodSecs token: exact integer refill (as `InMemoryRateLimiter`).
    const full = rate.capacity * rate.periodSecs;
    const perSec = rate.capacity;
    const cost = rate.periodSecs;
    const pipeline = [
      {
        $set: {
          // Both read the stored `updated`; a clock that went backwards refills nothing.
          level: {
            $min: [
              full,
              {
                $add: [
                  { $ifNull: ["$level", full] },
                  { $multiply: [{ $max: [0, { $subtract: [now, { $ifNull: ["$updated", now] }] }] }, perSec] },
                ],
              },
            ],
          },
          updated: { $max: [{ $ifNull: ["$updated", now] }, now] },
        },
      },
      { $set: { proceed: { $gte: ["$level", cost] } } },
      {
        $set: {
          level: { $cond: ["$proceed", { $subtract: ["$level", cost] }, "$level"] },
          // An untouched bucket is full again after one period; a missing bucket is a full one.
          expires_at: { $literal: new Date((now + rate.periodSecs) * 1000) },
        },
      },
    ];
    const row = await upsertRetry(() =>
      this.buckets.findOneAndUpdate({ _id: `${endpoint}|${ipKey}` }, pipeline, {
        upsert: true,
        returnDocument: "after",
      }),
    );
    if (row === null) throw new Error("rate limiter returned no document");
    if (row.proceed) return { kind: "proceed" };
    return { kind: "limited", retryAfterSecs: Math.ceil((cost - row.level) / perSec) };
  }
}

/** Two concurrent upserts of a new `_id` can race; the loser retries once as an update. */
async function upsertRetry<T>(op: () => Promise<T>): Promise<T> {
  try {
    return await op();
  } catch (e) {
    if (isDuplicateKey(e)) return op();
    throw e;
  }
}
