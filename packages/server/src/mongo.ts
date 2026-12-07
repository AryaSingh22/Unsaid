// MongoDB implementations of the store interfaces (SPEC §10.4, §10.5, §10.7, D-041, D-044).
//
// Every state change that must be atomic is one single-document operation: `findOneAndDelete`
// for challenges, an aggregation-pipeline `findOneAndUpdate` for the account counter and the IP
// buckets, a filtered `updateOne` for `lock`. Expired challenges, sessions, idle buckets and
// account counters 30 days after their last counted attempt (D-048) are removed by TTL indexes; the router still checks every deadline against its own clock, because
// the TTL monitor runs only about once a minute.
//
// Those guarantees also need durable writes and fresh reads, so every collection is opened with
// `COLLECTION_OPTIONS` (R2 I2, D-047) whatever the `MongoClient` or connection string says.

import { MongoServerError, ReadPreference, type Collection, type CollectionOptions, type Db } from "mongodb";
import { accountCounterTtlSecs, backoffSecs, lockAfterFailures } from "unsaid-wasm";

import type {
  Admission,
  Attempt,
  ChallengePurpose,
  ChallengeStore,
  IpEndpoint,
  IpRate,
  NewSession,
  RateLimitStore,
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
 * A `users` document: the SPEC §7 record plus `last_register_attempt`, which `register` sets on
 * both paths so a taken name writes (and waits for replication) like a free one (R2 I1). It is
 * projected out of every read, so the router only ever sees the record.
 */
interface UserRow extends UserRecordDoc {
  last_register_attempt?: string;
}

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
    return this.col.findOne<UserRecordDoc>(
      { username },
      { projection: { _id: 0, last_register_attempt: 0 } },
    );
  }

  async insertIfAbsent(record: UserRecordDoc): Promise<boolean> {
    await this.ready;
    try {
      // One upsert that writes on both paths (SPEC §10.3, R2 I1): a free name inserts the
      // record, a taken one only stamps `last_register_attempt`; the record is unchanged.
      const r = await this.col.updateOne(
        { username: record.username },
        { $setOnInsert: { ...record }, $set: { last_register_attempt: record.created_at } },
        { upsert: true },
      );
      return r.upsertedCount === 1;
    } catch (e) {
      // Two concurrent upserts of a new name: the unique index lets exactly one win.
      if (isDuplicateKey(e)) return false;
      throw e;
    }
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
