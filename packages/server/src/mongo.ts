// MongoDB implementations of the store interfaces (SPEC §9.1, §9.4, §10.4, §10.5, §10.7, D-041,
// D-044, D-050, D-052).
//
// Every state change that must be atomic is one single-document operation: `findOneAndDelete`
// for challenges (an OPAQUE login's secret state rides on its challenge and is deleted with it,
// D-063), an aggregation-pipeline `findOneAndUpdate` for the account counter, the IP
// buckets and an address's reset entry (`issueReset`, and `login/finish`'s unlock step
// `issueUnlock`, D-093), a filtered `updateOne` for `lock`, for
// the password-change and reset compare-and-swaps (`swapCredentials`, `resetCredentials`,
// filtered on `record_rev`), for storing an upgrade token (`setUpgradeToken`) and for the legacy
// upgrade, which consumes the token, swaps the record and deletes the bcrypt hash in the same
// update (`upgradeLegacy`, SPEC §9.6), a filtered `findOneAndUpdate` for `activate` and
// `consumeReset`.
// `registerPending` spans up to two records (the name's and the address's), so it reads both,
// decides, and writes with filters that re-check what it read; the unique `username` and `email`
// indexes turn any race into a retry. Expired challenges, sessions, idle buckets, pending
// records (24 h), account counters 30 days after their last counted attempt (D-048) and reset
// entries once their mail window and tokens are over (D-052) are removed by TTL indexes; the router and the stores still check every deadline against their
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
import {
  accountCounterTtlSecs,
  backoffSecs,
  lockAfterFailures,
  registrationMailWindowSecs,
  registrationMailsPerWindow,
  resetMailWindowSecs,
  resetMailsPerWindow,
} from "@unsaid/wasm/node";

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
  ResetIssue,
  ResetToken,
  SchnorrCredentials,
  SessionStore,
  StoredChallengeDoc,
  UnsaidStores,
  UpgradeToken,
  UserRecordDoc,
  UserStore,
} from "./stores.js";
import { isOpaqueCredentials } from "./stores.js";

/**
 * The `$set` and `$unset` of a credential swap (D-064): the new kind's fields and its `mode`; the
 * other kind's fields and any legacy data removed, so the record carries exactly one kind.
 */
function credentialFields(next: NewCredentials): { set: Record<string, unknown>; unset: Record<string, ""> } {
  if (isOpaqueCredentials(next)) {
    return {
      set: { opaque_record: next.opaque_record, mode: "opaque-v1" },
      unset: { salt: "", kdf: "", public_key: "", bcrypt: "", legacy_hash: "" },
    };
  }
  return {
    set: { salt: next.salt, kdf: next.kdf, public_key: next.public_key, mode: "schnorr-v1" },
    unset: { bcrypt: "", legacy_hash: "", opaque_record: "" },
  };
}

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
 *   `pending_expires_at`, the TTL index field (D-050);
 * - on a `legacy-bcrypt` record after a legacy login: `upgrade_token_hash` (SHA-256 of the
 *   upgrade token) and `upgrade_token_expires_at` (SPEC §9.6 step 3). Kept on the record so the
 *   upgrade consumes the token and swaps the record in one single-document update.
 */
interface UserRow extends UserRecordDoc {
  last_register_attempt?: string;
  verify_token_hash?: string;
  pending_expires_at?: Date;
  upgrade_token_hash?: string;
  upgrade_token_expires_at?: Date;
}

/** Fields of `UserRow` that are not part of the record. */
const HIDDEN_USER_FIELDS = {
  _id: 0,
  last_register_attempt: 0,
  verify_token_hash: 0,
  pending_expires_at: 0,
  upgrade_token_hash: 0,
  upgrade_token_expires_at: 0,
} as const;

const PENDING = "pending_verification";

/**
 * Attempts of one `registerPending` when concurrent registrations of the same name or address
 * race (each round lets at least one writer win, so this bounds a burst of that many).
 */
const REGISTER_ATTEMPTS = 8;

/** `registerPending`'s write found the state changed since its read: read again. */
class LostRace extends Error {}

/** One stored reset token. `user_id` is `null` for a dead token (the equal-work write, D-052). */
interface ResetTokenRow {
  hash: string;
  expires_at: Date;
  user_id: string | null;
}

/**
 * The reset entry of one normalized address (D-052), whether or not an account has it: the
 * current mail window, how many tokens it issued, and the stored tokens.
 */
interface ResetRow {
  _id: string;
  window_start: Date;
  sent: number;
  tokens: ResetTokenRow[];
  /** Whether the last request issued a token (read back by `issueReset`). */
  issued: boolean;
  /** `max(window end, last token deadline)`: the TTL index field. */
  expires_at: Date;
}

interface ChallengeRow {
  _id: string;
  nonce: string;
  username: string;
  purpose: ChallengePurpose;
  expires_at: Date;
  /** `opaque-login`/`opaque-change` only (D-063): the sealed OPAQUE login state, base64url (R4 I1, D-067). */
  opaque_state?: string;
  /** `opaque-login` only: the `record_rev` read at `opaque/login/start`, or `null`. */
  opaque_record_rev?: number | null;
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

/** An address's registration-mail window (D-059), keyed by the normalized email. */
interface MailCapRow {
  _id: string;
  /** Unix seconds. */
  window_start: number;
  sent: number;
  /** Whether the last request may mail (read back by `takeRegistrationMail`). */
  allowed: boolean;
  /** The window's end: the TTL index field. */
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
/** Reset mails per address per window, and the window (SPEC §10.4, D-052). */
const RESET_CAP = resetMailsPerWindow();
const RESET_WINDOW_MS = resetMailWindowSecs() * 1000;
/** Registration mails per address per window, and the window in seconds (SPEC §10.4, D-059). */
const REGISTRATION_MAIL_CAP = registrationMailsPerWindow();
const REGISTRATION_MAIL_WINDOW_SECS = registrationMailWindowSecs();

/**
 * MongoDB stores for {@link UnsaidStores}. Collections: `users`, `resets`, `challenges`,
 * `sessions`, `attempts`, `ip_buckets` (each with the prefix), each opened with
 * {@link COLLECTION_OPTIONS}:
 * `w: "majority"`, `readConcern: "majority"`, `readPreference: "primary"`, overriding the
 * client's defaults (D-047). Index creation starts immediately; await `ready` at startup to fail
 * fast.
 */
export function mongoStores(db: Db, options: MongoStoresOptions = {}): MongoStores {
  const prefix = options.collectionPrefix ?? "unsaid_";
  const users = db.collection<UserRow>(`${prefix}users`, COLLECTION_OPTIONS);
  const resets = db.collection<ResetRow>(`${prefix}resets`, COLLECTION_OPTIONS);
  const challenges = db.collection<ChallengeRow>(`${prefix}challenges`, COLLECTION_OPTIONS);
  const sessions = db.collection<SessionRow>(`${prefix}sessions`, COLLECTION_OPTIONS);
  const attempts = db.collection<AttemptRow>(`${prefix}attempts`, COLLECTION_OPTIONS);
  const buckets = db.collection<BucketRow>(`${prefix}ip_buckets`, COLLECTION_OPTIONS);
  const mailCaps = db.collection<MailCapRow>(`${prefix}register_mails`, COLLECTION_OPTIONS);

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
    // `consumeReset` finds an address's entry by one of its token hashes (SPEC §9.4).
    await resets.createIndex({ "tokens.hash": 1 });
    await resets.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await challenges.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await sessions.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await sessions.createIndex({ user_id: 1 });
    await buckets.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await attempts.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
    await mailCaps.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
  })();
  // Callers that never await `ready` still see the failure on their first store call.
  ready.catch(() => undefined);

  return {
    ready,
    users: new MongoUserStore(users, resets, ready),
    challenges: new MongoChallengeStore(challenges, ready),
    sessions: new MongoSessionStore(sessions, ready),
    limits: new MongoRateLimitStore(attempts, buckets, mailCaps, ready),
  };
}

class MongoUserStore implements UserStore {
  constructor(
    private readonly col: Collection<UserRow>,
    private readonly resets: Collection<ResetRow>,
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
    const creds = credentialFields(next);
    // One filtered single-document update: of two changes verified against the same revision,
    // exactly one matches (SPEC §9.3).
    const r = await this.col.updateOne(
      { user_id: userId, status: "active", record_rev: expectedRev },
      {
        $set: { ...creds.set, record_version: 1, updated_at: now },
        $inc: { record_rev: 1 },
        // An upgrade out of wrap mode (SPEC §9.6): the wrap parameters go with the old mode. Any
        // legacy data, the other kind's credentials and an upgrade token go too, as in
        // `resetCredentials` and the Rust model (R3 M2, D-064).
        $unset: { ...creds.unset, upgrade_token_hash: "", upgrade_token_expires_at: "" },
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
  async noteSuppressedRegistration(record: UserRecordDoc): Promise<void> {
    await this.ready;
    await this.registerOnce(record, null);
  }

  private async registerOnce(record: UserRecordDoc, pending: PendingVerification | null): Promise<RegisterOutcome> {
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
    if (pending === null) {
      // Same indexed read and two writes as an unavailable name. No upsert or removal.
      await this.col.bulkWrite([
        { deleteMany: { filter: { _id: { $in: [] }, status: PENDING } } },
        { updateOne: { filter: { email: record.email }, update: { $set: stamp } } },
      ]);
      return "email_taken"; // Ignored by noteSuppressedRegistration.
    }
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

  /**
   * One read of the record holding `email` and one upsert of the address's reset entry, on every
   * path (SPEC §10.3, D-052).
   */
  async issueReset(email: string, token: ResetToken, now: string): Promise<ResetIssue> {
    await this.ready;
    const at = new Date(now);
    const row = await this.col.findOne<Pick<UserRow, "user_id" | "username" | "status" | "pending_expires_at">>(
      { email },
      { projection: { _id: 0, user_id: 1, username: 1, status: 1, pending_expires_at: 1 } },
    );
    // A pending record past its deadline counts as absent, before the TTL monitor deletes it.
    const present =
      row !== null && !(row.status === PENDING && row.pending_expires_at instanceof Date && row.pending_expires_at <= at);
    const issued = await this.writeResetEntry(email, present && row !== null ? row.user_id : null, token, at);
    if (issued && row !== null) return { kind: "issued", username: row.username, userId: row.user_id };
    return present ? { kind: "capped" } : { kind: "unknown" };
  }

  /** One upsert of the reset entry `key`, no record read (SPEC §10.2, D-093). */
  async issueUnlock(key: string, userId: string | null, token: ResetToken, now: string): Promise<boolean> {
    await this.ready;
    return this.writeResetEntry(key, userId, token, new Date(now));
  }

  /**
   * The one write of `issueReset` and `issueUnlock` (D-052, D-093): one pipeline upsert of the
   * entry `key` that opens a new window if the last one is over, drops dead and expired tokens,
   * issues for `userId` if it is non-null and the window is under the cap, and appends the
   * request's token, live if issued and dead (`user_id: null`) otherwise, so every path writes
   * the same shape. Resolves whether it issued.
   */
  private async writeResetEntry(key: string, userId: string | null, token: ResetToken, at: Date): Promise<boolean> {
    const stored = (owner: string | null): ResetTokenRow => ({
      hash: token.tokenHash,
      expires_at: new Date(token.expiresAt),
      user_id: owner,
    });
    const pipeline = [
      // A missing `window_start` is null, which sorts before every date: a fresh window.
      { $set: { fresh: { $lte: [{ $ifNull: ["$window_start", null] }, { $literal: new Date(at.getTime() - RESET_WINDOW_MS) }] } } },
      {
        $set: {
          window_start: { $cond: ["$fresh", { $literal: at }, "$window_start"] },
          sent: { $cond: ["$fresh", 0, { $ifNull: ["$sent", 0] }] },
          tokens: {
            $filter: {
              input: { $ifNull: ["$tokens", []] },
              cond: { $and: [{ $ne: ["$$this.user_id", null] }, { $gt: ["$$this.expires_at", { $literal: at }] }] },
            },
          },
        },
      },
      { $set: { issued: { $and: [{ $literal: userId !== null }, { $lt: ["$sent", RESET_CAP] }] } } },
      {
        $set: {
          sent: { $cond: ["$issued", { $add: ["$sent", 1] }, "$sent"] },
          tokens: {
            $concatArrays: [
              "$tokens",
              [{ $cond: ["$issued", { $literal: stored(userId) }, { $literal: stored(null) }] }],
            ],
          },
        },
      },
      { $set: { expires_at: { $max: [{ $add: ["$window_start", RESET_WINDOW_MS] }, { $max: "$tokens.expires_at" }] } } },
      { $unset: "fresh" },
    ];
    const entry = await upsertRetry(() =>
      this.resets.findOneAndUpdate({ _id: key }, pipeline, {
        upsert: true,
        returnDocument: "after",
        projection: { issued: 1 },
      }),
    );
    if (entry === null) throw new Error("reset store returned no document");
    return entry.issued;
  }

  async consumeReset(tokenHash: string, now: string): Promise<string | null> {
    await this.ready;
    // Delete-on-read of the whole token list: single use, and the address's other links die too.
    const row = await this.resets.findOneAndUpdate(
      { tokens: { $elemMatch: { hash: tokenHash, user_id: { $type: "string" }, expires_at: { $gt: new Date(now) } } } },
      { $set: { tokens: [] } },
      { projection: { tokens: 1 } },
    );
    const userId = row?.tokens.find((t) => t.hash === tokenHash)?.user_id;
    return typeof userId === "string" ? userId : null;
  }

  async findResetUser(tokenHash: string, now: string): Promise<string | null> {
    await this.ready;
    // The same match as `consumeReset`, read-only (R4 C1, D-066).
    const row = await this.resets.findOne(
      { tokens: { $elemMatch: { hash: tokenHash, user_id: { $type: "string" }, expires_at: { $gt: new Date(now) } } } },
      { projection: { tokens: 1 } },
    );
    const userId = row?.tokens.find((t) => t.hash === tokenHash)?.user_id;
    return typeof userId === "string" ? userId : null;
  }

  async resetCredentials(userId: string, expectedRev: number, next: NewCredentials, now: string): Promise<boolean> {
    await this.ready;
    const creds = credentialFields(next);
    // One filtered single-document update, from any status; an expired pending record is gone.
    const r = await this.col.updateOne(
      {
        user_id: userId,
        record_rev: expectedRev,
        $or: [{ status: { $ne: PENDING } }, { pending_expires_at: { $gt: new Date(now) } }],
      },
      {
        $set: { ...creds.set, record_version: 1, status: "active", updated_at: now },
        $inc: { record_rev: 1 },
        // A pending record is now verified (SPEC §9.1 step 7): without its TTL field it no
        // longer expires. Legacy data, the other kind's credentials and an upgrade token go with
        // the old mode (SPEC §9.4, D-064).
        $unset: {
          ...creds.unset,
          verify_token_hash: "",
          pending_expires_at: "",
          upgrade_token_hash: "",
          upgrade_token_expires_at: "",
        },
      },
    );
    return r.matchedCount === 1;
  }

  async setUpgradeToken(userId: string, token: UpgradeToken, _now: string): Promise<boolean> {
    await this.ready;
    // One filtered update: only a record that is still legacy and active gets the token.
    const r = await this.col.updateOne(
      { user_id: userId, mode: "legacy-bcrypt", status: "active" },
      { $set: { upgrade_token_hash: token.tokenHash, upgrade_token_expires_at: new Date(token.expiresAt) } },
    );
    return r.matchedCount === 1;
  }

  async upgradeLegacy(userId: string, tokenHash: string, next: SchnorrCredentials, now: string): Promise<boolean> {
    await this.ready;
    // One filtered single-document update (SPEC §9.6 step 4): the live token matches, and in
    // the same write the record becomes schnorr-v1, the bcrypt hash is deleted and the token is
    // spent. Of two concurrent uses, exactly one matches.
    const r = await this.col.updateOne(
      {
        user_id: userId,
        mode: "legacy-bcrypt",
        status: "active",
        upgrade_token_hash: tokenHash,
        upgrade_token_expires_at: { $gt: new Date(now) },
      },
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
        $unset: { legacy_hash: "", upgrade_token_hash: "", upgrade_token_expires_at: "" },
      },
    );
    return r.matchedCount === 1;
  }
}

class MongoChallengeStore implements ChallengeStore {
  constructor(
    private readonly col: Collection<ChallengeRow>,
    private readonly ready: Promise<void>,
  ) {}

  async put(c: StoredChallengeDoc): Promise<void> {
    await this.ready;
    const row: ChallengeRow = {
      _id: c.id,
      nonce: c.nonce,
      username: c.username,
      purpose: c.purpose,
      expires_at: new Date(c.expiresAt * 1000),
    };
    if (c.opaque !== undefined) {
      row.opaque_state = c.opaque.state;
      row.opaque_record_rev = c.opaque.recordRev;
    }
    await this.col.insertOne(row);
  }

  async consume(id: string): Promise<StoredChallengeDoc | null> {
    await this.ready;
    // Delete-on-read: of two concurrent finishes, exactly one gets the document (SPEC §10.7).
    const row = await this.col.findOneAndDelete({ _id: id });
    if (row === null) return null;
    const out: StoredChallengeDoc = {
      id: row._id,
      nonce: row.nonce,
      username: row.username,
      purpose: row.purpose,
      expiresAt: Math.floor(row.expires_at.getTime() / 1000),
    };
    if (typeof row.opaque_state === "string") {
      out.opaque = { state: row.opaque_state, recordRev: row.opaque_record_rev ?? null };
    }
    return out;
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
    private readonly mailCaps: Collection<MailCapRow>,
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

  async takeRegistrationMail(email: string, now: number): Promise<boolean> {
    await this.ready;
    // One pipeline upsert on every path (SPEC §10.3, D-059): open a new window if the last one
    // ended, then count this mail if the window is under the cap.
    const pipeline = [
      {
        $set: {
          fresh: { $lte: [{ $ifNull: ["$window_start", null] }, now - REGISTRATION_MAIL_WINDOW_SECS] },
        },
      },
      {
        $set: {
          window_start: { $cond: ["$fresh", now, "$window_start"] },
          sent: { $cond: ["$fresh", 0, { $ifNull: ["$sent", 0] }] },
        },
      },
      { $set: { allowed: { $lt: ["$sent", REGISTRATION_MAIL_CAP] } } },
      {
        $set: {
          sent: { $cond: ["$allowed", { $add: ["$sent", 1] }, "$sent"] },
          expires_at: { $toDate: { $multiply: [{ $add: ["$window_start", REGISTRATION_MAIL_WINDOW_SECS] }, 1000] } },
        },
      },
      { $unset: "fresh" },
    ];
    const row = await upsertRetry(() =>
      this.mailCaps.findOneAndUpdate({ _id: email }, pipeline, {
        upsert: true,
        returnDocument: "after",
        projection: { allowed: 1 },
      }),
    );
    if (row === null) throw new Error("mail cap store returned no document");
    return row.allowed;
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
