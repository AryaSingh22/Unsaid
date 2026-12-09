// Types of `force-reset.mjs` (kept as plain JavaScript so the CLI runs on Node without a build step).

/** Modes a record can have (SPEC §7). */
export declare const MODES: readonly ["schnorr-v1", "schnorr-bcrypt-wrap-v1", "legacy-bcrypt", "opaque-v1"];
/** A record mode. */
export type Mode = (typeof MODES)[number];
/** The router's default `wrap.maxAgeDays`. */
export declare const DEFAULT_WRAP_MAX_AGE_DAYS: 180;
/** Why a record was selected. */
export declare const REASONS: readonly ["kdf", "mode", "wrap_expired"];
/** A selection reason. */
export type Reason = (typeof REASONS)[number];
/** The usage text. */
export declare const USAGE: string;

/** Argon2id parameters (SPEC §6). */
export interface KdfParams {
  alg: "argon2id";
  m_kib: number;
  t: number;
  p: number;
}

/** What selects a record (see `force-reset.mjs`). */
export interface Criteria {
  kdfBelow: KdfParams | undefined;
  modes: Mode[];
  olderThanDays: number | undefined;
  wrapMaxAgeDays: number;
}

/** Parsed command-line options. */
export interface ForceResetOptions {
  apply: boolean;
  uri: string;
  db: string;
  prefix: string;
  criteria: Criteria;
}

/** Parses the command line (the arguments after the script name). */
export declare function parseArgs(
  argv: readonly string[],
): { ok: true; options: ForceResetOptions } | { ok: false; message: string };

/** The subset of the `users` collection the tool uses. */
export interface UsersCollection {
  find(filter: object, options: object): AsyncIterable<Record<string, unknown>>;
  updateOne(filter: object, update: object): Promise<{ matchedCount: number }>;
}

/** The subset of the `sessions` collection the tool uses. */
export interface SessionsCollection {
  countDocuments(filter: object): Promise<number>;
  deleteMany(filter: object): Promise<{ deletedCount: number }>;
}

/** What one run did. */
export interface ForceResetReport {
  scanned: number;
  selected: { userId: string; mode: Mode; reasons: Reason[] }[];
  byMode: Partial<Record<Mode, number>>;
  byReason: Record<Reason, number>;
  locked: number;
  conflicts: number;
  sessions: number;
  failed: { userId: string; code: string }[];
}

/** Lists, and with `apply` locks, the active records that need a forced reset. */
export declare function forceReset(o: {
  users: UsersCollection;
  sessions: SessionsCollection;
  decodeUserRecord: (record: string) => string;
  criteria: Criteria;
  apply: boolean;
  now?: () => number;
}): Promise<ForceResetReport>;
