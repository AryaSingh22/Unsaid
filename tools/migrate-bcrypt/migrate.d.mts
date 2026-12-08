// Types of `migrate.mjs` (kept as plain JavaScript so the CLI runs on Node without a build step).

/** The flag SPEC §9.6 requires before anything runs. */
export declare const ACK_FLAG: "--i-have-no-old-hash-copies";
/** The usage text. */
export declare const USAGE: string;
/** The SPEC §9.6 refusal printed without {@link ACK_FLAG}. */
export declare const REFUSAL: string;

/** Parsed command-line options. */
export interface MigrateOptions {
  apply: boolean;
  realm: string;
  uri: string;
  db: string;
  prefix: string;
  kdf: string | undefined;
}

/** Parses the command line (the arguments after the script name). */
export declare function parseArgs(
  argv: readonly string[],
): { ok: true; options: MigrateOptions } | { ok: false; message: string };

/** The subset of a MongoDB `Collection` the migration uses. */
export interface UsersCollection {
  find(filter: object, options: object): AsyncIterable<Record<string, unknown>>;
  updateOne(filter: object, update: object): Promise<{ matchedCount: number }>;
  countDocuments(filter: object): Promise<number>;
}

/** What one run did. */
export interface MigrateReport {
  scanned: number;
  wrapped: number;
  conflicts: number;
  failed: { userId: string; code: string }[];
  remainingHashes: number;
}

/** Wraps every `legacy-bcrypt` record of `users` (see `migrate.mjs`). */
export declare function migrateBcrypt(o: {
  users: UsersCollection;
  wrapLegacyRecord: (record: string, realm: string, kdf: string | undefined, now: number) => string;
  realm: string;
  apply: boolean;
  kdf?: string | undefined;
  now?: () => number;
}): Promise<MigrateReport>;
