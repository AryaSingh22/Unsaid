// tools/migrate-bcrypt: instant bcrypt wrapping (SPEC §9.6 "instant wrapping", D-055).
//
// For every `legacy-bcrypt` record in the `users` collection of `@unsaid/server`, builds the
// `schnorr-bcrypt-wrap-v1` record with `unsaid-wasm`'s `wrapLegacyRecord` (a fresh salt, the key
// derived from the old hash's raw 23-byte bcrypt digest, `bcrypt: {variant, cost, salt,
// wrapped_at}`) and swaps it in with ONE filtered single-document update that also deletes
// `legacy_hash` and any upgrade token: after wrapping, the hash is login-equivalent and must not
// survive (SPEC §9.6 "DELETE h").
//
// This module has no imports: the caller passes the collection and the WASM function, so the
// tests drive exactly this code against a real MongoDB. `cli.mjs` is the command-line entry.
// Nothing here ever prints or returns a hash, a digest or a key; reports name records by
// `user_id` only.

/** The flag SPEC §9.6 requires before anything runs (wrap-mode caveat I8, SPEC §2.4). */
export const ACK_FLAG = "--i-have-no-old-hash-copies";

export const USAGE = `Usage: migrate-bcrypt (--dry-run | --apply) ${ACK_FLAG} --realm <REALM>
         --uri <mongodb-uri> --db <database> [--prefix unsaid_] [--kdf <json>]

Wraps every legacy-bcrypt record of @unsaid/server (SPEC §9.6 instant wrapping) and deletes
its bcrypt hash. --realm must be the deployment's REALM, exactly as the router and the clients
are configured, or no wrapped account can log in. --kdf defaults to kdf_v1.

WARNING: after wrapping, the old bcrypt hash IS the password. Every copy of it that still
exists anywhere (backups, replicas, analytics exports, an earlier breach) logs in directly,
without cracking. Run this only if no such copy exists; otherwise use the lazy path
(POST /legacy/login), which never makes the hash login-equivalent.`;

export const REFUSAL = `migrate-bcrypt: refusing to run without ${ACK_FLAG}.
After wrapping, every surviving copy of an old bcrypt hash logs in without cracking (SPEC §2.4,
§9.6). If old copies or a past breach cannot be ruled out, use the lazy path instead.`;

/** Fields of a `users` document that are not part of the SPEC §7 record (`mongo.ts`). */
const HIDDEN_USER_FIELDS = {
  _id: 0,
  last_register_attempt: 0,
  verify_token_hash: 0,
  pending_expires_at: 0,
  upgrade_token_hash: 0,
  upgrade_token_expires_at: 0,
};

/**
 * Parses the command line. Returns `{ ok: true, options }`, or `{ ok: false, message }` (usage
 * error or the SPEC §9.6 refusal; print it and exit non-zero).
 *
 * @param {readonly string[]} argv the arguments after the script name
 */
export function parseArgs(argv) {
  /** @type {Record<string, string | true>} */
  const seen = {};
  const valued = new Set(["--realm", "--uri", "--db", "--prefix", "--kdf"]);
  const flags = new Set(["--dry-run", "--apply", ACK_FLAG, "--help"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === undefined || Object.hasOwn(seen, a)) return { ok: false, message: USAGE };
    if (flags.has(a)) {
      seen[a] = true;
    } else if (valued.has(a)) {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--") || v === "") return { ok: false, message: USAGE };
      seen[a] = v;
    } else {
      return { ok: false, message: USAGE };
    }
  }
  if (seen["--help"] === true) return { ok: false, message: USAGE };
  if (seen[ACK_FLAG] !== true) return { ok: false, message: REFUSAL };
  const dryRun = seen["--dry-run"] === true;
  const apply = seen["--apply"] === true;
  if (dryRun === apply) return { ok: false, message: USAGE };
  const realm = seen["--realm"];
  const uri = seen["--uri"];
  const db = seen["--db"];
  if (typeof realm !== "string" || typeof uri !== "string" || typeof db !== "string") {
    return { ok: false, message: USAGE };
  }
  const prefix = typeof seen["--prefix"] === "string" ? seen["--prefix"] : "unsaid_";
  const kdf = typeof seen["--kdf"] === "string" ? seen["--kdf"] : undefined;
  return { ok: true, options: { apply, realm, uri, db, prefix, kdf } };
}

/**
 * Wraps every `legacy-bcrypt` record of `users`.
 *
 * Per record: strict decode and wrap in WASM (a record that does not decode, e.g. a `$2x$` hash,
 * or fails the KDF, is reported in `failed` and left alone); with `apply`, one `updateOne`
 * filtered on `user_id`, `mode: "legacy-bcrypt"`, the `record_rev` and the `legacy_hash` read,
 * that sets the wrapped fields and unsets `legacy_hash` and the upgrade token. A record that
 * changed meanwhile (a legacy login upgraded it, a reset replaced it) does not match and is
 * counted in `conflicts`; run again to retry. Without `apply` nothing is written.
 *
 * @param {object} o
 * @param {{ find: Function, updateOne: Function, countDocuments: Function }} o.users the `users` collection
 * @param {(record: string, realm: string, kdf: string | undefined, now: number) => string} o.wrapLegacyRecord
 *   `unsaid-wasm`'s export
 * @param {string} o.realm the deployment's REALM
 * @param {boolean} o.apply write (true) or only report (false)
 * @param {string | undefined} [o.kdf] KDF parameters as JSON; default kdf_v1
 * @param {() => number} [o.now] unix milliseconds; default `Date.now`
 * @returns {Promise<{ scanned: number, wrapped: number, conflicts: number,
 *   failed: { userId: string, code: string }[], remainingHashes: number }>}
 *   `wrapped` counts records written (apply) or that would be written (dry run);
 *   `remainingHashes` is how many records still hold a `legacy_hash` afterwards.
 */
export async function migrateBcrypt(o) {
  const nowSecs = Math.floor((o.now ?? Date.now)() / 1000);
  const report = { scanned: 0, wrapped: 0, conflicts: 0, failed: [], remainingHashes: 0 };
  const cursor = o.users.find({ mode: "legacy-bcrypt" }, { projection: HIDDEN_USER_FIELDS });
  for await (const doc of cursor) {
    report.scanned++;
    const userId = typeof doc.user_id === "string" ? doc.user_id : "?";
    let next;
    try {
      next = JSON.parse(o.wrapLegacyRecord(JSON.stringify(doc), o.realm, o.kdf, nowSecs));
    } catch (e) {
      const code = e !== null && typeof e === "object" && typeof e.code === "string" ? e.code : "internal_error";
      report.failed.push({ userId, code });
      continue;
    }
    if (!o.apply) {
      report.wrapped++;
      continue;
    }
    const r = await o.users.updateOne(
      { user_id: doc.user_id, mode: "legacy-bcrypt", record_rev: doc.record_rev, legacy_hash: doc.legacy_hash },
      {
        $set: {
          mode: next.mode,
          salt: next.salt,
          kdf: next.kdf,
          public_key: next.public_key,
          bcrypt: next.bcrypt,
          record_rev: next.record_rev,
          updated_at: next.updated_at,
        },
        $unset: { legacy_hash: "", upgrade_token_hash: "", upgrade_token_expires_at: "" },
      },
    );
    if (r.matchedCount === 1) report.wrapped++;
    else report.conflicts++;
  }
  report.remainingHashes = await o.users.countDocuments({ legacy_hash: { $exists: true } });
  return report;
}
