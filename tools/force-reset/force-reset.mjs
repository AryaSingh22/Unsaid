// tools/force-reset: list, and with `--apply` force a reset for, records still on an old `kdf` or
// mode, and wrapped records past their upgrade period (SPEC §10.2 "what the fake template cannot
// hide", §9.6, R3 M3, D-061, D-090).
//
// "Force a reset" means: the `active` record becomes `locked` with ONE filtered update (the
// `user_id`, `status: "active"` and the `record_rev` read; `record_rev + 1`, `updated_at = now`),
// exactly as the router's own `lock` (SPEC §10.4), then every session of that user is deleted.
// The bumped revision also ends logins in flight (R3 I1, D-056). The owner gets back in only
// through a password reset (SPEC §9.4: a reset works from any status). Nothing is mailed.
//
// This module has no imports: the caller passes the collections and `unsaid-wasm`'s
// `decodeUserRecord`, so the tests drive exactly this code against a real MongoDB. `cli.mjs` is
// the command-line entry. Reports name records by `user_id`, mode and reason only: never a
// username, an email, a salt or a key.

/** Modes a record can have (SPEC §7). */
export const MODES = Object.freeze(["schnorr-v1", "schnorr-bcrypt-wrap-v1", "legacy-bcrypt", "opaque-v1"]);

/** The router's default `wrap.maxAgeDays` (SPEC §9.6, D-055). */
export const DEFAULT_WRAP_MAX_AGE_DAYS = 180;

/** The largest accepted day count, as the router's `wrap.maxAgeDays` (D-055). */
const MAX_DAYS = 36_500;

const DAY_SECS = 86_400;

/** Why a record was selected. */
export const REASONS = Object.freeze(["kdf", "mode", "wrap_expired"]);

export const USAGE = `Usage: force-reset [--apply] --uri <mongodb-uri> --db <database> [--prefix unsaid_]
         [--kdf-below <json>] [--mode <mode>[,<mode>...]] [--older-than-days <n>]
         [--wrap-max-age-days <n>]

Lists the active @unsaid/server records that need a forced reset (SPEC §10.2, §9.6); with
--apply, locks each one and deletes its sessions, so its owner must reset the password.
Without --apply nothing is written.

A record is selected when
  - its kdf has any cost below --kdf-below (JSON {"alg":"argon2id","m_kib":..,"t":..,"p":..},
    normally the router's kdf.default), or its mode is one of --mode
    (${MODES.join(", ")}),
    and, with --older-than-days, its updated_at is at least that many days old; or
  - it is a schnorr-bcrypt-wrap-v1 record wrapped at least --wrap-max-age-days ago
    (default ${DEFAULT_WRAP_MAX_AGE_DAYS}; pass the router's wrap.maxAgeDays). Such a record can no
    longer log in anyway.
Prints counts, modes and user_ids only.`;

/** Fields of a `users` document that are not part of the SPEC §7 record (`mongo.ts`). */
const HIDDEN_USER_FIELDS = {
  _id: 0,
  last_register_attempt: 0,
  verify_token_hash: 0,
  pending_expires_at: 0,
  upgrade_token_hash: 0,
  upgrade_token_expires_at: 0,
};

/** A day count: a canonical decimal integer in `0..36500`. */
function parseDays(v) {
  if (!/^(0|[1-9][0-9]{0,4})$/.test(v)) return undefined;
  const n = Number(v);
  return n <= MAX_DAYS ? n : undefined;
}

/** `--kdf-below`: exactly `{alg: "argon2id", m_kib, t, p}`, each a positive u32. */
function parseKdf(v) {
  let k;
  try {
    k = JSON.parse(v);
  } catch {
    return undefined;
  }
  if (k === null || typeof k !== "object" || Array.isArray(k)) return undefined;
  const keys = Object.keys(k).sort();
  if (keys.join(",") !== "alg,m_kib,p,t" || k.alg !== "argon2id") return undefined;
  for (const f of ["m_kib", "t", "p"]) {
    if (!Number.isInteger(k[f]) || k[f] < 1 || k[f] > 0xffff_ffff) return undefined;
  }
  return { alg: "argon2id", m_kib: k.m_kib, t: k.t, p: k.p };
}

/** `--mode`: a comma-separated list of distinct known modes. */
function parseModes(v) {
  const list = v.split(",");
  if (list.some((m) => !MODES.includes(m)) || new Set(list).size !== list.length) return undefined;
  return list;
}

/**
 * Parses the command line. Returns `{ ok: true, options }`, or `{ ok: false, message }` (print it
 * and exit non-zero).
 *
 * @param {readonly string[]} argv the arguments after the script name
 */
export function parseArgs(argv) {
  /** @type {Record<string, string | true>} */
  const seen = {};
  const valued = new Set([
    "--uri",
    "--db",
    "--prefix",
    "--kdf-below",
    "--mode",
    "--older-than-days",
    "--wrap-max-age-days",
  ]);
  const flags = new Set(["--apply", "--help"]);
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
  const uri = seen["--uri"];
  const db = seen["--db"];
  if (typeof uri !== "string" || typeof db !== "string") return { ok: false, message: USAGE };
  const prefix = typeof seen["--prefix"] === "string" ? seen["--prefix"] : "unsaid_";

  const criteria = { kdfBelow: undefined, modes: [], olderThanDays: undefined, wrapMaxAgeDays: DEFAULT_WRAP_MAX_AGE_DAYS };
  if (typeof seen["--kdf-below"] === "string") {
    criteria.kdfBelow = parseKdf(seen["--kdf-below"]);
    if (criteria.kdfBelow === undefined) return { ok: false, message: USAGE };
  }
  if (typeof seen["--mode"] === "string") {
    const modes = parseModes(seen["--mode"]);
    if (modes === undefined) return { ok: false, message: USAGE };
    criteria.modes = modes;
  }
  if (typeof seen["--older-than-days"] === "string") {
    criteria.olderThanDays = parseDays(seen["--older-than-days"]);
    if (criteria.olderThanDays === undefined) return { ok: false, message: USAGE };
    // An age filter with nothing to filter is a mistake, not a no-op.
    if (criteria.kdfBelow === undefined && criteria.modes.length === 0) return { ok: false, message: USAGE };
  }
  if (typeof seen["--wrap-max-age-days"] === "string") {
    const d = parseDays(seen["--wrap-max-age-days"]);
    // As the router's `wrap.maxAgeDays`: at least one day.
    if (d === undefined || d < 1) return { ok: false, message: USAGE };
    criteria.wrapMaxAgeDays = d;
  }
  return { ok: true, options: { apply: seen["--apply"] === true, uri, db, prefix, criteria } };
}

/** RFC 3339 in whole seconds, as the router writes `updated_at`. */
function rfc3339(secs) {
  return new Date(secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Unix seconds of an RFC 3339 time, or `undefined`. */
function unixSecs(s) {
  if (typeof s !== "string") return undefined;
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : undefined;
}

/**
 * Why `rec` (a strictly decoded record) is selected at `nowSecs`; empty if it is not. Throws
 * `{ code: "invalid_record" }` if a time it needs does not parse.
 */
function reasonsFor(rec, criteria, nowSecs) {
  const reasons = [];
  // "Older" as the upgrade offer counts it (D-053 (1)): any cost below.
  const k = rec.kdf;
  const b = criteria.kdfBelow;
  if (b !== undefined && k !== undefined && (k.m_kib < b.m_kib || k.t < b.t || k.p < b.p)) reasons.push("kdf");
  if (criteria.modes.includes(rec.mode)) reasons.push("mode");
  if (reasons.length > 0 && criteria.olderThanDays !== undefined) {
    const updated = unixSecs(rec.updated_at);
    if (updated === undefined) throw { code: "invalid_record" };
    if (updated + criteria.olderThanDays * DAY_SECS > nowSecs) reasons.length = 0;
  }
  if (rec.mode === "schnorr-bcrypt-wrap-v1") {
    const wrapped = unixSecs(rec.bcrypt?.wrapped_at);
    if (wrapped === undefined) throw { code: "invalid_record" };
    // The verifier's own test (D-055 (4)): expired iff now ≥ wrapped_at + period.
    if (nowSecs >= wrapped + criteria.wrapMaxAgeDays * DAY_SECS) reasons.push("wrap_expired");
  }
  return reasons;
}

/**
 * Lists, and with `apply` locks, the active records that need a forced reset.
 *
 * Per `active` record: strict decode in WASM (a record that does not decode is reported in
 * `failed` and left alone); selection by `criteria`; with `apply`, one `updateOne` filtered on
 * `user_id`, `status: "active"` and the `record_rev` read that sets `status: "locked"`,
 * `updated_at` and `record_rev + 1`, then `deleteMany` of the user's sessions. A record that
 * changed meanwhile (a login locked it, a change or upgrade swapped it) does not match, is
 * counted in `conflicts`, and keeps its sessions; run again to retry. Without `apply` nothing is
 * written.
 *
 * @param {object} o
 * @param {{ find: Function, updateOne: Function }} o.users the `users` collection
 * @param {{ countDocuments: Function, deleteMany: Function }} o.sessions the `sessions` collection
 * @param {(record: string) => string} o.decodeUserRecord `unsaid-wasm`'s export
 * @param {{ kdfBelow?: { alg: string, m_kib: number, t: number, p: number },
 *   modes: readonly string[], olderThanDays?: number, wrapMaxAgeDays: number }} o.criteria
 * @param {boolean} o.apply write (true) or only list (false)
 * @param {() => number} [o.now] unix milliseconds; default `Date.now`
 * @returns {Promise<object>} `selected` lists the records that would be locked (dry run) or were
 *   locked (apply; a conflict is only counted); `sessions` counts their sessions (dry run) or the
 *   sessions deleted (apply).
 */
export async function forceReset(o) {
  const nowSecs = Math.floor((o.now ?? Date.now)() / 1000);
  const report = {
    scanned: 0,
    selected: [],
    byMode: {},
    byReason: { kdf: 0, mode: 0, wrap_expired: 0 },
    locked: 0,
    conflicts: 0,
    sessions: 0,
    failed: [],
  };
  const cursor = o.users.find({ status: "active" }, { projection: HIDDEN_USER_FIELDS });
  for await (const doc of cursor) {
    report.scanned++;
    const userId = typeof doc.user_id === "string" ? doc.user_id : "?";
    let reasons;
    let rec;
    try {
      rec = JSON.parse(o.decodeUserRecord(JSON.stringify(doc)));
      reasons = reasonsFor(rec, o.criteria, nowSecs);
    } catch (e) {
      const code = e !== null && typeof e === "object" && typeof e.code === "string" ? e.code : "internal_error";
      report.failed.push({ userId, code });
      continue;
    }
    if (reasons.length === 0) continue;
    if (!o.apply) {
      report.selected.push({ userId: rec.user_id, mode: rec.mode, reasons });
      report.sessions += await o.sessions.countDocuments({ user_id: rec.user_id });
      continue;
    }
    const r = await o.users.updateOne(
      { user_id: rec.user_id, status: "active", record_rev: rec.record_rev },
      { $set: { status: "locked", updated_at: rfc3339(nowSecs) }, $inc: { record_rev: 1 } },
    );
    if (r.matchedCount !== 1) {
      report.conflicts++;
      continue;
    }
    report.locked++;
    report.selected.push({ userId: rec.user_id, mode: rec.mode, reasons });
    // After the revision bump, as a swap revokes after it (D-056): a session created meanwhile
    // either exists now or fails its own re-read.
    report.sessions += (await o.sessions.deleteMany({ user_id: rec.user_id })).deletedCount;
  }
  for (const s of report.selected) {
    report.byMode[s.mode] = (report.byMode[s.mode] ?? 0) + 1;
    for (const r of s.reasons) report.byReason[r]++;
  }
  return report;
}
