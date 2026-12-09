#!/usr/bin/env node
// tools/force-reset command line (SPEC §10.2, §9.6, D-061, D-090). See `force-reset.mjs` and
// README.md. Prints counts, modes and record ids only: never a username, an email or a key.

import { MongoClient, ReadPreference } from "mongodb";
import { decodeUserRecord } from "unsaid-wasm";

import { forceReset, parseArgs } from "./force-reset.mjs";

const parsed = parseArgs(process.argv.slice(2));
if (!parsed.ok) {
  console.error(parsed.message);
  process.exit(2);
}
const { apply, uri, db, prefix, criteria } = parsed.options;

const client = await MongoClient.connect(uri);
try {
  // The same collection options as `@unsaid/server` (D-047): majority writes, fresh reads.
  const options = {
    writeConcern: { w: "majority" },
    readConcern: { level: "majority" },
    readPreference: ReadPreference.primary,
  };
  const users = client.db(db).collection(`${prefix}users`, options);
  const sessions = client.db(db).collection(`${prefix}sessions`, options);
  const report = await forceReset({ users, sessions, decodeUserRecord, criteria, apply });
  const counts = (o) =>
    Object.entries(o)
      .map(([k, v]) => `${k} ${v}`)
      .join(", ") || "none";
  console.log(`force-reset: scanned ${report.scanned} active record(s); ${apply ? "locked" : "would lock"} ${report.selected.length}`);
  console.log(`  by reason: ${counts(report.byReason)}`);
  console.log(`  by mode: ${counts(report.byMode)}`);
  for (const s of report.selected) console.log(`  user_id ${s.userId} (${s.mode}: ${s.reasons.join(", ")})`);
  console.log(`  sessions ${apply ? "ended" : "that would end"}: ${report.sessions}`);
  if (report.conflicts > 0) console.log(`  ${report.conflicts} changed meanwhile and were skipped: run again`);
  for (const f of report.failed) console.log(`  not readable: user_id ${f.userId} (${f.code})`);
  if (!apply) console.log("  dry run: nothing was written");
  process.exitCode = report.failed.length > 0 || report.conflicts > 0 ? 1 : 0;
} finally {
  await client.close();
}
