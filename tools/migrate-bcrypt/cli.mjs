#!/usr/bin/env node
// tools/migrate-bcrypt command line (SPEC §9.6 instant wrapping, D-055). See `migrate.mjs` and
// README.md. Prints counts and record ids only: never a hash, a digest, a key or a username.

import { MongoClient, ReadPreference } from "mongodb";
import { wrapLegacyRecord } from "unsaid-wasm";

import { migrateBcrypt, parseArgs } from "./migrate.mjs";

const parsed = parseArgs(process.argv.slice(2));
if (!parsed.ok) {
  console.error(parsed.message);
  process.exit(2);
}
const { apply, realm, uri, db, prefix, kdf } = parsed.options;

const client = await MongoClient.connect(uri);
try {
  // The same collection options as `@unsaid/server` (D-047): majority writes, fresh reads.
  const users = client.db(db).collection(`${prefix}users`, {
    writeConcern: { w: "majority" },
    readConcern: { level: "majority" },
    readPreference: ReadPreference.primary,
  });
  const report = await migrateBcrypt({ users, wrapLegacyRecord, realm, apply, kdf });
  const verb = apply ? "wrapped" : "would wrap";
  console.log(`migrate-bcrypt: scanned ${report.scanned} legacy record(s); ${verb} ${report.wrapped}`);
  if (report.conflicts > 0) console.log(`  ${report.conflicts} changed meanwhile and were skipped: run again`);
  for (const f of report.failed) console.log(`  not wrapped: user_id ${f.userId} (${f.code})`);
  console.log(`  records still holding a bcrypt hash: ${report.remainingHashes}`);
  if (!apply) console.log("  dry run: nothing was written");
  process.exitCode = report.failed.length > 0 || report.conflicts > 0 ? 1 : 0;
} finally {
  await client.close();
}
