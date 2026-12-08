# migrate-bcrypt

Instant bcrypt wrapping for `@unsaid/server` (SPEC §9.6, D-055). It turns every imported
`legacy-bcrypt` account into a `schnorr-bcrypt-wrap-v1` account and **deletes its bcrypt hash**,
without waiting for each user to log in.

## Prefer the lazy path

The default migration is the lazy path (`POST /legacy/login`, SPEC §9.6). Use this tool only if
you can rule out that any old copy of the hashes survives.

After wrapping, the old bcrypt hash *is* the password. A wrapped account's key is derived from
the hash's raw digest, so anyone who holds a copy can log in with no cracking at all. Copies
include backups, replicas, analytics exports, logs and an earlier breach. The tool deletes the
hash from the live database; it cannot reach those copies. That is why it refuses to run
without `--i-have-no-old-hash-copies`.

MongoDB keeps copies of its own, too. After the tool unsets `legacy_hash`, the imported hash
still survives in:

- the replica set's **oplog**, for as long as its window lasts (the import and every later
  write of the record are in it);
- **point-in-time and continuous cloud backups** (Atlas and similar), and any snapshot taken
  since the import;
- **`mongodump` archives** and exports taken at or after the import.

Wrap only once the oplog window has passed since the import, and only once no backup, snapshot
or dump that holds the hashes remains (or after deleting them). Otherwise use the lazy path.

## What it does

For each `legacy-bcrypt` record:

1. It decodes the record strictly. A `$2x$` hash, `$2$`, or a cost outside 4–16 does not
   decode; such records are reported and left alone (reset them instead).
2. It draws a fresh salt and derives `X` from `Argon2id(h, salt_in(realm, username, salt), kdf)`.
   `h` is the 23-byte bcrypt digest, inside WASM.
3. It writes one filtered update (same `user_id`, `mode`, `record_rev` and hash as read) that
   sets `mode`, `salt`, `kdf`, `public_key`, `bcrypt: {variant, cost, salt, wrapped_at}`,
   `record_rev + 1` and `updated_at`, and unsets `legacy_hash` and any upgrade token.

At their next login, users type their old password. The client recomputes `h` with bcrypt and
proves. The server then offers the upgrade to `schnorr-v1`, and the client takes it without
the user noticing. Wrapped records that are still not upgraded after the router's
`wrap.maxAgeDays` (default 180) stop logging in, and their owners must reset.

## Usage

```bash
pnpm install   # links mongodb and the nodejs build of unsaid-wasm
node tools/migrate-bcrypt/cli.mjs --dry-run --i-have-no-old-hash-copies \
  --realm example.com --uri "$MONGO_URI" --db app
node tools/migrate-bcrypt/cli.mjs --apply   --i-have-no-old-hash-copies \
  --realm example.com --uri "$MONGO_URI" --db app
```

- `--realm` must be the deployment's `REALM`, exactly as the router and the clients use it.
  With any other value, no wrapped account can log in.
- `--prefix` is the collection prefix (default `unsaid_`). `--kdf` takes KDF parameters as JSON
  (default `kdf_v1`).
- It prints counts and `user_id`s only. The exit status is 1 if any record could not be wrapped
  or changed during the run (run it again), and 2 for a usage error or the refusal.

The deployed flow is tested end to end in `test/migrate.test.ts` (`pnpm --filter @unsaid/migrate-bcrypt test`):
it migrates a MongoDB, then logs in with the real router and the real client.
