# force-reset

An operator command for `@unsaid/server` (SPEC §10.2, §9.6, D-061, D-090). It lists the accounts
that should not stay as they are, and with `--apply` it forces their owners to reset the password.

## Why

`login/start` answers unknown usernames from a fixed template: a fake salt, the default `kdf` and
mode `schnorr-v1`. A real record that differs from the template shows that the account exists
(SPEC §10.2, §2.4): a `kdf` older than the default, a mode other than `schnorr-v1`, and so on. The
upgrade at login (SPEC §9.5) closes this for users who log in. This tool closes it for those who
don't. It also catches wrapped bcrypt accounts (SPEC §9.6) that are past the router's
`wrap.maxAgeDays`. Those accounts can no longer log in anyway, so their owners must reset.

## What it selects

Only `active` records. Pending and already locked records are left alone. A record is selected if:

- **`kdf`**: its `kdf` has any cost (`m_kib`, `t`, `p`) below `--kdf-below`. That is the rule the
  upgrade offer uses (D-053). Pass the router's `kdf.default`. Records without a `kdf`
  (`legacy-bcrypt`, `opaque-v1`) never match this rule.
- **`mode`**: its mode is in `--mode` (comma-separated: `schnorr-v1`, `schnorr-bcrypt-wrap-v1`,
  `legacy-bcrypt`, `opaque-v1`).
- With `--older-than-days N`, the two rules above only select records whose `updated_at` is at
  least N days old. `updated_at` changes on every credential or status write, so a recent
  login that took the upgrade, a password change or a reset all restart the clock.
- **`wrap_expired`**: a `schnorr-bcrypt-wrap-v1` record with `now ≥ bcrypt.wrapped_at +
  --wrap-max-age-days` (default 180). This is the router's own test (D-055). Pass the router's
  `wrap.maxAgeDays`. The age filter does not apply to this rule.

## What `--apply` does

For each selected record, the tool makes one filtered update: same `user_id`, still `active`,
same `record_rev` as read. The update sets `status: "locked"` and `updated_at`, and increments
`record_rev`. This is exactly the lock the router applies after too many failures (SPEC §10.4).
Then the tool deletes every session of that user. The revision bump also makes any login already
in flight fail (D-056).

From then on, every login of that account gets the uniform 401. The owner gets back in only through
**password reset** (SPEC §9.4), which works from any status. OPAQUE accounts remain OPAQUE. Other accounts normally use
the current Schnorr defaults unless the client explicitly selects OPAQUE. The tool sends no mail. For a Schnorr account (wrapped
records past their period included), the router does it at the owner's next login: a correct
password for a locked account still gets the 401, but also queues an `unlock_account` mail with a
reset link, at most 3 reset mails per address per hour (SPEC §10.2, D-093). OPAQUE and
`legacy-bcrypt` accounts get no such mail. Tell those users through your own channel, or let them
find the reset link on the login page.

If a record changes between the read and the write (a login locked it, a password change or an
upgrade replaced it), it does not match. It is counted as a conflict, it keeps its sessions, and
the tool exits with status 1. Run the tool again.

## Usage

```bash
pnpm install   # links mongodb and the nodejs build of unsaid-wasm
# List (writes nothing):
node tools/force-reset/cli.mjs --uri "$MONGO_URI" --db app \
  --kdf-below '{"alg":"argon2id","m_kib":65536,"t":3,"p":1}' \
  --mode legacy-bcrypt --older-than-days 90 --wrap-max-age-days 180
# Lock them:
node tools/force-reset/cli.mjs --apply --uri "$MONGO_URI" --db app \
  --kdf-below '{"alg":"argon2id","m_kib":65536,"t":3,"p":1}' \
  --mode legacy-bcrypt --older-than-days 90 --wrap-max-age-days 180
```

- `--prefix` is the collection prefix (default `unsaid_`).
- It prints counts by reason and by mode, then one line per record: `user_id`, mode and reasons.
  It never prints usernames, emails, salts or keys.
- Every record is decoded strictly (the same decoder as the router). A record that does not
  decode is reported by `user_id` and left alone.
- Exit status: 0 on success; 1 if a record could not be read or changed during the run; 2 for a
  usage error.

Tested against a real MongoDB written by the real router in `test/force-reset.test.ts`
(`pnpm --filter @unsaid/force-reset test`).
