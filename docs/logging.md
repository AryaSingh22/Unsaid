# Log events (`@unsaid/server`)

What the router logs, and what it must never log. Rules: SPEC §10.6, D-029, D-044 (4).
Source of truth for the shape: `packages/server/src/log.ts` (`UnsaidLogEvent`).

## Sink

`unsaidRouter({ log })` takes one function that receives each event as an object. The default
writes one JSON line per event to stdout. A sink that throws does not change the response.

## Event fields

The set of fields is closed: the type allows nothing else, and the router builds every event from
data-free values only.

| Field | Always | Value |
|---|---|---|
| `event` | yes | `register`, `verify`, `login_start`, `login_finish`, `password_change_start`, `password_change` (S14), `reset_request`, `reset_complete` (S15), `upgrade` (S16), `legacy_login` (S17), `mail` (D-050); OPAQUE (SPEC §11): `opaque_register_start`, `opaque_register_finish`, `opaque_login_start`, `opaque_login_finish` (D-063), `opaque_password_change_start`, `opaque_password_change`, `opaque_reset_complete` (D-064), `opaque_reset_start` (R4 C1, D-066) |
| `result` | yes | `ok`, `check_email`, `second_factor_required`, `invalid_request` (400), `invalid_credentials` (401), `forbidden_origin` (403), `conflict` (409: a lost `password_change`, `reset_complete` or proof-form `upgrade` swap, or a `legacy_login` whose record stopped being legacy and active before its token was stored), `rate_limited` (429), `internal_error` (500) |
| `at` | yes | RFC 3339 UTC, second precision, from the router's clock |
| `ip` | yes | coarse client address: `a.b.c.0/24` (IPv4, including IPv4-mapped) or `xxxx:xxxx:xxxx::/48` (IPv6); `unknown` if absent |
| `user_ref` | pre-auth, when the request carried a valid username (or, for `reset_request`, a valid email) | base64url of `HMAC-SHA256(server_secret, "unsaid/log-user/" ‖ username_norm)` (of `email_norm` for `reset_request`, SPEC §10.6), computed in WASM. Written whether or not the user or address exists, so a log reader cannot tell which exist. Also on `opaque_register_start`, `opaque_register_finish`, `opaque_login_start` and `opaque_login_finish` (until it succeeds). `verify`, `reset_complete`, `opaque_reset_start` and `opaque_reset_complete` carry neither `user_ref` nor `user_id` (no name in the request, and not an authentication) |
| `user_id` | only after successful authentication | the record's base64url `user_id`; replaces `user_ref`. Set on a successful `login_finish`, `opaque_login_finish` or `legacy_login` (also on their `second_factor_required` events), and on every `password_change_start` / `password_change` / `upgrade` / `opaque_password_change_start` / `opaque_password_change` event once the request's session checked out (the session is the authentication; a request without a live session has neither field) |
| `reason` | on failures | a data-free internal reason: an `UnsaidError` reason or a fixed string such as `per-IP bucket empty`, `account backoff`, `unknown challenge`, `backend failure`, `wasm_trap` (D-049), `record changed during authentication` and `session revocation failed after swap` (D-056), `legacy migration not enabled` and `legacy checks at capacity` (D-060), `record changed since login start` / `record changed since change start` (D-063, D-064), `invalid credentials: OPAQUE login state rejected` (a sealed state that does not open, R4 I1, D-067). Never sent to the client |

Example:

```json
{"event":"login_finish","result":"invalid_credentials","at":"2027-01-15T08:00:00Z","ip":"203.0.113.0/24","user_ref":"q0f…","reason":"proof rejected"}
```

## Never logged

Passwords, `pw_bytes`, `x`, `r`, `s`, KDF output, session / reset / verification / upgrade
tokens, `server_secret`, OPAQUE `ServerSetup` (CLAUDE.md rule 3), OPAQUE messages and the (sealed)
OPAQUE login state, and backend error text (a duplicate-key message can quote a username).

## Checks

- `tools/check-log-fields.mjs` (CI): a grep over source files for log sinks (`console.*`,
  `process.stdout/stderr.write`, `log(`, `emit(`, Rust print/`write!`/`panic!`/`log`/`tracing`
  macros) whose call text names a forbidden value. It has blind spots; it is not a proof.
- `packages/server/test/log.test.ts`: every event of a full register → login → failure run is
  checked for the password, the proof's `s`, the session token and the secret.
