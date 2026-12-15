# Unsaid protocol v1 — Schnorr modes

> **Scope.** The wire protocol for the Schnorr modes `schnorr-v1` and `schnorr-bcrypt-wrap-v1`
> (SPEC §7–§10): every HTTP message, the transcript, the error model and the lifecycle flows.
> OPAQUE (`opaque-v1`, SPEC §11) has its own message flow, summarized in [§12](#12-mode-3-opaque-v1-pointer).
>
> **Authority.** SPEC.md is normative. This document spells SPEC out byte by byte. If the two disagree,
> SPEC wins and the disagreement is a bug to report. Where SPEC is silent, this document does
> **not** invent behaviour. S01 marked each gap as **OQ-n**. R0 ruled on all of them and R0f wrote the rulings into
> SPEC (D-030). [§11](#11-resolved-questions) maps each OQ to its resolution.
>
> **Example values** are random bytes of the right length. Example `response` scalars are canonical (`< ℓ`), but
> points are not valid and no example is a test vector. Real vectors live in `test-vectors/` (S06).

---

## 1. Conventions

### 1.1 Encoding
- **Bytes in JSON** are **base64url without padding** (RFC 4648 §5), everywhere (SPEC §7).
- Decoders are **strict** (CLAUDE.md rule 5): they reject `=` padding, characters outside the base64url
  alphabet, non-zero trailing bits (non-canonical encodings), and any decoded length other than the
  field's fixed length. A decode failure is handled like any other failure on that endpoint (see each endpoint's error table).
- **Strings** (`username`, `mode`, `purpose`, `status`, `error`) are JSON strings, UTF-8.
- **Content type:** `application/json` for request and response bodies. Requests with any other `Content-Type`
  are rejected with `400 invalid_request` (SPEC §10.5, D-027: HTML forms cannot send this type).
- **Origin check:** every `POST` must carry an `Origin` header in `allowed_origins` (default `expected_origin`);
  otherwise `403 {"error":"forbidden_origin"}`. This blocks CSRF and login CSRF.
- **Session cookie:** `__Host-unsaid_session` (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`).
- **Paths** are relative to a configurable base path, default **`/unsaid`** (SPEC §8.4). So
  `POST /login/start` means `POST /unsaid/login/start` by default.

### 1.2 Field catalogue

| Field | Decoded bytes | base64url chars | Value |
|---|---|---|---|
| `salt` | 16 | 22 | random, chosen by the client at registration/change/reset/upgrade |
| `user_id` | 16 | 22 | random, chosen by the server; never sent on the wire in v1 |
| `challenge_id` | 16 | 22 | random, chosen by the server (SPEC §8.4) |
| `nonce` | 32 | 43 | random, chosen by the server (SPEC §8.4) |
| `public_key` (`X`) | 32 | 43 | canonical compressed Ristretto255 encoding (RFC 9496 §4.3.2); identity rejected |
| `commitment` (`R`) | 32 | 43 | canonical compressed Ristretto255 encoding; identity rejected (SPEC §8.3) |
| `response` (`s`) | 32 | 43 | scalar, 32-byte little-endian, canonical (`s < ℓ`), decoded with `Scalar::from_canonical_bytes` (SPEC §8.3) |
| `client_binding` | variable | — | **plain UTF-8 text, not base64url** (`origin:https://…` or `web-unbound`, SPEC §13.3, D-040); its bytes enter the transcript as-is; optional |
| `policy_proof` | 14,656 | 19,542 | UltraHonk ZK proof of `circuits/policy` (SPEC §12.3, D-081, D-083), proof bytes only (public inputs not included; the server rebuilds them); strict base64url, 1 B…32 KiB accepted, `null`/empty/padded refused. Optional, `POST /register` only (D-085). It is bound to the body by `reg_binding` = the field element of the first 31 bytes, big-endian, of SHA-256(JCS(body without `policy_proof`)), JCS = RFC 8785 |
| reset `token` | 32 | 43 | random; server stores only `SHA-256(token)` (SPEC §9.4) |
| session token | 32 | — | random; sent as cookie `__Host-unsaid_session`; server stores only `SHA-256(token)` (SPEC §10.5). Cookie value: base64url, no padding, 43 chars (SPEC §8.5) |
| `username` | — | — | JSON string; the server normalizes it with RFC 8265 UsernameCaseMapped (SPEC §7.1) |
| `email` | — | — | JSON string; **required** at registration (SPEC §7, D-025); normalized by trimming and lowercasing |
| `kdf` | — | — | object `{"alg":"argon2id","m_kib":<int>,"t":<int>,"p":<int>}`; v1 default `m_kib=19456, t=2, p=1` (SPEC §7) |
| `mode` | — | — | `"schnorr-v1"` \| `"schnorr-bcrypt-wrap-v1"` (\| `"opaque-v1"`, SPEC §11) |
| `expires_at` | — | — | challenge or token expiry: RFC 3339 UTC string with `Z`, second precision, e.g. `"2026-12-07T12:01:00Z"`; informational, the server's clock decides (SPEC §8.5) |

`ℓ = 2^252 + 27742317777372353535851937790883648493` (order of the Ristretto255 group).
`G` is the Ristretto255 base point.

### 1.3 Constants

| Name | Bytes (ASCII unless noted) | Length |
|---|---|---|
| Transcript protocol label | `unsaid/v1/schnorr` | 17 |
| Purpose: login | `login` | 5 |
| Purpose: password change | `change-password` | 15 |
| Purpose: upgrade | `upgrade` | 7 |
| Group name | `ristretto255` | 12 |
| Generator `G.compress()` | hex `e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76` | 32 |
| Mode | `schnorr-v1` | 10 |
| Mode | `schnorr-bcrypt-wrap-v1` | 22 |
| Default client binding (plain web) | `web-unbound` | 11 |
| Fake-salt HMAC label | `unsaid/fake-salt/` | 17 |
| Fake-key HMAC label | `unsaid/fake-key/` | 16 |
| Log-reference HMAC label | `unsaid/log-user/` | 16 |
| KDF salt-input label (SPEC §6) | `unsaid/v1/salt` | 14 |
| `kdf_floor` | `m_kib ≥ 19456, t ≥ 2, p ≥ 1` | — |
| `kdf_ceiling` | `m_kib ≤ 262144, t ≤ 10, p ≤ 4` | — |
| bcrypt cost window (wrap mode) | `4 ≤ cost ≤ 16` | — |
| Challenge TTL | 60 s | — |
| Reset token TTL | 15 min | — |
| Session lifetime | 24 h absolute, 2 h idle (configurable) | — |

Labels are exactly these bytes, with no terminator and no length prefix of their own. Merlin frames
them (see §2.1).

---

## 2. Transcript (SPEC §8.1)

### 2.1 Framing
The transcript is a Merlin transcript (STROBE-128). Byte-level framing comes from Merlin, not from us:

- `Transcript::new(L)` initialises STROBE with the protocol label `"Merlin v1.0"`, then performs
  `append_message(b"dom-sep", L)`.
- `append_message(label, msg)` = `meta-AD(label)` ‖ `meta-AD(u32_le(len(msg)))` ‖ `AD(msg)`.
  Every value therefore carries its label and its 4-byte little-endian length. Two different
  field sequences can never produce the same input stream.
- `challenge_scalar(label)` = `Scalar::from_bytes_mod_order_wide(challenge_bytes(label, 64 bytes))` (SPEC §8.1).

### 2.2 Field order (exact)

| # | Label (bytes) | Value | Len | Prover's source | Verifier's source |
|---|---|---|---|---|---|
| 0 | `dom-sep` (by `new`) | `unsaid/v1/schnorr` | 17 | constant | constant |
| 1 | `purpose` | `login` \| `change-password` \| `upgrade` | 5 / 15 / 7 | the flow it is running | the **stored challenge's** purpose (must equal the endpoint's purpose, see §3) |
| 2 | `group` | `ristretto255` | 12 | constant | constant |
| 3 | `generator` | `G.compress()` | 32 | constant | constant |
| 4 | `realm` | `REALM` | var | client configuration, never a server response (SPEC §8.1) | server configuration |
| 5 | `username` | UTF-8 of normalized username | var | client normalizes the typed username | normalized username of the stored challenge (equal to the request's, checked) |
| 6 | `mode` | `schnorr-v1` \| `schnorr-bcrypt-wrap-v1` | 10 / 22 | `mode` from `login/start` (or the start response of the flow) | stored record's mode; `schnorr-v1` for unknown users (§7) |
| 7 | `public-key` | `X` compressed | 32 | `X = x·G` it just derived | stored record's `X`, or `X_dummy` (§7) |
| 8 | `client-binding` | `BINDING` | var | SPEC §13.3; `web-unbound` in plain web | the request's `client_binding` **only after** it passed the accept-set check (SPEC §13.3, D-021): `origin:` ‖ `expected_origin`, or `web-unbound`/absent when `require_origin_binding = false`; anything else is rejected before the transcript is built |
| 9 | `challenge-id` | `challenge_id` | 16 | from the start response | from the request (the challenge consumed under it) |
| 10 | `nonce` | `nonce` | 32 | from the start response | from the **stored challenge** (never from the request) |
| 11 | `action` | `""` (login) or `NEW_RECORD` (change-password, upgrade) | 0 / 61 | empty, or the `new` payload it is about to send | empty, or `NEW_RECORD` rebuilt from the request's `new` object |
| 12 | `commitment` | `R` compressed | 32 | `R = r·G` | decoded `commitment` from the request |
| — | `challenge` (draw) | `c` | — | `challenge_scalar(b"challenge")` | same |

**Frozen Heart rule (SPEC §8.1):** every public value of the statement and every prover message is
absorbed before `c` is drawn. Adding, removing or reordering a field means a new protocol version
(CLAUDE.md rule 1).

**`NEW_RECORD` (61 bytes, SPEC §8.1, D-020):**

| Offset | Bytes | Value |
|---|---|---|
| 0 | 1 | `0x01` = argon2id |
| 1 | 16 | `new.salt` |
| 17 | 4 | `u32_le(new.kdf.m_kib)` |
| 21 | 4 | `u32_le(new.kdf.t)` |
| 25 | 4 | `u32_le(new.kdf.p)` |
| 29 | 32 | `new.public_key` |

A change or upgrade proof therefore authorizes exactly one replacement record. Substituting `new` makes the proof fail.

**KDF salt input (SPEC §6, D-022).** Argon2id's salt is not the raw 16-byte `salt` but
`salt_in = "unsaid/v1/salt" ‖ u32_le(len REALM) ‖ REALM ‖ u32_le(len USERNAME_NORM) ‖ USERNAME_NORM ‖ salt`.
The client checks every received `kdf` against `[kdf_floor, kdf_ceiling]` before deriving, and the server checks every
`new.kdf` the same way.

**Not in the transcript:** the *current* record's `salt`, `kdf`, `expires_at`, `record_version`. None of them is part of the Schnorr
statement "I know `x` with `X = x·G`". They only steer how the client derives `x`. If the server
sends the wrong ones, the client derives the wrong key and the proof fails. Downgrade risk from a
malicious server is discussed in `threat-model.md` (row 5).

### 2.3 Proof (SPEC §8.2–§8.3)
Prover:
```
check kdf ∈ [kdf_floor, kdf_ceiling]                // SPEC §6; abort otherwise
x, X  = derive(pw, realm, username, salt, kdf)       // SPEC §6 (salt_in binds realm + username); wrap: input is h (§8)
t     = transcript fields 0–11 (11 = action)
rng   = t.clone().build_rng()
           .rekey_with_witness_bytes(b"x", x_bytes)
           .finalize(OsRng)                         // hedged nonce
r     = Scalar::random(rng);  R = r·G
t.append_message(b"commitment", R)
c     = challenge_scalar(b"challenge")
s     = r + c·x  (mod ℓ)
send commitment = R (32 B), response = s (32 B LE); zeroize x, r
```
`t_clone` is taken after field 11 (`action`) and before `commitment` (SPEC §8.2). The verifier never
recomputes `r`, so this only matters for deterministic test vectors.

Verifier (check order is normative; every failure gives the same 401, §10):
1. Decode `challenge_id` (16 B). **Atomically consume** the challenge (delete-on-read, SPEC §10.7). Fail if it is missing or expired.
   The challenge is gone from here on, whatever happens next.
2. Check `challenge.username == normalize(request.username)` (where the request carries a username) and
   `challenge.purpose == endpoint purpose` (SPEC §8.3). For E6/E9 the challenge's username must equal the session's.
   Check `client_binding` against the accept set (SPEC §13.3): `origin:` ‖ `expected_origin`, or absent/`web-unbound`
   only when `require_origin_binding = false`. A binding for any other origin fails here.
3. Decode `R` strictly (canonical Ristretto); reject the identity.
4. Decode `s` with `Scalar::from_canonical_bytes`; reject non-canonical.
5. Build `action` (empty for login, `NEW_RECORD` from the request's `new` for change/upgrade). Recompute `c` with the record's `X`, or `X_dummy` for an unknown user.
6. Accept iff `s·G == R + c·X` (vartime multiscalar multiplication is allowed: every input is public) **and** the
   record is real and in a state that may log in, combined in constant time (SPEC §10.2).

---

## 3. Challenges

Stored object (SPEC §8.4, §10.7):

| Field | Value |
|---|---|
| `challenge_id` | 16 random bytes (lookup key) |
| `nonce` | 32 random bytes |
| `username` | normalized username |
| `purpose` | `login` \| `change-password` \| `upgrade` |
| `expires_at` | issue time + 60 s |

Store interface: `put(challenge)`, `consume(challenge_id) -> Option<Challenge>`, which is an atomic
delete-on-read. The MongoDB implementation uses a TTL index on `expires_at` plus `findOneAndDelete`.
The TTL index reaps lazily, so `consume` **must** also compare `expires_at` with the current time.
Each challenge allows **one** verification attempt.

Challenges are issued by: `login/start` (purpose `login`), `password/change/start` (`change-password`),
and a `login/finish` success that offers an upgrade (`upgrade`).

---

## 4. Endpoint index

Every endpoint in SPEC §8.4 and §9:

| # | Method + path | SPEC | Auth needed | Success |
|---|---|---|---|---|
| E1 | `POST /register` | §8.4, §9.1 | none | `202 {"status":"check_email"}` always |
| E2 | `POST /verify` | §9.1 step 4 | verification token | `200 {"status":"ok"}`; record `active` |
| E3 | `POST /login/start` | §8.4, §9.2 | none | `200 {challenge_id, nonce, salt, kdf, mode, expires_at}` |
| E4 | `POST /login/finish` | §8.4, §9.2, §9.5 | proof | `200` + `Set-Cookie: __Host-unsaid_session=…` (+ optional `upgrade`) |
| E5 | `POST /password/change/start` | §9.3 | session | `200` login-start shape, purpose `change-password` |
| E6 | `POST /password/change` | §9.3 | session + proof | `200 {"status":"ok"}`; record swapped, other sessions revoked |
| E7 | `POST /password/reset/request` | §9.4 | none | `202` always |
| E8 | `POST /password/reset/complete` | §9.4 | reset token | `200 {"status":"ok"}`; record replaced, account `active`, all sessions revoked, no login |
| E9 | `POST /upgrade` | §9.5 | session + (proof **or** `upgrade_token`) | `200 {"status":"ok"}`; record swapped |
| E10 | `POST /legacy/login` | §9.6 lazy path | bcrypt password until upgrade | `200` + session cookie + `upgrade {kdf, upgrade_token, expires_at, mode}` |

The **registration payload** (`new`) used by E1, E6, E8 and E9 is
`{salt, kdf, public_key, policy_proof?}`. E1 also carries `username` and `email` (required).

**Uniform failure** (SPEC §10.1): every authentication failure returns

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/json

{"error":"invalid_credentials"}
```

with byte-identical headers. The real reason is logged internally (SPEC §10.6).

---

## 5. Endpoints

### E1 — `POST /register`
**Request**

| Field | Req. | Type / bytes |
|---|---|---|
| `username` | yes | string |
| `email` | yes | string |
| `salt` | yes | 16 B |
| `kdf` | yes | kdf object |
| `public_key` | yes | 32 B, canonical Ristretto, not identity |
| `policy_proof` | no (yes if policy requires it) | §12 bytes |

```json
{
  "username": "Alice",
  "email": "alice@example.com",
  "salt": "UMm7xxqDxl-yWnOjATm_kA",
  "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
  "public_key": "fpLCp5HejEoiN8cNXZ1dZ9ztOBFNezPbm7aBf-o4jtM"
}
```

**Response** (always the same, SPEC §9.1 step 3, §10.3). Note: the response hides whether the *email* is taken. Whether
the *username* is taken leaks through the registrant's own mailbox (a link arrives only if it was free) unless the
deployment uses emails as usernames (SPEC §10.3).
```http
HTTP/1.1 202 Accepted
Content-Type: application/json

{"status":"check_email"}
```

**Server behaviour.** Normalize the username, validate `X` (decodes, not identity), and validate the proof
if the policy requires one. Reserve a mail slot. A capped retry returns the same accepted
response and preserves the previous pending record and link. With a slot available,
- username/email free → create a `pending_verification` record (fresh `user_id`, `record_version: 1`,
  `mode: "schnorr-v1"`) and email a verification link (E2);
- email held only by a `pending_verification` record → replace that record (new key, new verification token) and email the new link (SPEC §9.1 step 6);
- taken by an active account → email the existing owner "someone tried to register with your address" (capped, SPEC §10.4); create nothing.

**Error cases**

| Condition | Response | Notes |
|---|---|---|
| username free | `202 check_email` | |
| username or email taken | `202 check_email` | identical body and headers; equal work and asynchronous mail, so timing matches (SPEC §10.3) |
| `public_key` fails to decode, is non-canonical, or is the identity | `400 invalid_request` | depends only on the request, so a distinct error leaks nothing about other accounts |
| `policy_proof` missing (when required) or invalid | `400 invalid_request` | same reasoning |
| `salt`/`kdf` malformed, `kdf` outside `[kdf_floor, kdf_ceiling]` | `400 invalid_request` | |
| username fails UsernameCaseMapped, or `email` missing/invalid | `400 invalid_request` | |
| unparseable JSON / wrong content type / body > 64 KiB (also with `policy_proof`, D-083) | `400 invalid_request` | |
| missing or foreign `Origin` | `403 forbidden_origin` | |
| per-IP token bucket exhausted (default 30/min, SPEC §10.4) | `429 rate_limited` + `Retry-After` | depends only on the caller's IP |

### E2 — `POST /verify` (SPEC §9.1 steps 4–7, D-028)
The verification email links to `https://<app>/verify#t=<token>`. The token is in the **fragment**, so it reaches neither
server logs nor `Referer`. The landing page reads it and posts:
```json
{ "token": "nQ0bGJ3h2mX4w6V8yZ1aC3eE5gI7kM9oQ1sU3wY5a7c" }
```
Token: 32 random bytes, server stores `SHA-256(token)`, TTL 24 h, single use. `GET` never changes state, so a mail scanner
that pre-fetches the link cannot activate anything.

| Condition | Response |
|---|---|
| valid token | `200 {"status":"ok"}`; `status: pending_verification → active`; no session |
| token malformed, unknown, used or expired | `401 {"error":"invalid_credentials"}` |
| malformed body / wrong content type | `400 invalid_request` |

Pending records expire after 24 h. A new E1 for an email held only by a pending record **replaces** that record and its
token. E8 on a pending account activates it.

### E3 — `POST /login/start`
**Request**
```json
{ "username": "Alice" }
```

**Response 200**

| Field | Bytes | Value |
|---|---|---|
| `challenge_id` | 16 | new challenge (purpose `login`, normalized username, TTL 60 s) |
| `nonce` | 32 | the challenge's nonce |
| `salt` | 16 | record's salt, or the fake salt (§7) |
| `kdf` | — | record's kdf, or the current default |
| `mode` | — | record's mode, or `schnorr-v1` |
| `expires_at` | — | challenge expiry (RFC 3339 UTC) |
| `bcrypt` | — | `{variant, cost, salt}`, **only** for `schnorr-bcrypt-wrap-v1` records (SPEC §8.4) |

```json
{
  "challenge_id": "YlAl5cWl-dO6AtBroDOZTg",
  "nonce": "jtjlZQc5WkL2Go1cLqy_NLrSRW6bcRGrECHaIwDwvHk",
  "salt": "UMm7xxqDxl-yWnOjATm_kA",
  "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
  "mode": "schnorr-v1",
  "expires_at": "2026-12-07T12:01:00Z"
}
```

For a `schnorr-bcrypt-wrap-v1` record the response adds `"bcrypt": {"variant": "2b", "cost": 12, "salt": "<16 B>"}`.
This reveals that the account exists and is unmigrated, an accepted leak (SPEC §2.4). For a `legacy-bcrypt` record
`mode` is `"legacy-bcrypt"` and the client continues with E10.

**Error cases**

| Condition | Response | Notes |
|---|---|---|
| known user, `active` | `200` real values | |
| unknown user | `200` fake salt, default kdf, `schnorr-v1`, **real stored challenge** | SPEC §10.2 |
| known user, `pending_verification` or `locked` | `200` real values, exactly as for `active` | SPEC §10.2 |
| per-account backoff active (≥ 5 consecutive failures) | normal `200` (challenge issued) | backoff is enforced at E4, not here (SPEC §10.4) |
| per-IP token bucket exhausted | `429 rate_limited` + `Retry-After` | |
| username fails normalization | `400 invalid_request` | depends only on the request |
| unparseable JSON etc. | `400 invalid_request` | |

### E4 — `POST /login/finish`
**Request**

| Field | Req. | Bytes |
|---|---|---|
| `challenge_id` | yes | 16 |
| `username` | yes | string |
| `commitment` | yes | 32 (`R`) |
| `response` | yes | 32 (`s`) |
| `client_binding` | no | plain UTF-8 text (not base64url), §13.3; absent means `web-unbound` |

```json
{
  "challenge_id": "YlAl5cWl-dO6AtBroDOZTg",
  "username": "Alice",
  "commitment": "xYff1sjWwBOzJ5NSs4iWhf90vVLltCH2TKbJ-H__TUs",
  "response": "m0lcIbJ8FZjWqFerLDOfn8jwEeQ_UzWhLmGHPP9IpwQ"
}
```

**Server behaviour.** Verifier steps 1–6 (§2.3) with purpose `login`. On success: reset the account's
failure counter (SPEC §10.4), call the optional `onPrimaryAuthSuccess(user)` hook (SPEC §10.5), create
a session, and set the cookie.

**Response 200**
```http
HTTP/1.1 200 OK
Set-Cookie: __Host-unsaid_session=ckhRmQu8Jzk3mt6fM3Pvg1CVI3iXMywB2_z54eKWmEY; HttpOnly; Secure; SameSite=Lax; Path=/
Content-Type: application/json
```
```json
{ "status": "ok" }
```
When the record's `record_version`,
`mode` or `kdf` is older than the server's current default, the body contains (SPEC §9.5):
```json
{
  "upgrade": {
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "mode": "schnorr-v1",
    "challenge_id": "jfOsd-zmzFPRRUHwe-5mtA",
    "nonce": "1wxSJCrQ0S6dxWkTG7ZRZ6jpjf0Q_bH_DL33F7s8XTs",
    "expires_at": "2026-12-07T12:02:00Z"
  }
}
```
(alongside `"status": "ok"`). This issues a new stored challenge with purpose `upgrade` and the same username.

If the second-factor hook returns `"require_second_factor"`: `200 {"status":"second_factor_required"}` and **no**
session cookie (SPEC §8.5). The second-factor ticket is specified when the hook is built.

**Error cases** (every row gives `401 {"error":"invalid_credentials"}` unless marked OQ)

| Condition | Response |
|---|---|
| `challenge_id` not 22 valid base64url chars / not 16 B | 401 |
| challenge never issued, already consumed, or expired | 401 |
| challenge purpose ≠ `login` (e.g. a change challenge replayed here) | 401 |
| `normalize(username) ≠ challenge.username` | 401 |
| `username` fails normalization | 401 |
| `commitment` malformed / non-canonical / identity | 401 |
| `response` malformed / `≥ ℓ` | 401 |
| `client_binding` malformed, for an origin other than `expected_origin`, or absent/`web-unbound` while `require_origin_binding = true` | 401 |
| unknown user (verified against `X_dummy`, always fails) | 401 |
| record `pending_verification` or `locked` | 401 (counted); correct proof on a `locked` account also emails a reset link (SPEC §10.2) |
| per-account backoff active | `429 rate_limited` + `Retry-After`, no verification; same for unknown usernames |
| proof equation fails | 401 |
| unparseable JSON / missing fields / wrong types | `400 invalid_request` |

Every failure on a known *or unknown* username increments the per-username failure counter (SPEC §10.4).

### E5 — `POST /password/change/start`
**Auth:** valid `__Host-unsaid_session` cookie. Request body: `{}` (SPEC §9.3). The username comes from the session.

**Response 200:** a fresh challenge with purpose `change-password`, bound to the session's normalized username.
Same shape as E3 (SPEC §9.3), including `bcrypt` for wrap records:
```json
{
  "challenge_id": "uRIBFxdhZevOuWDRy5_Kpg",
  "nonce": "pNm_GJBOuhIkPVz2Xm5IcbMW9SVdiChByYl39U5Iv14",
  "salt": "UMm7xxqDxl-yWnOjATm_kA",
  "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
  "mode": "schnorr-v1",
  "expires_at": "2026-12-07T12:01:00Z"
}
```

**Error cases**

| Condition | Response |
|---|---|
| no cookie / unknown, expired, idle-timed-out or revoked session | 401 |
| unparseable body | `400 invalid_request` |

### E6 — `POST /password/change`
**Auth:** valid session **and** a proof of the current key with purpose `change-password`.

**Request**
```json
{
  "challenge_id": "uRIBFxdhZevOuWDRy5_Kpg",
  "commitment": "xEizLNGgbBHhKQzl9P6XyTkazGyWKPKoPTHSpCVRJ-k",
  "response": "xaSbvemWn-tyZA-aFoLVhQAqkus5H4IFhYcy1fPqFAw",
  "new": {
    "salt": "jDv3uYAqyrVGAMimh996-A",
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "public_key": "j_o7Hx2vtlsJuHVp_4YFI1bBcXanfLM8NfOdj0-qMig"
  }
}
```
There is no `username` field. The transcript username is the challenge's, and it must equal the session
user's. An optional `client_binding` follows the same accept-set rule as E4 (SPEC §13.3); absent means `web-unbound`.

**Server behaviour.** Verifier steps 1–6 against the **current** record. Then a single atomic update,
compare-and-swap on `record_rev` (an integer incremented by every swap), replaces `salt`, `kdf` and `public_key` (and `mode`/`record_version`,
set to `schnorr-v1` and current, SPEC §9.3). Finally it revokes **all other** sessions of the user; the current session survives under a **new** token (fresh
`Set-Cookie`, SPEC §9.3).

**Response:** `200 {"status":"ok"}`. `new` is validated **before** the challenge is consumed (SPEC §8.5).

**Error cases**

| Condition | Response |
|---|---|
| no / invalid session | 401 |
| challenge missing, consumed, expired, wrong purpose, or other user's | 401 |
| `commitment` / `response` malformed or non-canonical | 401 |
| proof equation fails | 401 |
| `new` payload invalid (bad `X`, identity, bad salt/kdf, kdf outside window, missing/invalid required policy proof) | `400 invalid_request`; challenge not consumed |
| compare-and-swap lost (record changed concurrently) | `409 conflict`; challenge consumed, client restarts |
| wrong proof | 401; counts toward the per-account counter; backoff active → `429` (SPEC §10.4) |

### E7 — `POST /password/reset/request`
```json
{ "email": "alice@example.com" }
```
**Response** (always):
```http
HTTP/1.1 202 Accepted
Content-Type: application/json

{"status":"check_email"}
```

**Server behaviour.** If the email belongs to an account: create a 32-byte random token, store
`SHA-256(token)` with TTL 15 min and single use, and email a link `https://<app>/reset#t=<token>&u=<username>` (the
account's normalized username, which the client needs for the KDF, D-052). The token sits in
the URL **fragment** (never in server logs or `Referer`); the landing page posts it to E8. `GET` never consumes it (SPEC §9.4). Otherwise do nothing
visible.

| Condition | Response |
|---|---|
| email known | 202 |
| email unknown | 202 (identical body, headers and timing: mail is queued, equal store work, SPEC §10.3) |
| email belongs to a `pending_verification` or `locked` account | 202; a token is sent as for an active account (SPEC §9.4) |
| per-IP bucket exhausted | `429 rate_limited` |
| more than 3 reset mails/hour to this address | `202`, no mail sent (SPEC §10.4) |

### E8 — `POST /password/reset/complete`
```json
{
  "token": "UQ5oTdl42TcgG_8krAIkNdEI1NWhq1KlTPR63hIGLpA",
  "new": {
    "salt": "INCnQBxNBMQbaqYoyEX7BQ",
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "public_key": "j_o7Hx2vtlsJuHVp_4YFI1bBcXanfLM8NfOdj0-qMig"
  }
}
```
The default client first discovers the mode with `login/start`. OPAQUE accounts use
the OPAQUE reset endpoints. The server rejects a Schnorr reset for an OPAQUE account
with `409 conflict`. It checks the record revision at replacement as well.

**Server behaviour.** Hash the token with SHA-256 and **atomically consume** the stored hash (lookup by
hash, delete-on-read, check expiry). Replace the record's key material and revoke **all** sessions.

| Condition | Response |
|---|---|
| token malformed (not 43 chars / 32 B) | `401 invalid_credentials` |
| token unknown, used, or expired | `401 invalid_credentials` |
| `new` payload invalid | `400 invalid_request`; token **not** consumed (validated first) |
| success | `200 {"status":"ok"}`; `status = active` (clears `locked`/`pending_verification`), counter reset, `mode = schnorr-v1`, legacy fields deleted, all sessions revoked, **no** session created (SPEC §9.4) |

### E9 — `POST /upgrade`
Offered by E4 (§9.5). The client still holds the password in memory. It derives the **new** key with a
fresh 16-byte salt and the offered `kdf`, and re-derives the **old** `x`, because §8.2 zeroized it after the
login proof. It then proves the old key with purpose `upgrade`. Both derivations must finish inside the
60 s TTL, which starts when E4 responds.

```json
{
  "challenge_id": "jfOsd-zmzFPRRUHwe-5mtA",
  "commitment": "fH0h3b4r6NtEY2D5uWGgXsNvjY7GBRO42kNKvsOMOrc",
  "response": "mPIVw7ehXpwsFYJ89ud5B6fojqZeKsTWNiyu1sodnAI",
  "new": {
    "salt": "jDv3uYAqyrVGAMimh996-A",
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "public_key": "j_o7Hx2vtlsJuHVp_4YFI1bBcXanfLM8NfOdj0-qMig"
  }
}
```
The transcript uses the **current** record's `mode` and `X`. For a wrap-mode record that means
`schnorr-bcrypt-wrap-v1` and the `h`-derived `X`. The server swaps the record atomically. The client then
wipes the password.

**Token variant (lazy bcrypt path, SPEC §9.5–§9.6, D-024).** After E10 the record is `legacy-bcrypt` and has no
Schnorr key, so the upgrade is authorized by the `upgrade_token` from E10's response instead of a proof:
```json
{
  "upgrade_token": "Wm3C5pXz4oX7k5S1bW8l0qzG0q9wFqL2gV2l2dQkHCI",
  "new": {
    "salt": "jDv3uYAqyrVGAMimh996-A",
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "public_key": "j_o7Hx2vtlsJuHVp_4YFI1bBcXanfLM8NfOdj0-qMig"
  }
}
```
The server hashes the token with SHA-256, atomically consumes it, checks it is bound to the session's `user_id` and that
the record is still `legacy-bcrypt`, then swaps to `schnorr-v1` and deletes `legacy_hash` in the same update. A request
with both a token and challenge fields, or with neither, is `400 invalid_request`. An unknown, used or expired token is 401.

| Condition | Response |
|---|---|
| challenge missing, consumed, expired, or wrong purpose | 401 |
| no / invalid session (the one E4 or E10 created, or any later valid one) | 401 |
| `commitment` / `response` malformed | 401 |
| proof fails | 401; record unchanged; the login session stays valid (implied, not stated) |
| `new` invalid | `400 invalid_request`; challenge/token not consumed |
| compare-and-swap lost | `409 conflict` |
| success | `200 {"status":"ok"}`; record is `schnorr-v1` with the offered `kdf` |

### E10 — `POST /legacy/login` (lazy migration, SPEC §9.6, D-024)
Used only when E3 returned `mode = "legacy-bcrypt"`. This is the **only** v1 message that carries a password, and it
does so at most once per migrated account.

**Request**
```json
{ "username": "Alice", "password": "correct horse battery staple" }
```
`password` is the raw string the legacy system hashed (no OpaqueString normalization; bcrypt's 72-byte truncation applies).

**Server behaviour.** Normalize the username, load the record. If it is `legacy-bcrypt` and active, compare with bcrypt
against `legacy_hash`. Otherwise (unknown user, other mode) run a bcrypt comparison against a dummy hash of the same cost,
so timing matches, and fail. Counters and limits are those of E4 (SPEC §10.4). The password is never logged.

**Response 200**
```http
HTTP/1.1 200 OK
Set-Cookie: __Host-unsaid_session=…; HttpOnly; Secure; SameSite=Lax; Path=/
Content-Type: application/json
```
```json
{
  "status": "ok",
  "upgrade": {
    "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },
    "mode": "schnorr-v1",
    "upgrade_token": "Wm3C5pXz4oX7k5S1bW8l0qzG0q9wFqL2gV2l2dQkHCI",
    "expires_at": "2026-12-07T12:05:00Z"
  }
}
```
`upgrade_token`: 32 random bytes, stored as SHA-256, bound to `user_id`, single use, TTL 15 min (D-058). The client derives the
new key from the *normalized* password and posts E9's token variant.

| Condition | Response |
|---|---|
| unknown user, non-legacy record, wrong password | 401 (after the dummy or real bcrypt comparison) |
| `pending_verification` / `locked` | 401, counted as for E4 |
| backoff / rate limit | as E4 |
| malformed body | `400 invalid_request` |

---

## 6. Rate limiting and lockout (SPEC §10.4)

| Rule | Key | Applies to |
|---|---|---|
| backoff after 5 consecutive failures: 1 s, doubling, cap 15 min | normalized username (known or unknown) | enforced at E4, E6, E9, E10 |
| `locked` at 50 consecutive failures; unlock via reset (E7/E8) | normalized username | same |
| every failed proof counts (login, change, upgrade, legacy) | normalized username | E4, E6, E9, E10 |
| token bucket, default 30/min | client IP | E1, E3, E7, E10 |
| ≤ 3 reset mails and ≤ 3 "someone tried to register" notices per hour | recipient email | E1, E7 (excess: still `202`, nothing sent) |
| success resets the counter | — | E4, E6, E9, E10 |

**Enforcement (SPEC §10.4, D-026):** at the verifying endpoint, the server atomically increments the counter and reads
the backoff state *before* verifying. If backoff is active it answers without verifying. Start endpoints (E3, E5) keep
issuing challenges during backoff.

**When a limit trips:** `429 {"error":"rate_limited"}` with a `Retry-After` header, identical for known and unknown
usernames.

---

## 7. Unknown users (SPEC §10.2), byte-level

```
U          = UTF-8(normalized username)                  // SPEC §10.2 username_norm
fake_salt  = HMAC-SHA256(key = server_secret (32 B),
                         msg = "unsaid/fake-salt/" ‖ U)[0..16]
X_dummy    = RistrettoPoint::from_uniform_bytes(          // RFC 9496 §4.3.4 one-way map
               HMAC-SHA512(key = server_secret,
                           msg = "unsaid/fake-key/" ‖ U))   // 64 bytes in
```
- `‖` is plain concatenation. The fixed-length label prefix makes it unambiguous.
- `login/start` returns `fake_salt`, the current default `kdf` and `mode = "schnorr-v1"`, and stores a real challenge.
- `login/finish` runs the full verification against `X_dummy`, so the work matches a real verification. The
  result is then ANDed (constant time, `subtle`) with "record is real", so the unknown-user path **always** fails,
  even for someone who could produce a valid proof (SPEC §10.2, D-023).
- `X_dummy` comes from the one-way map, so nobody knows `log_G(X_dummy)`, not even a holder of `server_secret`.
  (An earlier draft used `wide_reduce(HMAC) · G`, whose discrete log anyone with `server_secret` can compute.)
- The input is the *normalized* username (SPEC §10.2). A real user's salt is the same for `Alice` and `alice`,
  so a fake salt must be too, or case variants reveal which usernames exist.

---

## 8. Wrap mode (`schnorr-bcrypt-wrap-v1`, SPEC §9.6)

Created offline by `tools/migrate-bcrypt` from a legacy bcrypt hash `h`:
```
salt = 16 random bytes
x    = wide_reduce(Argon2id(h_bytes, salt_in(realm, username, salt), kdf_v1));  X = x·G   // SPEC §6
record: mode = schnorr-bcrypt-wrap-v1, bcrypt {cost, salt}, salt, kdf, public_key
DELETE h      // h is login-equivalent from now on
```
Login: the client computes `h = bcrypt(raw_password_bytes, cost, bcrypt_salt)` in WASM. **No OpaqueString
normalization** is applied, and bcrypt's 72-byte truncation still applies. It then proves as in §2.3 with
`h` as the KDF input and `mode = schnorr-bcrypt-wrap-v1` in the transcript. The record moves to
`schnorr-v1` through E9 on the next login.

- E3 returns `bcrypt: {variant, cost, salt}` for wrap records (SPEC §8.4).
- `h_bytes` is the **raw 23-byte bcrypt digest**, not the 60-character modular-crypt string, so `$2a$`/`$2b$`/`$2y$`
  prefixes cannot cause mismatches; `bcrypt.salt` is the 16 raw salt bytes (base64url) (SPEC §9.6).
- **Accepted leak:** unknown users always get `mode = "schnorr-v1"`, so a `schnorr-bcrypt-wrap-v1` reply proves the
  account exists and is unmigrated (SPEC §2.4). Upgrading wrap records at login keeps the window short.

---

## 9. State diagrams

### 9.1 Account status
```mermaid
stateDiagram-v2
    [*] --> pending_verification: E1 register (name free)
    pending_verification --> active: E2 verification link
    active --> locked: 50 consecutive failures
    locked --> active: E8 reset (unlock)
    pending_verification --> active: E8 reset (mailbox proven)
    pending_verification --> [*]: 24 h without verification (expired)
    active --> active: E6 change / E8 reset / E9 upgrade (record swapped)
```

### 9.2 Challenge lifecycle (all purposes)
```mermaid
stateDiagram-v2
    [*] --> Stored: put (E3, E5, or E4 with upgrade offer)
    Stored --> Expired: 60 s elapse
    Stored --> Consumed: consume(challenge_id), atomic delete-on-read
    Expired --> [*]: consume returns None
    Consumed --> [*]: exactly one verification attempt
```

### 9.3 Login (E3 → E4)
```mermaid
stateDiagram-v2
    [*] --> Start
    Start --> Challenged: E3 login/start (real or fake salt)
    Challenged --> Deriving: client runs KDF, builds proof
    Deriving --> Finishing: E4 login/finish
    Challenged --> TimedOut: TTL 60 s
    TimedOut --> [*]: E4 would return 401
    state verify <<choice>>
    Finishing --> verify: consume challenge, verifier steps 1-6
    verify --> Failed: any check fails
    verify --> PrimaryOK: s·G == R + c·X
    Failed --> [*]: 401 invalid_credentials, counter +1
    state hook <<choice>>
    PrimaryOK --> hook: counter reset, onPrimaryAuthSuccess
    hook --> SecondFactor: require_second_factor (OQ-18)
    hook --> SessionIssued: done or no hook
    SessionIssued --> UpgradeOffered: record older than default
    SessionIssued --> [*]: 200 + cookie
    UpgradeOffered --> [*]: 200 + cookie + upgrade (see 9.6)
```

Sequence view:
```mermaid
sequenceDiagram
    participant C as Client (WASM)
    participant S as Server
    participant CS as Challenge store
    C->>S: POST /login/start {username}
    S->>CS: put {challenge_id, nonce, username, purpose=login, expires_at}
    S-->>C: 200 {challenge_id, nonce, salt, kdf, mode, expires_at}
    Note over C: check kdf window<br/>x,X = derive(pw, realm, username, salt, kdf)<br/>r hedged, R = r·G<br/>c = transcript(...R), s = r + c·x
    C->>S: POST /login/finish {challenge_id, username, commitment=R, response=s}
    S->>CS: consume(challenge_id)
    CS-->>S: challenge (or none)
    Note over S: checks 2-6 against record X (or X_dummy)
    S-->>C: 200 + Set-Cookie, or 401 invalid_credentials
```

### 9.4 Password change (E5 → E6)
```mermaid
stateDiagram-v2
    [*] --> Authenticated: valid session
    Authenticated --> Challenged: E5 change/start
    Challenged --> Deriving: client derives current x and new X
    Deriving --> Submitting: E6 password/change
    Challenged --> TimedOut: TTL 60 s
    state verify <<choice>>
    Submitting --> verify: consume, verify with purpose change-password
    verify --> Rejected: proof or session invalid
    verify --> Swapping: proof valid
    Rejected --> Authenticated: 401, record unchanged
    state cas <<choice>>
    Swapping --> cas: compare-and-swap on record_rev
    cas --> Conflict: record changed concurrently (OQ-20)
    cas --> Changed: swap applied
    Changed --> [*]: other sessions revoked, current session kept
```

### 9.5 Password reset (E7 → E8)
```mermaid
stateDiagram-v2
    [*] --> Requested: E7 reset/request (always 202)
    Requested --> NoOp: email unknown
    NoOp --> [*]
    Requested --> TokenIssued: store SHA-256(token), TTL 15 min, email link
    TokenIssued --> TokenExpired: 15 min elapse
    TokenExpired --> [*]
    state consume <<choice>>
    TokenIssued --> consume: E8 reset/complete, atomic consume by hash
    consume --> Rejected: unknown, used, or expired (OQ-21)
    consume --> Replaced: record replaced atomically
    Rejected --> [*]
    Replaced --> [*]: all sessions revoked
```

### 9.6 Upgrade (E4 offer → E9)
```mermaid
stateDiagram-v2
    [*] --> Offered: E4 success with upgrade {kdf, challenge_id, nonce}
    Offered --> Deriving: client re-derives old x, derives new X (fresh salt)
    Offered --> TimedOut: TTL 60 s, record stays old, offered again next login
    Deriving --> Submitting: E9 upgrade (purpose upgrade, proves OLD key)
    state verify <<choice>>
    Submitting --> verify: consume, verify against current record
    verify --> Failed: 401, record unchanged
    verify --> Swapped: atomic swap to current default
    Swapped --> [*]: client wipes password
    Failed --> [*]: client wipes password
```

---

## 10. Error model summary

- **One external failure:** `401 {"error":"invalid_credentials"}`, same headers, for every authentication failure
  (SPEC §10.1). Specifically: unknown user, wrong proof, expired/missing/consumed challenge, malformed point,
  non-canonical scalar, username/challenge mismatch, invalid session.
- **Enumeration-safe 202s:** E1 and E7 always answer 202, whatever the account state.
- **Internal reasons** are logged with event type, user reference (`HMAC-SHA256(server_secret, "unsaid/log-user/" ‖ username_norm)`
  for every pre-auth event, known or unknown user; `user_id` only after success, SPEC §10.6), result,
  coarse IP (/24 or /48) and timestamp. **Never** password, `pw_bytes`, `x`, `r`, `s`, KDF output, session/reset/verification/upgrade
  tokens, `server_secret` or OPAQUE `ServerSetup` (SPEC §10.6).
- **Timing:** real and unknown users must be indistinguishable within noise (SPEC §10.2; smoke test in S07).
- **Other responses (SPEC §8.5):** `400 invalid_request` (malformed request or invalid `new` payload; reason logged,
  never echoed), `403 forbidden_origin` (CSRF check), `409 conflict` (lost compare-and-swap), `429 rate_limited`
  + `Retry-After` (SPEC §10.4). Each depends only on the request or on per-username state kept for unknown users too,
  so none reveals whether an account exists.

---

## 11. Resolved questions

S01 recorded these gaps as open questions (D-019). R0 recommended a ruling for each, and R0f wrote the rulings into
SPEC (D-030 and the entries named below). SPEC is normative; this table is only an index.

| ID | Question | Resolution | Where now |
|---|---|---|---|
| OQ-1 | Session cookie value encoding | base64url, no padding (43 chars) | SPEC §8.5 |
| OQ-2 | `expires_at` / timestamp format | RFC 3339 UTC, `Z`, seconds; informational | SPEC §8.5 |
| OQ-3 | `challenge_scalar` definition | `from_bytes_mod_order_wide(challenge_bytes(label, 64))` | SPEC §8.1 |
| OQ-4 | Source of `REALM` | client configuration only | SPEC §8.1 |
| OQ-5 | Hedged-nonce clone point | after `action`, before `commitment` | SPEC §8.2 |
| OQ-6 | Explicit purpose check | yes | SPEC §8.3 |
| OQ-7 | Email verification | `POST /verify {token}`, token in URL fragment, 24 h, single use (D-028) | SPEC §9.1, E2 |
| OQ-8 | `change/start` shape | body `{}`; response = login-start shape | SPEC §9.3, E5 |
| OQ-9 | Success bodies | `200 {"status":"ok"}`; 202s carry `{"status":"check_email"}` | SPEC §8.5 |
| OQ-10 | Does `/upgrade` need the session? | yes, plus proof or token | SPEC §9.5 |
| OQ-11 | Legacy bcrypt endpoint | `POST /legacy/login`, upgrade token (D-024) | SPEC §9.6, E10 |
| OQ-12 | Invalid registration payloads | `400 invalid_request`; `new` validated before consuming challenge/token | SPEC §8.5 |
| OQ-13 | Unparseable / wrong type / oversized | `400 invalid_request`; 64 KiB cap, also with a policy proof (D-083 (9)) | SPEC §8.5 |
| OQ-14 | Rate-limit response and enforcement | `429` + `Retry-After`; atomic at finish; all proofs count; mail caps (D-026) | SPEC §10.4 |
| OQ-15 | bcrypt params for wrap records | `bcrypt: {variant, cost, salt}` in start responses for wrap records | SPEC §8.4 |
| OQ-16 | Pending / locked accounts | start as normal; finish always 401; correct proof on locked → reset email; reset requests send tokens | SPEC §10.2, §9.4 |
| OQ-17 | Upgrade offer fields; what a swap sets | offer adds `mode`, `expires_at`; swap sets salt, kdf, public_key, mode, record_version | SPEC §9.3, §9.5 |
| OQ-18 | Second-factor response | `200 {"status":"second_factor_required"}`, no cookie | SPEC §8.5 |
| OQ-19 | Binding on change/upgrade | optional `client_binding`, same accept set (D-021) | SPEC §9.3, §9.5, §13.3 |
| OQ-20 | Lost compare-and-swap | `409 conflict`; challenge consumed | SPEC §8.5 |
| OQ-21 | Reset-complete failures | 401; token consumed only on success | SPEC §9.4 |
| OQ-22 | Unlock flow | reset = unlock; sets `active`, resets counter, no login | SPEC §9.4 |
| OQ-23 | Fake salt / dummy key input | normalized username | SPEC §10.2 |
| OQ-24 | wrap `h_bytes` | raw 23-byte digest; record `bcrypt.variant`, raw salt bytes | SPEC §9.6 |
| OQ-25 | wrap mode reveals existence | accepted, documented | SPEC §2.4 |

---

## 12. Mode 3 (`opaque-v1`), pointer

OPAQUE is RFC 9807 through opaque-ke `=4.0.1`; its bytes are opaque-ke's own encodings, base64url
on the wire, so this document does not repeat them. The normative text is SPEC §11; the fixed
inputs are in D-062:

- **Ciphersuite:** Ristretto255 OPRF (RFC 9497, SHA-512), TripleDH over Ristretto255 with SHA-512,
  Argon2id at `kdf_v1` as the key-stretching function (fixed per mode; no KDF negotiation).
- **Lengths (bytes):** `RegistrationRequest` 32, `RegistrationResponse` 64, `RegistrationUpload` and
  `opaque_record` 192, `CredentialRequest` 96, `CredentialResponse` 320, `CredentialFinalization`
  64, `opaque_server_setup` 128. Every decoder is exact (D-062 (8)) and fuzzed (`fuzz/fuzz_targets/opaque.rs`).
- **Identifiers and context:** client identity `username_norm`, server identity `REALM`, context
  `unsaid/opaque-v1`; credential identifier `"unsaid/v1/opaque-credential" || u32_le(len) REALM ||
  u32_le(len) username_norm` (the account's OPRF key). A taken name at `/opaque/register/start` is
  answered under the fake identifier `"unsaid/v1/opaque-fake-credential" || HMAC-SHA256(server_secret,
  "unsaid/opaque-fake-cred/" || username_norm)` (R4 C1, D-066).
- **Flows:** registration `/opaque/register/start` → `/opaque/register/finish` (the §9.1 path);
  login `/login/start` (answers `mode: "opaque-v1"`) → `/opaque/login/start` (counted) →
  `/opaque/login/finish`; change `/password/change/start` → `/opaque/password/change/start` (counted,
  session) → `/opaque/password/change`; reset `/password/reset/request` →
  `/opaque/password/reset/start` (token checked, not consumed) → `/opaque/password/reset/complete`.
  Shapes and error codes: SPEC §11. The server's login state is stored sealed with the challenge
  (SPEC §11, R4 I1, D-067).

