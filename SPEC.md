# Unsaid — Specification

> Names checked free on npm and crates.io on 2026-12-10 (S35a, D-096).
> Status: v0.1.0 (Dec 2026). This file is the source of truth for *what* to build.
> PLAN.md says *in what order*. DECISIONS.md records *why* when something here changes.

---

## 1. Overview

Unsaid is a password authentication library in which the client proves knowledge of a
password with a zero-knowledge proof instead of sending it. It ships with:

- a Rust crypto core compiled to WebAssembly (one build for browser and Node),
- TypeScript client and Express server packages,
- three authentication modes (Schnorr, hardened Schnorr, OPAQUE),
- account lifecycle flows (change, reset, upgrade, bcrypt migration),
- optional ZK password-policy proofs (length + blocklist non-membership, Noir),
- a code-integrity story (reproducible builds, WEBCAT, extension mode),
- an **attack lab** demo app that shows what each mode does and does not protect against.

### 1.1 Goals
1. Password never transmitted to the server during registration or login (given honest client code — see §2). Sole exception: the one-time legacy login of the lazy bcrypt migration (§9.6, §2.4).
2. Replayed or forged login messages are rejected.
3. Correct, auditable cryptography: strong Fiat–Shamir, strict decoding, test vectors, formal model.
4. Breach resistance against offline guessing via OPAQUE mode (server OPRF key stored apart from the user DB).
5. Adoption path: drop-in Express middleware + bcrypt migration.
6. Honest documentation of every limit.

### 1.2 Non-goals
- Replacing passkeys/WebAuthn. Unsaid is the best way to handle passwords *where passwords still exist*; it exposes a hook for a second factor.
- Protecting a user who types their password into a phishing site in plain web mode (§2.3).
- Inventing new cryptography. Only the Schnorr identification protocol is implemented in-house; OPAQUE comes from an audited library.
- Post-quantum security in v1 (roadmap §18).
- Email change and account deletion flows in v1 (M12). Operators change emails out of band; a v1.x email-change flow must require a fresh proof (`purpose` added in a new protocol version) and confirmation to both the old and the new address.

---

## 2. Threat model (summary — full version lives in `docs/threat-model.md`, written in S01)

### 2.1 Assets
Password; derived private key `x`; stored records; session tokens; server secrets (`server_secret`, OPAQUE `ServerSetup`).

### 2.2 Attackers and what each mode protects

| Attacker | Mode 1/2 (Schnorr) | Mode 3 (OPAQUE) |
|---|---|---|
| Passive network / TLS-terminating proxy / server logs: **password disclosure** | ✅ password never sent | ✅ |
| Same attacker: **offline guessing from captured logins** | ⚠️ every captured login is a guessing oracle, as good as a DB record | ✅ not possible without `ServerSetup` |
| Replay of a captured login | ✅ single-use challenge | ✅ |
| DB breach only (no server secrets) | ⚠️ offline guessing possible (like a strong hash) | ✅ offline guessing impossible without `ServerSetup` |
| DB **and** server secrets breached | ⚠️ offline guessing | ⚠️ offline guessing (no precomputation) |
| Malicious server *at login time*, honest client code | ✅ learns nothing about password¹ | ✅ |
| Malicious server that can **change the client code** (plain web) | ❌ can ship code that steals the password | ❌ |
| Same, with WEBCAT (Firefox + WEBCAT extension, enrolled domain) | ⚠️ tampering detectable / blocked for those users only; nothing changes for others (D-077) | ⚠️ same |
| Same, with extension mode as built (D-078) | ❌ the page, served by the server, still handles the typed password; only the engine's integrity improves (D-079) | ❌ |
| Same, with a native client | ✅ code installed and updated through a separate channel | ✅ |
| Phishing page where the user types the password (plain web) | ❌ | ❌ |
| Same, with extension mode (origin bound by the browser) | ✅ proof unusable at the real site; no protection while the password is typed into the page (D-078): with it the phisher computes a proof with any binding | ❌ not origin-bound (D-063); a relayed OPAQUE login succeeds. Binding needs a new protocol version (§18) |
| Online guessing | ✅ rate limiting §10.4 | ✅ |
| Quantum attacker with a stored DB | ❌ recovers `x` directly from `X` | ❌ (see §18) |

¹ Unless the client was created with `legacyLogin: true` (§9.6, §15.1, D-057): such a client sends the password as typed to `/legacy/login` whenever `login/start` answers `mode = legacy-bcrypt`, so it trusts the server's mode answer. The default client (`legacyLogin` off) refuses that answer with `unsupported_mode` before sending anything.

### 2.3 Explicit statements that must appear in `docs/security.md` (verbatim)
- "In a plain web deployment, the server delivers the code that does the hashing. Unsaid then protects against passive leaks and honest-but-breached servers, not against a server that actively serves malicious code."
- "If you type your password into a fake site, that site has your password. Use a password manager (autofill is domain-bound) and a second factor."
- "Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash. Use Mode 3 for breach resistance."

### 2.4 Known limitations (must also appear in `docs/security.md`, D-031)
Plain-language list; S33 reproduces it for users and operators.
- **Captured logins can be cracked offline (Modes 1/2).** Anyone who records a login (a TLS-terminating proxy, a log of request bodies) can test password guesses against it at the cost of one Argon2id per guess, exactly as with a stolen database record. Mode 3 does not have this problem.
- **The client must enforce KDF limits.** Protection against a malicious server serving weak parameters rests on the client's `kdf_floor`/`kdf_ceiling` checks and the realm/username-bound salt (§6). A modified client loses this.
- **Some account existence still leaks** (§10.2, §10.3): non-default `kdf` or `mode` (wrap, legacy, OPAQUE in mixed deployments) at `login/start`; salts that change after a password change; usernames through the registrant's own mailbox unless usernames are emails; and everything, if `server_secret` leaks.
- **A pending OPAQUE registration answers `/opaque/register/start` from the account's real OPRF key** (§11, R4 C1, D-066): its owner re-registers through that route. Someone holding a database dump with the pending `opaque_record` can therefore test password guesses through `register/start` (uncounted, per-IP limited) until the pending record is verified, replaced or expires (24 h). Once the account is active or locked the route answers from a per-name fake key.
- **An OPAQUE password change does not bind the new record to the proof** (§11, D-064 (3)): OPAQUE has no Schnorr `ACTION`, so the finalization authorizes "this session's change", not a specific new `upload`. Someone who can rewrite the request in flight (TLS broken) could swap in their own `upload`; the single-use challenge, the session and TLS carry that binding.
- **Wrap mode makes old bcrypt hashes login-equivalent** (§9.6). Any surviving copy of a wrapped account's old hash logs in directly. Use the lazy path unless old copies can be ruled out.
- **Lazy bcrypt migration sends the typed password** (§9.6) over TLS on each legacy login attempt until the upgrade succeeds. A client with `legacyLogin` on trusts the server's mode answer: whoever answers `login/start` (a compromised server, an active TLS-terminating proxy) can make it send the password. Keep the option off (the default) outside a migration window; the extension (§13.3) never turns it on (D-057).
- **Policy proofs do not prove that the policy-compliant password is the one behind `X`** (§12.4). A modified client can lie.
- **`requireProof` checks registration only** (D-085): password change, reset and OPAQUE registration set passwords without a policy proof, so an account registered with a proof can change to a weak password at once. The upgrade out of wrap/legacy never enforces the policy (§9.6).
- **Lockout can be abused**: anyone who knows a username can, over about nine hours of backoff, lock the account; the owner unlocks it by password reset (§10.4).
- **Sessions are bearer tokens**: whoever steals the session cookie is logged in until it expires or is revoked. Unsaid protects the password, not the session.
- **Plain-web code delivery and phishing** (§2.3) and **quantum attackers** (§18) as stated above.

---

## 3. Modes

| Mode | Record `mode` value | Summary |
|---|---|---|
| 1 Schnorr | `schnorr-v1` | Educational core: Argon2id → scalar `x`, public key `X = x·G`, non-interactive Schnorr proof bound to a server challenge. |
| 2 Hardened Schnorr | `schnorr-v1` (same wire format) | Mode 1 + everything in §10 (fake salts, dummy verification, rate limits, enumeration-safe registration, hedged nonces, zeroization). Mode 2 is what ships; Mode 1 is the same code with the hardening explained step by step in docs. |
| 3 OPAQUE | `opaque-v1` | RFC 9807 via `opaque-ke`. Mutual authentication, breach resistance. |
| Migration | `schnorr-bcrypt-wrap-v1` | Schnorr where the KDF input is a client-computed bcrypt hash (§9.6). |
| Legacy (lazy) | `legacy-bcrypt` | Not yet migrated: the record still holds the legacy bcrypt hash; legacy attempts use the password endpoint until the upgrade succeeds (§9.6). |

A server can hold records of different modes at the same time; the record decides the flow.

---

## 4. Cryptographic primitives (pinned for v1)

| Purpose | Choice |
|---|---|
| Group | Ristretto255 (`curve25519-dalek` 4.x), base point `G = RISTRETTO_BASEPOINT_POINT` |
| Transcript / Fiat–Shamir | `merlin` (STROBE-128) with labels from §8 |
| Password KDF | Argon2id (`argon2` crate), RFC 9106 |
| Hashes | SHA-512 (wide scalar derivation where not via merlin), SHA-256 (token hashing), HMAC-SHA256 (fake salts, log references, OPAQUE fake credential ids §11), HMAC-SHA512 (dummy keys, §10.2) |
| AEAD | XChaCha20-Poly1305 (`chacha20poly1305` `=0.11.0`), only to seal the OPAQUE server login state in the challenge store, key `HMAC-SHA256(server_secret, "unsaid/opaque-state-key/v1")`, random 24-byte nonce (§11, R4 I1, D-067) |
| Hash-to-group | Ristretto255 one-way map `RistrettoPoint::from_uniform_bytes` (RFC 9496 §4.3.4) for dummy keys (D-023) |
| Randomness | `OsRng` / `getrandom` (browser: `crypto.getRandomValues` via `getrandom` `js` feature) |
| Constant-time helpers | `subtle` |
| Secret cleanup | `zeroize` on `x`, `r`, password buffers, KDF output |
| OPAQUE | `opaque-ke` 4.x, Ristretto255 OPRF + TripleDH key exchange + Argon2id KSF (exact type params recorded in DECISIONS at S19) |
| Circuits | Noir + Barretenberg (versions pinned in DECISIONS at S28), Poseidon2 for in-circuit hashing |

No other primitive may be added without a DECISIONS entry.

---

## 5. Password preprocessing

1. Input is a JS string / Rust `&str` (UTF-8).
2. Apply the **RFC 8265 OpaqueString** profile:
   - map non-ASCII space code points to U+0020,
   - normalize to **NFC**,
   - reject disallowed code points per the PRECIS FreeformClass (control characters etc.),
   - reject the empty string.
   Use the `precis-profiles` crate if it fits; otherwise implement the subset above with
   `unicode-normalization` and record that in DECISIONS (S03).
3. Length limits after normalization: **min 1 byte at the protocol layer** (policy decides the real minimum, §12), **max 256 bytes UTF-8** (allows ≥ 64 characters in any script).
4. Output: `pw_bytes` (UTF-8 of the normalized string), held in a `Zeroizing<Vec<u8>>`.

Exception: `schnorr-bcrypt-wrap-v1` skips normalization because legacy bcrypt hashes were computed over raw bytes (§9.6).

---

## 6. Key derivation

```
salt_in  = b"unsaid/v1/salt"
         || u32_le(len(REALM))         || REALM            // same REALM as the transcript (§8.1)
         || u32_le(len(USERNAME_NORM)) || USERNAME_NORM    // §7.1
         || salt                                            // 16 random bytes from the record
kdf_out (64 bytes) = Argon2id(password = pw_bytes, salt = salt_in,
                              m = m_kib, t = t, p = p, output_len = 64)
x = Scalar::from_bytes_mod_order_wide(kdf_out)
if x.ct_eq(&Scalar::ZERO): error   // astronomically unlikely; treat as KDF failure. Compare with subtle;
                                    // branching on this public, negligible-probability result is fine (M15)
X = x · G
```

- Default parameters (`kdf_v1`): `m_kib = 19456` (19 MiB), `t = 2`, `p = 1` — the OWASP baseline. Must run on low-end mobile browsers; benchmark in S12. Raise only via the upgrade flow (§9.5).
- Parameters are stored per record so they can change over time.
- **Salt binding (D-022):** `salt_in` ties every key to this realm and username. A server (malicious, or briefly
  compromised) that serves one salt to every user cannot amortize a single dictionary pass across users or sites.
  Consequence: `REALM` is a **permanent** deployment identifier (not necessarily the hostname). Changing it invalidates
  every Schnorr record, as would renaming a user; v1 has no rename flow.
- **Accepted parameter window (D-022)**, enforced by the client on every `kdf` it receives (login/start, change/start,
  upgrade offers) **and** by the server on every `new` payload (register, change, reset, upgrade):
  - floor `kdf_floor` = `m_kib ≥ 19456, t ≥ 2, p ≥ 1` (built into the client; it stays at the *oldest still-accepted*
    parameters when the default is raised, so old records can still log in and upgrade);
  - ceiling `kdf_ceiling` = `m_kib ≤ 262144` (256 MiB), `t ≤ 10`, `p ≤ 4` (build-time config);
  - `alg` must be `"argon2id"`;
  - `m_kib ≥ 8·p` (Argon2's own minimum; unreachable with the default floor, R1 M4 / D-040 (1)).
  Outside the window the client aborts without deriving or sending anything; the server answers `400 invalid_request`.
  Wrap mode (§9.6): the client also requires `4 ≤ bcrypt.cost ≤ 16`.
- The client always runs the KDF in a **Web Worker** so the UI does not freeze.
- Wide (64-byte) reduction avoids the modular bias of reducing 32 bytes.

---

## 7. Stored records

Bytes are encoded as **base64url without padding** everywhere in JSON and in MongoDB.

```jsonc
// UserRecord
{
  "record_version": 1,
  "mode": "schnorr-v1" | "opaque-v1" | "schnorr-bcrypt-wrap-v1" | "legacy-bcrypt",
  "username": "<normalized username>",   // see §7.1
  "user_id": "<random 16 bytes>",         // stable internal id
  "salt": "<16 bytes>",                   // schnorr modes only
  "kdf": { "alg": "argon2id", "m_kib": 19456, "t": 2, "p": 1 },   // schnorr modes only
  "public_key": "<32 bytes compressed Ristretto>",               // schnorr modes only
  "bcrypt": { "variant": "2b", "cost": 12, "salt": "<16 bytes>", "wrapped_at": "..." }, // wrap mode only; salt = raw bcrypt salt bytes (base64url), OQ-24; wrapped_at starts the upgrade period (D-055)
  "legacy_hash": "<bcrypt modular-crypt string>",                // legacy-bcrypt only; deleted on upgrade
  "opaque_record": "<bytes>",             // opaque mode only (opaque-ke ServerRegistration)
  "email": "<required: verification, reset, unlock (D-025)>",   // normalized: trimmed, lowercased (rule: D-040, final in D-050); unique across records
  "status": "active" | "pending_verification" | "locked",
  "record_rev": 0,                        // integer, +1 on every swap; compare-and-swap key (M5)
  "created_at": "...", "updated_at": "..."
}
```

### 7.1 Usernames
Usernames are normalized with RFC 8265 **UsernameCaseMapped** (case-folded, NFC). If the app uses emails as usernames, lowercase the whole address and trim it; document the choice in DECISIONS.
Client and server must produce byte-identical `username_norm` (it enters the transcript and the KDF salt), so both call the **same** `unsaid-core` normalization function, selected by the same `username_profile` setting (`"precis"` | `"email"`) on both sides (M9).

### 7.2 Server secrets (never in the user DB)
- `server_secret` (32 bytes): fake salts and dummy keys (§10.2).
- `opaque_server_setup`: OPAQUE OPRF seed + server keypair (§11).
Loaded from environment / secret file with restricted permissions / KMS. Rotating them is a documented procedure (`docs/security.md` §7, S33).

---

## 8. Schnorr protocol (modes 1, 2, wrap)

### 8.1 Transcript — exact labels

```
t = Transcript::new(b"unsaid/v1/schnorr")
t.append_message(b"purpose",        PURPOSE)           // b"login" | b"change-password" | b"upgrade"
t.append_message(b"group",          b"ristretto255")
t.append_message(b"generator",      G.compress().as_bytes())
t.append_message(b"realm",          REALM)             // server-configured, e.g. b"example.com"
t.append_message(b"username",       USERNAME_NORM)
t.append_message(b"mode",           MODE)              // b"schnorr-v1" | b"schnorr-bcrypt-wrap-v1"
t.append_message(b"public-key",     X_bytes)
t.append_message(b"client-binding", BINDING)           // §13.3; b"web-unbound" in plain web mode
t.append_message(b"challenge-id",   CHALLENGE_ID)      // 16 bytes
t.append_message(b"nonce",          NONCE)             // 32 bytes
t.append_message(b"action",         ACTION)            // b"" for login; NEW_RECORD (61 bytes) for change-password / upgrade
t.append_message(b"commitment",     R_bytes)
c = t.challenge_scalar(b"challenge")
```

- `challenge_scalar(label)` = `Scalar::from_bytes_mod_order_wide(t.challenge_bytes(label, 64 bytes))` (OQ-3, D-030).
- `REALM` comes from the **client's own configuration** (`createUnsaidClient({ realm })`), never from a server response (OQ-4).

`ACTION` binds the proof to what it authorizes (D-020):
- `purpose = login` → `ACTION = b""` (empty; Merlin still frames label and length).
- `purpose = change-password | upgrade` → `ACTION = NEW_RECORD`, the fixed binary encoding of the `new` payload:
  `0x01 (kdf alg = argon2id) ‖ salt (16) ‖ u32_le(m_kib) ‖ u32_le(t) ‖ u32_le(p) ‖ public_key (32)` = 61 bytes.
  The verifier rebuilds `NEW_RECORD` from the `new` object it received, so a proof cannot be reused with a substituted key.
  `policy_proof` is not included; it binds itself via `reg_binding` (§12.3).

Rule (Frozen Heart): **every public value of the statement and every value the prover sends goes into the transcript before the challenge is drawn.** Adding a field later = new protocol version (the v1 transcript freezes when S05 implements it, D-018).

### 8.2 Prover (client)

```
check kdf in the accepted window (§6); abort otherwise
x, X           = derive(pw, realm, username, salt, kdf)  // §6
r              = hedged nonce:
                   rng = t_clone.build_rng()
                         .rekey_with_witness_bytes(b"x", x.as_bytes())
                         .finalize(&mut OsRng)
                   r = Scalar::random(&mut rng)
R              = r · G
c              = transcript(...R) per §8.1
s              = r + c · x
send (challenge_id, R, s); zeroize x, r
```

The hedged nonce mixes the secret, the transcript, and fresh randomness, so a broken RNG alone cannot cause nonce reuse.
`t_clone` is the transcript after `action` and before `commitment` (every field except `commitment`).
`Scalar::random` reads 64 bytes from `rng` and reduces them modulo ℓ (`from_bytes_mod_order_wide`). If `r = 0`, it is discarded and the next 64 bytes from the same `rng` are drawn (probability 2⁻²⁵²; `r = 0` would make `R` the identity and reveal `x = s/c`).

### 8.3 Verifier (server)

```
load challenge by challenge_id with ATOMIC consume (delete-on-read); fail if missing/expired
check challenge.username == request username (change/upgrade: == the session's username)
check challenge.purpose == the endpoint's purpose (OQ-6)
check client_binding is in the accepted set (§13.3); absent = b"web-unbound"
decode R strictly (canonical Ristretto); reject identity
decode s with Scalar::from_canonical_bytes; reject non-canonical
build ACTION from the request's `new` payload (change-password, upgrade) or b"" (login)
recompute c with the stored record's X (or dummy X, §10.2)
accept iff s·G == R + c·X   (vartime multiscalar allowed: all inputs public)
           AND the record is real and active (constant-time AND; an unknown user never succeeds, §10.2)
```

Any failure → the same generic error (§10.1).

### 8.4 Messages (HTTP JSON, all under a configurable base path, default `/unsaid`; `Content-Type: application/json` and `Origin` checks per §10.5)

| Step | Request | Response |
|---|---|---|
| Register | `POST /register` `{username, email, salt, kdf, public_key, policy_proof?}` | `202 {"status":"check_email"}` always (§10.3) |
| Login start | `POST /login/start` `{username}` | `200 {challenge_id, nonce, salt, kdf, mode, expires_at, bcrypt?}` (`bcrypt: {cost, salt}` only for wrap records, OQ-15) |
| Login finish | `POST /login/finish` `{challenge_id, username, commitment, response, client_binding?}` | `200 {"status":"ok", upgrade?}` + session cookie, or `401 {"error":"invalid_credentials"}` |
| Verify email | `POST /verify` `{token}` | `200 {"status":"ok"}` (§9.1) |
| Change start | `POST /password/change/start` `{}` | same shape as login start (§9.3) |
| Change | `POST /password/change` | `200 {"status":"ok"}` (§9.3) |
| Reset request | `POST /password/reset/request` `{email}` | `202 {"status":"check_email"}` always |
| Reset complete | `POST /password/reset/complete` `{token, new}` | `200 {"status":"ok"}` (§9.4) |
| Upgrade | `POST /upgrade` | `200 {"status":"ok"}` (§9.5) |
| Legacy login | `POST /legacy/login` `{username, password}` | `200 {"status":"ok", upgrade}` + session cookie, or `200 {"status":"second_factor_required", upgrade}` without a cookie (§9.6, D-058) |

Challenge: `challenge_id` 16 random bytes, `nonce` 32 random bytes, TTL **60 s**, single use, stored with the username and purpose.

### 8.5 Encodings and response conventions (D-030)
- **Timestamps** (`expires_at`, `created_at`, `updated_at`): RFC 3339 UTC strings with `Z` and second precision, e.g. `"2026-12-07T12:01:00Z"`. `expires_at` is informational; the server's clock decides (OQ-2).
- **Session cookie value:** the 32-byte token as base64url without padding (43 chars) (OQ-1).
- **Status codes:**
  - `200 {"status":"ok"}` — success of login (plus `upgrade` when due), verify, change, reset complete, upgrade (OQ-9).
  - `202 {"status":"check_email"}` — register and reset request, always (OQ-9).
  - `200 {"status":"second_factor_required"}` and **no** session cookie — primary auth succeeded but the hook asked for a second factor; the second-factor ticket is specified when the hook is built (OQ-18). On `legacy/login` the body also carries the `upgrade` object (§9.6, D-058).
  - `400 {"error":"invalid_request"}` — the request itself is malformed: unparseable JSON, wrong `Content-Type`, body over 64 KiB (also when it carries `policy_proof`: the proof is 14,656 bytes, D-083), missing/extra fields, wrong types, an invalid `new` payload (bad encoding, identity `X`, `kdf` outside the window, bad or missing required policy proof), a username or email that fails normalization. It depends only on the request, so it reveals nothing about accounts. The reason is logged, never echoed (OQ-12, OQ-13).
    Exception: on proof endpoints, a well-formed body whose *proof fields* (`challenge_id`, `commitment`, `response`, `client_binding`) are bad is the uniform 401 (§10.1).
  - `401 {"error":"invalid_credentials"}` — every authentication failure (§10.1).
  - `403 {"error":"forbidden_origin"}` — CSRF Origin check (§10.5).
  - `409 {"error":"conflict"}` — the record changed between verification and swap (compare-and-swap lost). The challenge or token is consumed; the client restarts the flow (OQ-20).
  - `429 {"error":"rate_limited"}` + `Retry-After` — §10.4.
- **Order on endpoints that carry `new`** (change, reset complete, upgrade): validate `new` **first**; if it is invalid answer `400` without consuming the challenge or token, so a client bug does not burn a reset link (OQ-12, OQ-21).

---

## 9. Lifecycle flows

### 9.1 Registration (enumeration-safe for emails; see §10.3 for usernames)
1. Client normalizes, picks a fresh 16-byte salt, derives `X`, optionally builds a policy proof (§12), posts.
2. Server validates `X` (decodes, not identity), validates the proof if policy requires it.
   `email` is **required** (D-025): it is the only channel for verification, reset and unlock.
3. Server always answers `202 check_email`. The server reserves a mail slot first (§10.4). A capped retry leaves the previous pending record and token untouched. With a slot, if the username/email is free, it creates a `pending_verification` record and sends a verification link; if taken, it sends the existing owner a "someone tried to register with your address" email instead. The response is identical either way.
   Exactly one mail per registration with a reserved slot, always to the address in the request (D-050): the verification link (record created or replaced); "someone tried to register with your address" (the address belongs to an active or locked account); or "that username is not available" (the address is free but the username is held). Which one never changes the response, its headers, its timing or the log line.
4. Verification activates the record (D-028):
   - Token: 32 random bytes, stored as SHA-256, TTL 24 h, single use.
   - The emailed link carries the token in the URL **fragment** (`https://app/verify#t=<token>`), so it never reaches server logs or `Referer`. The landing page posts `POST /verify {token}`. A `GET` never changes state, so mail scanners that pre-fetch links cannot activate accounts.
   - Success → `status = active`, `record_rev` + 1, `200 {"status":"ok"}`; no session is created. Unknown, used, replaced or expired token, or a `token` that is not 32 bytes of strict base64url → `401 invalid_credentials` (a malformed body is `400`, D-050).
5. **Pending records expire** after 24 h (TTL index), freeing the username and email.
6. **Pending never blocks the mailbox owner:** if a registration with a mail slot arrives for an email that is held only by a `pending_verification` record, the new registration **replaces** it (new key, new token; the old token dies). Only the mailbox owner can verify, so the latest pending registration for an address is the only one that can win. A username held only by a pending record with a *different* email stays held until it expires.
7. Password reset (§9.4) on a `pending_verification` account sets it `active` (the mailbox is proven) and replaces the key. This also undoes a pre-hijack (someone registering with the victim's email and their own key).
Dev/demo uses a local mail catcher (Mailpit, `docker-compose.yml`). Links carry tokens, so they are never printed to a console or log (CLAUDE.md rule 3, D-050).

### 9.2 Login
`login/start` → client derives `x` with returned salt/kdf → proof → `login/finish` → session.

### 9.3 Password change
Authenticated session required. One request:
`POST /password/change {challenge_id, commitment, response, client_binding?, new: {salt, kdf, public_key}}`
- v0.1: `new` carries no `policy_proof` (refused as an extra field, `400`), so a password change is not checked against the policy (§2.4, D-085). A proof on change would need its own `reg_binding` (§18).
- Proof uses `purpose = change-password` with a fresh challenge from `POST /password/change/start`. That request has an empty body `{}` (session required); its response has the login-start shape `{challenge_id, nonce, salt, kdf, mode, expires_at, bcrypt?}` for the session's user (OQ-8).
- `client_binding` follows §13.3, as for login (OQ-19).
- Server verifies the proof against the current record and swaps the record in a single atomic update (compare-and-swap on `record_rev`, read when the proof was verified). A lost compare-and-swap is `409 conflict` (§8.5, OQ-20).
- The swap sets `salt`, `kdf`, `public_key`, `mode = "schnorr-v1"` and `record_version` = current (a wrap record becomes `schnorr-v1`). An `opaque-v1` account changes through OPAQUE instead and stays `opaque-v1` (§11, D-064).
- All other sessions are revoked, and the current session gets a **new token** (new cookie, old token hash deleted) (M8).

### 9.4 Password reset
1. `POST /password/reset/request {email}` → always `202`.
2. Server creates a 32-byte random token, stores **SHA-256(token)**, TTL 15 min, single use, emails the link. The token goes in the URL fragment and is posted by the landing page, as for verification (§9.1). The fragment also carries the account's normalized username, `https://app/reset#t=<token>&u=<username>`, because the client needs it to derive the new key (§6) and no reset response names it (D-052). At most 3 reset mails per address per hour (§10.4); every path does the same store work (§10.3). Using one link ends every other link of the address.
3. The default client discovers the current mode with `login/start` and discards the challenge. An OPAQUE account uses the OPAQUE reset flow (§11). An explicitly OPAQUE client may upgrade a Schnorr account. The server rejects an OPAQUE-to-Schnorr reset with `409` and checks again against the revision used for the swap (D-104).
4. `POST /password/reset/complete {token, new: {salt, kdf, public_key}}` (no `policy_proof` in v0.1, §2.4, D-085) → validates `new` (invalid → `400`, token **not** consumed), then atomically consumes the token, replaces the record (compare-and-swap on `record_rev`; lost → `409`), revokes all sessions.
   - Token malformed, unknown, used or expired → `401 invalid_credentials` (OQ-21).
   - Reset is the "email flow" that unlocks accounts (§10.4): it sets `status = active` (clearing `locked` and `pending_verification`, §9.1), resets the failure counter, sets `mode = "schnorr-v1"` (`opaque-v1` through `/opaque/password/reset/complete`, §11, D-064), deletes any `legacy_hash`/`bcrypt` fields, and does **not** log the user in (OQ-22).
   - For a `pending_verification` or `locked` account a reset request sends a token as for an active one (OQ-16).

### 9.5 Upgrade (crypto agility)
If a record's `record_version`, `mode` or `kdf` is older than the server's current default, the `login/finish` success response includes `{"upgrade": {"kdf": ..., "mode": "schnorr-v1", "challenge_id": ..., "nonce": ..., "expires_at": ...}}` (OQ-17). The client, still holding the password in memory, derives the new key and posts
`POST /upgrade {challenge_id, commitment, response, client_binding?, new: {...}}` with `purpose = upgrade`, proving the *old* key (`client_binding` per §13.3, OQ-19). The server swaps the record atomically (compare-and-swap on `record_rev`; lost → `409`). The swap sets `salt`, `kdf`, `public_key`, `mode = "schnorr-v1"` and `record_version` = current (OQ-17). The client then wipes the password.
- `/upgrade` **requires the session** created by the login that offered it, in addition to the proof or token (OQ-10).
- If the upgrade fails or times out, the record stays as it is and the offer comes again at the next login.
- "Older" (D-053): `record_version` below the current one, `mode` not `schnorr-v1`, or **any** KDF cost (`m_kib`, `t`, `p`) below the matching cost of the server's current default. The offer's `kdf` is that default; `new.kdf` must reach it in every cost (else `400`, nothing consumed). The offer comes only with `status: "ok"` (never with `second_factor_required`). `/upgrade` follows the `password/change` order with purpose `upgrade` (`new` first, session, consume, checks, counted attempt, verification, compare-and-swap) and **keeps** every session: the password did not change.
- The client keeps the normalized password and the derived old key in the Worker until `login/finish` answers, then upgrades before `login()` resolves; a failed upgrade never fails the login (D-053).

A `legacy-bcrypt` record has no Schnorr key to prove, so its upgrade is authorized by an **upgrade token** instead (§9.6, D-024):
`POST /upgrade {upgrade_token, new: {...}}`. The server accepts **either** a proof (challenge fields) **or** an `upgrade_token`, never both, never neither.

### 9.6 bcrypt migration
**Lazy path (default):** imported legacy accounts get `mode = legacy-bcrypt` with the hash in `legacy_hash` (D-024).
1. `login/start` returns `mode = "legacy-bcrypt"` (and a real challenge, unused) for such records. This reveals that the account exists and is not yet migrated — an accepted, documented leak (§2.4).
2. The client then calls `POST /legacy/login {username, password}`: the password travels over TLS for this attempt. Failed or incomplete upgrades leave the account on this path. The server checks it with bcrypt. Unknown usernames and non-legacy records run a bcrypt comparison against a dummy hash (same cost) and get the uniform 401.
3. On success: a session is created as for `login/finish`, and the body carries `{"upgrade": {"kdf": ..., "upgrade_token": ..., "expires_at": ..., "mode": "schnorr-v1"}}`. The `upgrade_token` is 32 random bytes, stored as SHA-256, bound to `user_id`, single use, TTL 15 min (long enough for a second factor, D-058).
4. The client posts `POST /upgrade {upgrade_token, new}` (§9.5). The server consumes the token atomically, swaps the record to `schnorr-v1`, and deletes `legacy_hash` in the same update.
Rate limits and failure counters (§10.4) apply to `/legacy/login` exactly as to `login/finish`.
- Details (D-054): `legacy_hash` is a 60-character `$2a$`/`$2b$`/`$2y$` string with cost `4…16` (`$2x$`, `$2$` and other costs do not decode); the password is checked as the raw UTF-8 bytes of the JSON string, NUL-terminated and cut at 72 bytes, compared in constant time. The dummy hash's cost is the router option `legacy.dummyCost` (default 12; set it to the imported hashes' cost) and its salt is the username's fake salt. **The lazy path is opt-in (D-060):** `/legacy/login` exists, and the token form of `/upgrade` is accepted, only with the router option `legacy.enabled: true` (otherwise a plain `404`, and the token form is the uniform 401); turn it on only while imported accounts remain. Each `legacy/login` bcrypt check runs synchronously on the server's event loop, so at most 2 run per process at once: a request beyond that gets `429 {"error":"rate_limited"}` with `Retry-After: 1`, the same for every username, before its username is used. A `legacy-bcrypt` record has no `salt`/`kdf`/`public_key`: `login/start` and `password/change/start` answer its mode with the fake template's salt and the default `kdf`, and a proof against it always fails (dummy key). `onPrimaryAuthSuccess` is asked as for `login/finish`: `second_factor_required` means no cookie, but the token is still stored and the body carries the same `upgrade` object (D-058); the token form of `/upgrade` needs the token user's session, which exists only once the second factor is done, so the token alone grants nothing. The client derives the new record at once (no password is held) and posts it with `finishUpgrade()` after the second factor (§15.1). The token's SHA-256 and deadline are stored on the record (replacing an earlier one) only if it is still `legacy-bcrypt` and active, else `409`. The token form of `/upgrade` needs the session of the token's user, applies `new`'s rules of §9.5 first (`400`), is not a proof verification (not counted), and keeps every session; an unknown, used, expired or foreign token is the uniform 401. A reset (§9.4) also deletes any upgrade token.
- The client holds the password as typed only until `login/start` answers, and sends it to `/legacy/login` only for `mode = legacy-bcrypt` **and only when created with `legacyLogin: true`** (default `false`; otherwise `unsupported_mode` before any other request, D-057); the upgrade derives the new key from the OpaqueString-normalized password (M11), and a failed upgrade never fails the login (D-054).

**Instant wrapping (`tools/migrate-bcrypt`):** for every legacy record with bcrypt hash `h`:
```
salt = random 16 bytes
x = wide_reduce(Argon2id(h_bytes, salt_in(realm, username, salt), kdf_v1)) ; X = x·G    // §6
store mode = schnorr-bcrypt-wrap-v1, bcrypt {cost, salt}, salt, kdf, public_key
DELETE h  (h is now login-equivalent — must not survive)
```
`h_bytes` is the **raw 23-byte bcrypt digest** (the last 31 characters of the modular-crypt string, decoded from bcrypt's base64 alphabet), not the 60-character string, so `$2a$`/`$2b$`/`$2y$` prefixes cannot cause mismatches. The tool records the prefix as `bcrypt.variant` and the 16 raw salt bytes as `bcrypt.salt` (OQ-24).
At login the client computes `h = bcrypt(raw_password_bytes, cost, bcrypt_salt)` in WASM, then continues as §8.2 with `h` as the KDF input. Notes: no OpaqueString normalization (legacy bytes); bcrypt's 72-byte truncation is inherited; records move to `schnorr-v1` via the upgrade flow on the next login.

- Details (D-055): bcrypt (`bcrypt_digest`: NUL-terminated, cut at 72 bytes) and `derive_wrapped_keypair` live in `unsaid-core`, shared by the tool, the client and `legacy/login`. The tool runs over the `users` collection with the nodejs WASM build: it skips records that do not decode (`$2x$`, cost outside `4…16`: reset them) and wraps each other one with **one** update filtered on `user_id`, `mode`, `record_rev` and `legacy_hash`, which sets the wrap fields (`record_rev + 1`) and unsets `legacy_hash` and any upgrade token. `--dry-run` writes nothing; both modes need `--i-have-no-old-hash-copies` and the deployment's `--realm`. `login/start` and `password/change/start` answer a wrap record's own salt, `kdf` and mode plus `bcrypt: {cost, salt}`; unknown users never get `bcrypt` (so, as with `legacy-bcrypt`, `login/start` reveals that the account was wrapped, §2.4). A wrap record is always offered the upgrade (§9.5), whose swap also deletes `bcrypt`, as a reset does. The client sends the password as typed to its worker only for a wrap `login/start`, never to the server; `password/change` on a wrap account is `unsupported_mode` (it upgrades at login). The upgrade period is counted from `bcrypt.wrapped_at` (router option `wrap.maxAgeDays`, `ServerConfig::with_wrap_max_age_secs`): from `wrapped_at + period` on, every proof against the record fails as if it were inactive (the uniform 401).

**Upgrading out of wrap / legacy (M11):** the upgrade derives the new key from the OpaqueString-normalized password and **never enforces the password policy** (the user did not choose under it; `policy_proof` is not required). If the raw legacy password fails normalization (disallowed code points, > 256 bytes), **the client refuses the login before sending anything** (the normalization error, `field: "password"`), for legacy and wrap accounts alike, and the owner must reset (§9.4): the reset replaces the "skip the upgrade, flag reset required" path (D-061).

**Wrap-mode caveat (I8, listed in §2.4):** after wrapping, `h` is the login secret, so **every copy of the old bcrypt hash that still exists anywhere** (backups, replicas, analytics exports, an earlier breach) logs in directly, with no cracking. Before wrapping, such a copy had to be cracked. "DELETE h" cannot reach copies that already exist. Therefore:
- `tools/migrate-bcrypt` refuses to run without `--i-have-no-old-hash-copies`, and its docs recommend the lazy path whenever old copies or a past breach cannot be ruled out;
- wrap records not upgraded within a configurable period (default 180 days) are switched to "reset required": `login/finish` fails for them, and the owner must reset (§9.4).

---

## 10. Server behaviour (hardening = Mode 2)

### 10.1 Uniform errors
Every authentication failure (unknown user, wrong proof, expired/missing challenge, malformed point) returns `401 {"error":"invalid_credentials"}` with the same headers. Internal logs keep the real reason.

### 10.2 Unknown users
`login/start` for an unknown username returns a normal-looking response:
- `salt = HMAC-SHA256(server_secret, "unsaid/fake-salt/" || username_norm)[0..16]` (stable per username; `username_norm` = UTF-8 of the §7.1-normalized username everywhere in this section, OQ-23),
- `kdf = current default`, `mode = "schnorr-v1"`,
- a real stored challenge.
`login/finish` then verifies against a dummy key `X_dummy = RistrettoPoint::from_uniform_bytes(HMAC-SHA512(server_secret, "unsaid/fake-key/" || username_norm))` (RFC 9496 one-way map; nobody, including holders of `server_secret`, knows its discrete log) so the work done matches a real verification.
**Equal work (M4):** every `login/start` computes the fake salt, and every `login/finish` computes `X_dummy` *and* decodes the stored `X` when a record exists; the key used is chosen with `subtle::ConditionallySelectable`, so known and unknown users run the same operations.
The unknown-user path **always fails**, whatever the equation says: the result is `equation_ok & is_real_record`, combined with `subtle` and with no early return (D-023). Response timing for real and unknown users must be within noise (smoke test in S07).

**What the fake template cannot hide (I3, accepted and listed in §2.4).** The fake response is a fixed template, so a real record that differs from it is recognizable from `login/start` alone:
1. a `kdf` older than the current default (every not-yet-upgraded account once the default rises);
2. a `mode` other than `schnorr-v1` (wrap, `legacy-bcrypt`, and `opaque-v1` in mixed deployments);
3. a salt that changes over time (real salts change on change/reset/upgrade; fake salts never do), which also reveals that a password just changed;
4. after a `server_secret` breach, anyone can compute every fake salt and compare;
5. `/opaque/register/start` answers a free or pending name from the account's OPRF key and an active or locked one from a per-name fake key (§11, R4 C1, D-066): someone who queries one name with the same blinded element before and after it is registered and verified sees the answer change. Each answer alone looks the same.
Mitigations: upgrade at login (§9.5); an operator command, `tools/force-reset` (S33a, D-090), that lists and forces reset for records still on an old `kdf` or mode after a configurable period, wrapped records past their upgrade period included (it locks them and ends their sessions; the owner resets, §9.4); finish wrap/lazy migrations quickly (§9.6). Deployments that mix modes reveal which accounts are in the minority mode.

**Pending and locked accounts (OQ-16):** `login/start` answers exactly as for an active account (real salt, kdf, mode, a stored challenge). `login/finish` always fails with the uniform 401 and counts the failure. If the proof for a `locked` account is *correct*, the server additionally emails an unlock (reset) link to the account's address (capped like other mail, §10.4); nothing on the wire differs. Schnorr modes only: an OPAQUE locked account is answered from opaque-ke's dummy record (§11, D-063), so its owner unlocks by reset (D-090). Built in S33d (D-093): the verifier yields a constant-time "correct proof, but `locked`" bit; every counted `login/finish` 401 makes one reset-entry write (the account's address entry, or one of the username's own when there is no record), which issues a reset token only on that bit and under the address's reset cap of 3 per hour (shared with `password/reset/request`); the mail kind is `unlock_account`. A locked wrapped record past its upgrade period (§9.6, e.g. one `tools/force-reset` locked) counts as correct: its link is the reset its owner needs anyway.

### 10.3 Registration and reset requests
- Identical responses for free and taken usernames (§9.1), and for known and unknown reset emails (§9.4).
- **Equal work on every path (I4):** mail is put on a queue and sent asynchronously, never inside the request; each path performs the same number and kind of store operations (e.g. an upsert-style write or a dummy write on the "taken"/"unknown" path). Response timing must be within noise across paths; the S07 timing smoke test also covers `register` and `password/reset/request`.
- **Limit of enumeration safety:** with separate usernames, registration cannot hide whether a **username** is taken: a registrant who uses their own email receives a verification link only if the name was free. Registration is enumeration-safe for usernames only when the username *is* the email address. Otherwise usernames are public handles (listed in §2.4).

### 10.4 Rate limiting and lockout (NIST SP 800-63B-4 aligned)
- Per account: after 5 consecutive failures, exponential backoff starting at 1 s, doubling, capped at 15 min.
- Per account: at 50 consecutive failures → `locked`, unlock only through the email flow (password reset, §9.4). Every account has an email (§7), so every lock can be lifted by its owner. (NIST caps consecutive failures at 100 before the verifier must act.)
- Per IP: token bucket on `login/start`, `register`, `password/reset/request` and `legacy/login` (default 30/min), configurable; OPAQUE adds `/opaque/register/start`, `/opaque/login/start` and `/opaque/password/reset/start` (§11), each with its own bucket (an OPAQUE login passes `login/start` too, so sharing would halve it, R4 M2, D-069).
- **Every proof verification counts** toward the per-account counter: `login/finish`, `password/change`, `upgrade`, and `legacy/login` failures (D-026). A stolen session therefore gets no free guesses through the change flow.
- **Enforcement is at the verifying endpoint, atomically:** increment the counter *before* verifying (one atomic update that also returns the current backoff state); if backoff is active, fail without verifying; on success reset the counter. Parallel requests with pre-fetched challenges cannot bypass backoff.
- `login/start` and `password/change/start` keep issuing challenges during backoff (refusing them would be a second, observable signal); the limit is enforced at finish.
- Mail limits: per recipient address, at most 3 reset emails and 3 **registration mails of any kind** (verification links, "someone tried to register with your address", "username taken") per hour; extra requests still answer `202` and send nothing. The registration cap is one per-address window entry updated on every `register` path (equal work, §10.3); the server reserves a slot before creating or replacing a pending record. Suppressed retries preserve the last delivered verification link (D-104).
- When a limit trips the response is `429 {"error":"rate_limited"}` with `Retry-After`, identical for known and unknown usernames. A failed proof while not limited is the uniform 401.
- A successful login resets the account counter.
- Limits apply to unknown usernames too (keyed by normalized username), so they do not reveal existence.
- When a username is registered (record created), its failure counter is reset, so nobody can pre-lock a name before its owner signs up (M14).
- **Only verifications count (D-041 (1)).** An attempt refused during backoff is not verified and does not count; otherwise anyone could lock any account in minutes.
- **Per-IP buckets (D-041 (3)):** one bucket per endpoint (`register` and `login/start` do not share), keyed by the full IPv4 address (IPv4-mapped IPv6 included) or the IPv6 /64.
- **Counter expiry (D-048):** a per-account counter with no counted attempt for 30 days starts again from zero, and the store may delete it (MongoDB: a TTL index), so counters for names nobody tries do not grow without bound. A lock lives on the record and does not expire.

### 10.5 Sessions
- 32 random bytes → cookie `__Host-unsaid_session` (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`), stored as SHA-256 in the DB. The `__Host-` prefix stops sibling subdomains from setting or overwriting it (cookie tossing / session fixation). Browsers treat `http://localhost` as secure, so local dev still works (D-027).
- **CSRF (D-027):** `SameSite` is per *site*, not per origin, and does not stop login CSRF. So every `POST` endpoint:
  - requires exactly `Content-Type: application/json`, case-insensitive, **with no parameters** (`application/json; charset=utf-8` is also rejected, D-044 (2)) (HTML forms cannot send it; cross-origin `fetch` with it needs a CORS preflight, which the router does not grant) → otherwise `400 invalid_request`;
  - checks the `Origin` header against `allowed_origins` (default: `expected_origin`); a missing or foreign `Origin` → `403 {"error":"forbidden_origin"}`. Login CSRF (planting the attacker's session in the victim's browser) is blocked by the same check.
- Default absolute lifetime 24 h, idle 2 h; configurable.
- Revocation API: per session, all sessions for a user.
- Optional second-factor hook: `onPrimaryAuthSuccess(user) => Promise<"done" | "require_second_factor">`.

### 10.6 Logging rules
Never log: password, `pw_bytes`, `x`, `r`, `s`, KDF output, session tokens, reset tokens, email-verification tokens, upgrade tokens, `server_secret`, OPAQUE `ServerSetup` (same list as CLAUDE.md rule 3).
Log: event type, user reference, result, coarse IP (/24 or /48), timestamp. The user reference for every **pre-auth** event (login/start, failed finish, register, reset request, legacy login) is `HMAC-SHA256(server_secret, "unsaid/log-user/" || username_norm)` (email for reset requests), whether or not the user exists; `user_id` is logged only after successful authentication. Otherwise a log reader learns which usernames exist (D-029). A CI grep check (S11) fails the build on obvious violations. The event schema is in `docs/logging.md`.

### 10.7 Challenge store
Interface with `put(challenge)`, `consume(challenge_id) -> Option<Challenge>` (atomic delete-on-read). MongoDB implementation: TTL index on `expires_at` + `findOneAndDelete`.

---

## 11. OPAQUE mode (Mode 3)

- Library: `opaque-ke` 4.x (audited by NCC Group in 2021 at v0.5.0; fixes in v1.2.0+). **No custom OPAQUE code.**
- Ciphersuite: Ristretto255 OPRF, TripleDH over Ristretto255 with SHA-512, Argon2id key-stretching function with `kdf_v1` parameters.
- `ServerSetup` generated once, stored as a server secret (§7.2), never in the user DB. DB breach alone ⇒ no offline guessing.
- Unknown users: use the library's built-in dummy-record handling.
- Mutual authentication: the client checks the server's key-exchange message; a mismatch aborts the login.
- Messages: `/opaque/register/start|finish`, `/opaque/login/start|finish` carrying opaque-ke's serialized messages (base64url), plus the same session handling (§10.5). Shapes (D-063): `POST /opaque/register/start {username, request}` → `200 {response}` (stateless; **the account's own OPRF key only for a free name or a `pending_verification` record**, otherwise, for an active or locked record of any mode, a per-name fake key with credential identifier `"unsaid/v1/opaque-fake-credential" || HMAC-SHA256(server_secret, "unsaid/opaque-fake-cred/" || username_norm)`, so this uncounted route is no oracle for a login key; one record read and the same work on every path; R4 C1, D-066); `POST /opaque/register/finish {username, email, upload}` → `202 {"status":"check_email"}`, the §9.1 flow with an `opaque-v1` record whose `opaque_record` is the upload; `POST /opaque/login/start {username, request}` → `200 {challenge_id, response, expires_at}`; `POST /opaque/login/finish {challenge_id, username, finalization}` → as `login/finish` (§8.4), never with `upgrade`. A bad `request` or `upload` is `400`; a bad `challenge_id` or `finalization` is the uniform 401. The routes exist only when the router has `opaqueServerSetup` (§15.2).
- Flow choice (D-063): `login/start` answers an `opaque-v1` record's mode (with the fake template's salt and default `kdf`, its challenge unused, as for `legacy-bcrypt`), and the client then runs `/opaque/login/*`; the client option `mode` picks the mode of new records. An `opaque-v1` record is never offered a §9.5 upgrade.
- Enumeration, rate limits, logging, lifecycle (§9, §10) apply the same way; password change/reset re-run OPAQUE registration. **Exception (D-063):** an OPAQUE client checks the password itself (a wrong one cannot open the envelope), so a guesser never needs `finish`; the per-account counter (§10.4) therefore counts at `/opaque/login/start` (`429` during backoff, the same for every username; the start that reaches the lock threshold locks the record first), a successful `finish` clears it, and only an `active` `opaque-v1` record is answered from its record (unknown, pending, locked and other-mode records get opaque-ke's dummy, same shape). The server's login state (which contains the expected client MAC) is kept with the challenge for its 60 s (§10.7), **sealed** (R4 I1, D-067): WASM makes the challenge id, then stores `nonce (24) || XChaCha20-Poly1305(key, nonce, aad, state) || tag (16)` with `key = HMAC-SHA256(server_secret, "unsaid/opaque-state-key/v1")` and `aad = "unsaid/opaque-state/v1" || challenge_id || u32_le(len(purpose)) || purpose || u32_le(len(username_norm)) || username_norm || (0x00 | 0x01 || u64_le(record_rev))` (no record / the `record_rev` read at start). Finish opens it under the expected id, purpose and username and the stored `record_rev`; a state that does not open is the uniform 401. Read access to the challenge store therefore does not let anyone finish an in-flight login or change.
- Password change (§9.3) for an `opaque-v1` account = OPAQUE login + registration under the session (D-064): `POST /password/change/start` answers the account's mode `opaque-v1` (its challenge unused), and the client then runs `POST /opaque/password/change/start {request, registration_request}` (session required; the current password's `CredentialRequest` and the new password's `RegistrationRequest`) → `200 {challenge_id, response, registration_response, expires_at}`, **counted exactly as `/opaque/login/start`** (429 in backoff, lock first at the threshold, dummy for anything but an active `opaque-v1` record), challenge purpose `opaque-change` holding the login state and `record_rev`; then `POST /opaque/password/change {challenge_id, finalization, upload}` → the `upload` is checked first (`400`, nothing consumed), then session, challenge (session user, purpose, expiry), MAC, active `opaque-v1` record and unchanged `record_rev` (each the uniform 401, not counted again) → clear the counter → compare-and-swap to the new `opaque_record` (`409` if lost; the record stays `opaque-v1`) → all sessions revoked, a new token for this browser (§9.3 M8) → `200 {"status":"ok"}`. The client checks the old password and the server before it sends `finish`. Unlike a Schnorr change proof, the finalization does not bind the new `upload` (OPAQUE has no `ACTION`); the single-use challenge, the session and TLS carry that binding.
- Password reset (§9.4) with OPAQUE (D-064, R4 C1, D-066): `POST /opaque/password/reset/start {token, request}` → `200 {response}`: the token must be live and bound to an account (it is **not** consumed; otherwise the uniform 401; a bad `request` is `400`, checked first), and `request` is evaluated under the OPRF key of **the token's account** (its stored username, never one from the body); own per-IP bucket, not counted; then `POST /opaque/password/reset/complete {token, upload}` → exactly `/password/reset/complete` (the `upload` checked first: `400`, token not consumed; a bad token is the uniform 401), except that the record becomes `opaque-v1` with the new `opaque_record` (`salt`/`kdf`/`public_key` removed). The default client preserves OPAQUE on reset (§9.4). A change keeps the account's kind.
- Optional: use the OPAQUE `session_key` for channel binding of the session token (stretch, documented if not done).

---

## 12. Password policy and ZK policy proofs

### 12.1 Policy (NIST SP 800-63B-4, final July 2025)
- **No composition rules** (no "must contain a digit/symbol").
- Minimum length: **15 characters** when the password is the only factor, **8** when a second factor is enabled. Configurable.
- Maximum: at least 64 characters accepted (256 bytes, §5).
- **Blocklist screening is mandatory.**
- No periodic forced rotation; force change only on evidence of compromise.
- Allow paste and password-manager autofill (`autocomplete="new-password"` / `"current-password"`).

### 12.2 Enforcement layers
1. **Client-side UX check** (always): length + blocklist with clear guidance messages.
2. **HIBP fallback** (client-side, optional): Pwned Passwords range API — send only the first 5 hex chars of SHA-1, request with `Add-Padding: true`.
3. **ZK policy proof** (optional, Noir): lets the server *verify* the policy was met without seeing the password.

### 12.3 ZK policy circuit (`circuits/policy`)
- Private inputs: `pw` (padded to 256 bytes), `len`, blocklist neighbour leaves `low`, `high`, their Merkle paths.
- Public inputs: `min_len`, `blocklist_root`, `reg_binding`.
- Constraints:
  1. the password has at least `min_len` characters (Unicode code points, as §12.1 counts them; `len` counts bytes; D-083), bytes after `len` are zero, `len <= 256`.
  2. `h = Poseidon2(pack(pw, len))` (31-byte chunks → field elements; same packing as the blocklist builder).
  3. `low < h < high`, `low` and `high` are adjacent leaves (index `i` and `i+1`) under `blocklist_root`.
  4. `reg_binding` is constrained (e.g. `assert(reg_binding != 0)`) so it cannot be optimized out.
- `reg_binding = Field(SHA-256(JCS(registration payload without the proof))[0..31])`, where JCS is the JSON Canonicalization Scheme, RFC 8785 (M6) — ties the proof to this registration so it cannot be replayed.
- Blocklist: built by `tools/blocklist` from a public common-password list with a permissive license (verify license in S29), normalized with OpaqueString, hashed with the same Poseidon2 packing, sorted, with sentinels `0` and `p−1`, Merkle tree of fixed depth (default 17).
- Verification on the server with NoirJS / bb.js, on `POST /register` when the operator turns it on (`requireProof`). v0.1 checks no other route (§2.4, D-085).

### 12.4 Known limitation (must be documented)
The proof shows "the client knows *a* password that satisfies the policy". It does **not** prove that this password is the one behind `X`, because Argon2id cannot be proven in a circuit at reasonable cost. A modified client can therefore lie; the proof protects against honest-client bugs and makes policy *auditable*, not tamper-proof. Linking the two is listed as research in §18.

---

## 13. Code integrity and extension mode

### 13.1 Reproducible builds
- `rust-toolchain.toml`, pinned `wasm-pack`/`wasm-bindgen` versions, committed lockfiles, `SOURCE_DATE_EPOCH`.
- CI builds the WASM + JS bundles twice in clean environments and fails if the hashes differ.
- Each release publishes SHA-256 hashes and SRI strings for the bundles.

### 13.2 WEBCAT
Evaluate WEBCAT (signed manifest verified by a browser extension before code runs). In S26 read the current WEBCAT docs; if tooling is usable, ship a manifest for the demo; otherwise document the integration plan in `docs/code-integrity.md`.

### 13.3 Client binding and extension mode
- Transcript field `client-binding` (§8.1):
  - plain web: `b"web-unbound"`,
  - extension/native: `b"origin:" || origin` where origin is obtained **from the browser** (`sender.origin` / tab URL), never from page JavaScript.
- `origin` is the ASCII serialization of the origin (HTML Standard): `scheme://host[:port]`, lowercase host, default port omitted, no trailing slash.
- Server config `require_origin_binding: bool` and `expected_origin`. The verifier **never** puts a request-supplied binding into the transcript unchecked. It accepts `client_binding` only if it is (D-021):
  - exactly `b"origin:" || expected_origin`, or
  - absent or `b"web-unbound"`, and only when `require_origin_binding = false`.
  Any other value → the uniform 401 (§10.1), before the transcript is built. A proof bound to another origin is therefore rejected whatever `require_origin_binding` says.
- The same rule applies to every proof-carrying request (login, change-password, upgrade).
- Extension (Manifest V3) bundles the same WASM SDK; the page talks to it through `window.postMessage` → content script → service worker with strict origin checks. `window.postMessage` carries only the handshake; the session's requests and answers then run on a `MessagePort` the handshake transfers (D-091).

---

## 14. Attack lab (`apps/demo`)

React + Express + MongoDB. Side-by-side "Legacy (bcrypt, password sent)" vs "Unsaid" login. Panels:

1. **Network inspector** — shows the exact request bodies of both logins.
2. **Replay** — captures an Unsaid `login/finish` body and resends it → rejected (challenge consumed).
3. **Breach + dictionary attack** — dumps the demo DB and runs a cracker (Web Worker) with a small wordlist against bcrypt, `schnorr-v1` and `opaque-v1` records. Expected: weak passwords fall for bcrypt and Schnorr at similar rates; OPAQUE records cannot be attacked without `ServerSetup`.
4. **Nonce reuse** — with Cargo feature `insecure-demo`, the client reuses `r`; the panel recovers `x = (s1 − s2) / (c1 − c2)` and logs in as the victim.
5. **Phishing** — a fake login page captures the password (plain web), then the same with extension mode showing the binding mismatch.

`insecure-demo` safety: compile-time feature only, a red banner whenever it is on, and a CI check that release artifacts do not contain it.

---

## 15. Repository layout and public APIs

```
unsaid/
├── CLAUDE.md  SPEC.md  PLAN.md  DECISIONS.md  README.md  SECURITY.md  LICENSE-MIT  LICENSE-APACHE
├── docs/            protocol.md threat-model.md security.md benchmarks.md logging.md code-integrity.md pq-roadmap.md reviews/
├── crates/
│   ├── unsaid-core/       # types, encoding, normalization, KDF, transcript, Schnorr prove/verify
│   ├── unsaid-server/     # server state machine, traits (UserStore, ChallengeStore, RateLimiter, Clock)
│   ├── unsaid-opaque/     # opaque-ke wrapper
│   └── unsaid-wasm/       # wasm-bindgen bindings (targets: web, nodejs)
├── packages/
│   ├── client/            # @unsaid/client (TS, Web Worker)
│   ├── server/            # @unsaid/server (Express router + Mongo adapters)
│   ├── passport/          # passport-unsaid (Passport strategy over the Unsaid session, D-095)
│   ├── react/             # @unsaid/react (UnsaidProvider + useUnsaid() hook, D-095)
│   └── wasm/              # @unsaid/wasm (the unsaid-wasm web + nodejs builds for npm, D-097)
├── circuits/policy/       # Noir
├── tools/                 # migrate-bcrypt, blocklist, force-reset, npm-smoke, release and CI scripts
├── extension/             # MV3 extension
├── apps/demo/             # attack lab
├── formal/                # ProVerif model
├── test-vectors/          # v1.json
└── fuzz/                  # cargo-fuzz targets
```

### 15.1 Client API (TypeScript)
```ts
const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
// legacyLogin: true only during a lazy bcrypt migration (§9.6, D-057); default false
await unsaid.register({ username, email, password, policyProof: true });
// Confirm the verification link through POST /verify before signing in.
await unsaid.login({ username, password });            // handles upgrade automatically
await unsaid.finishUpgrade();  // after a second factor, for a legacy login that answered second_factor_required (D-058)
await unsaid.changePassword({ oldPassword, newPassword });
await unsaid.requestReset({ email });
const { token, username } = parseResetLink(location.hash);  // on the reset page (D-052)
await unsaid.completeReset({ token, username, newPassword });
```

### 15.2 Server API (Express)
```ts
app.use("/unsaid", unsaidRouter({
  realm: "example.com",
  expectedOrigin: "https://example.com",     // §13.3 origin binding; default for allowedOrigins
  serverSecret: process.env.UNSAID_SERVER_SECRET,
  stores: mongoStores(db),
  rateLimit: { ip: { capacity: 30, periodSecs: 60 } },   // §10.4 defaults
  sessions: { absoluteSecs: 86_400, idleSecs: 7_200 },   // §10.5 defaults
  requireOriginBinding: false,
  kdf: { default: { alg: "argon2id", m_kib: 19456, t: 2, p: 1 } },   // §6, §9.5: records below it are upgraded at login (D-053); also `ceiling`
  legacy: { enabled: true, dummyCost: 12 },  // §9.6: only during a lazy migration (default off, D-060); dummy hash cost 4…16 (D-054)
  wrap: { maxAgeDays: 180 },                 // §9.6: days a bcrypt-wrapped record may wait for its upgrade, default 180 (D-055)
  allowedOrigins: ["https://example.com"],   // §10.5 CSRF Origin check
  onPrimaryAuthSuccess: async (user) => "done",
  mail: {                                    // required (§9.1, D-050)
    verifyUrl: "https://example.com/verify", // on an allowed origin; the router appends #t=<token>
    resetUrl: "https://example.com/reset",   // on an allowed origin; the router appends #t=<token>&u=<username> (D-052)
    timeoutMs: 15000,
    send: async (mail, signal) => { /* deliver after the response, honoring cancellation */ },
  },
  opaqueServerSetup: process.env.UNSAID_OPAQUE_SETUP,  // §11, mode 3: 128 bytes or their base64url; mounts /opaque/* (D-063)
  policy: { minLength: 15, requireProof: false, blocklistRoot: "0x…" },  // §12, D-083: proof on POST /register only; root defaults to tools/blocklist/root.json
  log: (event) => { /* §10.6 log sink; default JSON lines on stdout */ },
}));
app.get("/me", requireSession(), handler);
// Or with Passport (`passport-unsaid`, D-095): the strategy reads the same session.
passport.use(new UnsaidStrategy({}, async ({ userId }) => users.byId(userId) ?? false));
app.get("/api/me", unsaidAuthenticate(passport), handler);
```
`readSession(req, res, router?)` is the lookup behind both: the live session `{userId}` or `null` (then it has set `Cache-Control: no-store` and cleared a dead cookie, and the caller answers the uniform 401).
`mail.send` receives one of five kinds (`UnsaidMail` in `packages/server/src/mail.ts`) from an in-process queue after the response; a rejection is logged without data and the mail is dropped, so accept all five. `router.mailIdle()` resolves when the queue is empty.
- `{kind: "verify_email", to, username, link, expiresAt}`: `link` = `verifyUrl#t=<token>`, 24 h (§9.1).
- `{kind: "account_exists", to}` and `{kind: "username_taken", to, username}`: the other two answers to a registration (§9.1, D-050).
- `{kind: "reset_password", to, username, link, expiresAt}`: `link` = `resetUrl#t=<token>&u=<username>`, 15 min (§9.4, D-052).
- `{kind: "unlock_account", to, username, link, expiresAt}`: a correct proof for a `locked` Schnorr account; `link` is a reset link as above, under the same cap of 3 per address per hour (§10.2, D-093).

Links carry secrets: never log them.
Unknown option keys and mistyped values throw at runtime, not only in TypeScript (R2 I3). Accepted keys: top level `realm`, `expectedOrigin`, `allowedOrigins`, `serverSecret`, `stores`, `mail`, `requireOriginBinding`, `kdf`, `rateLimit`, `legacy`, `wrap`, `opaqueServerSetup`, `sessions`, `policy`, `onPrimaryAuthSuccess`, `log`, `now` (a clock in unix ms, for tests); `mail`: `verifyUrl`, `resetUrl`, `send`; `kdf`: `default`, `ceiling`; `kdf.default` and `kdf.ceiling`: `alg`, `m_kib`, `t`, `p`; `legacy`: `enabled`, `dummyCost`; `wrap`: `maxAgeDays`; `rateLimit`: `ip`; `rateLimit.ip`: `capacity`, `periodSecs`; `sessions`: `absoluteSecs`, `idleSecs`; `policy`: `minLength`, `requireProof`, `blocklistRoot` (`OPTION_KEYS` in `packages/server/src/router.ts`). After a WASM trap the router answers `500` and exits the process (D-049); run it under a supervisor.

### 15.3 Rust API (core)
```rust
pub fn normalize_password(s: &str) -> Result<NormalizedPassword, Error>;                // D-034
pub fn normalize_username(s: &str) -> Result<NormalizedUsername, Error>;                // D-039
pub fn derive_keypair(pw: &NormalizedPassword, realm: &[u8], username_norm: &NormalizedUsername, salt: &Salt, kdf: &KdfParams, window: &KdfWindow) -> Result<(SecretKey, PublicKey), Error>; // D-035, D-039
pub fn prove(ctx: &ProofContext, sk: &SecretKey, pk: &PublicKey) -> Proof;              // ctx = purpose (carries action), realm, username (&NormalizedUsername), mode, binding, challenge_id, nonce (D-036, D-039)
pub fn verify(ctx: &ProofContext, pk: &PublicKey, proof: &Proof) -> Result<(), Error>;
```

### 15.4 WASM API (`unsaid-wasm`, D-042)
One build for both sides (D-007), targets `web` (browser, `@unsaid/client`'s Worker) and `nodejs` (`@unsaid/server`), published together as `@unsaid/wasm` (`@unsaid/wasm/web`, `@unsaid/wasm/node`, D-097). Errors are thrown as `UnsaidError {code, status?, reason}` (data-free; `status` set when it maps to an HTTP answer). Secrets stay inside opaque handles that the caller `free()`s.
- **Client:** `normalizePassword(pw) → NormalizedPassword`, `normalizeUsername(u) → string`, `normalizeEmail(e) → string` (code `invalid_email`, R2 M7), `deriveKeypair(pw, realm, username, salt, kdfJson, kdfCeiling?) → KeyPair` (`publicKey`), `prove(key, purpose, newRecord?, realm, username, mode, clientBinding?, challengeId, nonce) → Proof` (`commitment`, `response`).
- **Server, free functions:** `decodeLoginStartRequest(body) → username`, `decodeLoginFinishRequest(body) → LoginFinish` (`username`, `challengeId`), `decodeUserRecord(json) → canonical json`, `decodeVerifyRequest(body) → token hash` (400 / 401, D-050), `backoffSecs(failures)`, `lockAfterFailures()`, `accountCounterTtlSecs()` (D-048), `pendingTtlSecs()` (D-050); class `StoredChallenge(id, nonce, username, purpose, expiresAt)`.
- **Server, `ServerContext(realm, expectedOrigin, requireOriginBinding, serverSecret, kdfCeiling?, defaultKdf?)`:** `defaultKdf`, `fakeSalt(username)`, `logUserRef(username)` (§10.6), `loginStartParams(username, recordJson?)` (equal work, D-046), `decodeRegisterRequest(body)`, `checkLoginChallenge(finish, challenge, now)`, `verifyLoginProof(finish, challenge, recordJson?, now) → user_id`, `verifyLoginAttempt(finish, challenge, recordJson?, now) → LoginAttempt` (what the router calls: the same checks and work, but a failed equation is not thrown; `unlock` is true only for a correct proof on a `locked` record, a password oracle never to be logged; `userIdOrThrow()` returns the user id or throws the uniform 401; §10.2, D-093), `upgradeParams(recordJson) → {kdf, mode} json | undefined`, `decodeUpgradeRequest(body) → Upgrade` (`form`: `"proof"` | `"token"`, `challengeId`, `tokenHash`, `newRecord`), `checkUpgradeChallenge(upgrade, challenge, username, now)`, `verifyUpgradeProof(upgrade, challenge, username, recordJson?) → user_id` (§9.5, D-053), `setLegacyDummyCost(cost)`, `verifyLegacyLogin(login, recordJson?) → user_id`; free functions `decodeLegacyLoginRequest(body) → LegacyLogin` (`username`; the password stays in WASM) and `upgradeTokenTtlSecs()` (§9.6, D-054). The order a transport calls them in is the header comment of `packages/server/src/router.ts`.
- **OPAQUE (§11, D-063).** Client: `opaqueRegisterStart(pw) → OpaqueRegistration` (`message`), `opaqueRegisterFinish(registration, pw, realm, username, response) → upload`, `opaqueLoginStart(pw) → OpaqueLogin` (`message`), `opaqueLoginFinish(login, pw, realm, username, response) → finalization` (throws `invalid_credentials` for a wrong password or a server that fails mutual authentication); the states are consumed by their `finish`. Server: `generateOpaqueServerSetup() → bytes`; `ServerContext.setOpaqueServerSetup(bytes)`, `opaqueEnabled`, `opaqueRegisterStart(start, recordJson?) → response` after the free function `decodeOpaqueRegisterStartRequest(body) → OpaqueRegisterStart` (`username`) (R4 C1, D-066), `decodeOpaqueRegisterFinishRequest(body) → {username, email, opaque_record} json`, `opaqueLoginStart(start, recordJson?) → OpaqueLoginStarted` (`response`, secret `state`), `verifyOpaqueLogin(finish, id, username, purpose, expiresAt, state, recordJson?, now) → user_id`; free functions `decodeOpaqueLoginStartRequest(body) → OpaqueLoginStart` (`username`) and `decodeOpaqueLoginFinishRequest(body) → OpaqueLoginFinish` (`username`, `challengeId`). Change and reset (D-064): `decodeOpaquePasswordChangeStartRequest(body) → OpaqueChangeStart`, `ServerContext.opaqueChangeStart(start, username, recordJson?) → OpaqueChangeStarted` (`response`, `registrationResponse`, secret `state`), `decodeOpaquePasswordChangeRequest(body) → OpaquePasswordChange` (`challengeId`, `newRecord` = `{opaque_record}` json), `verifyOpaqueChange(change, username, id, issuedFor, purpose, expiresAt, state, recordJson?, now) → user_id`, `decodeOpaqueResetCompleteRequest(body) → OpaqueResetComplete` (`tokenHash`, `newRecord`); reset start (R4 C1, D-066): free function `decodeOpaqueResetStartRequest(body) → OpaqueResetStart` (`tokenHash`), `ServerContext.opaqueResetStart(start, username) → response`.

---

## 16. Testing and assurance requirements

- Unit tests for every module; **one tamper test per transcript field** (changing any field breaks verification), including a change/upgrade proof replayed with a substituted `new` payload, and a valid proof bound to another origin (must be rejected, §13.3).
- `test-vectors/v1.json`: inputs → normalized bytes → `x` → `X` → proof for fixed RNG seeds (test-only feature `deterministic-rng`, never in release).
- Property tests (`proptest`): prove/verify round-trips; random byte strings never decode to valid points unexpectedly.
- `cargo-fuzz` targets for every decoder (points, scalars, records, messages, opaque messages); CI runs each for 60 s.
- No secret-dependent branches in our code; comparisons through `subtle`.
- `cargo clippy -- -D warnings`, `cargo audit`, `npm audit` in CI.
- Playwright end-to-end tests for every flow in §9.
- ProVerif model (`formal/`) of Modes 1/2: injective agreement on login, replay resistance, and a `weaksecret` query on the password showing offline guessing once `X` leaks (expected result — documents the Mode 1/2 limit).
- Circuit tests: valid / short / blocklisted / boundary inputs; review for under-constrained signals.

## 17. Performance targets

| Operation | Target |
|---|---|
| Client KDF + proof, desktop browser | ≤ 400 ms |
| Client KDF + proof, mid-range Android | ≤ 1.5 s |
| Server Schnorr verification | ≤ 1 ms |
| OPAQUE login server cost | measured and published (S21) |
| Policy proof generation in browser | measured; acceptable if ≤ 10 s (it is optional) |
| WASM bundle (gzipped, no circuits) | ≤ 300 KB |

## 18. Roadmap / research (not v1)
- **Post-quantum:** a quantum attacker recovers `x` from `X` directly, and OPAQUE's OPRF has no efficient PQ replacement yet. Track the hybrid PQ aPAKE work (draft-vos-cfrg-pqpake, CPaceOQUAKE+). v1 provides crypto agility (record versions, upgrade flow) so a hybrid mode can be added later. Plan: `docs/pq-roadmap.md` (S33).
- **Origin binding for OPAQUE (Mode 3):** v1 OPAQUE logins carry no `client-binding` (D-063, §2.2), so a relayed OPAQUE login succeeds even with `require_origin_binding`. A v2 could bind `origin:` ‖ origin through opaque-ke's context or identifiers; that changes the transcript and needs a protocol version bump (D-079).
- Linking policy proofs to `X` (§12.4).
- Policy proofs beyond registration (D-085): a `reg_binding` for each `new` payload (`password/change` bound to at least `{purpose, username, new}` and the `challenge_id`, reset, OPAQUE registration's `upload`) and `requireProof` on those routes. Upgrade keeps its exception (§9.6).
- Threshold OPAQUE (split the OPRF key across servers).
- Auth.js provider, mobile native SDKs.

## 19. Compliance mapping — NIST SP 800-63B-4

| Requirement | Where |
|---|---|
| No composition rules | §12.1 |
| Length minimums (15 single-factor / 8 with MFA) | §12.1 |
| Blocklist screening | §12.2, §12.3 |
| ≥ 64-character maximum | §5, §12.1 |
| Rate limiting, ≤ 100 consecutive failures | §10.4 |
| No forced periodic rotation | §12.1 |
| Paste / password managers allowed | §12.1 |
| Salted, memory-hard storage | §6 (client-side Argon2id) / §11 |
