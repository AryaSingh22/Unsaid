# Unsaid threat model (v1)

> Full version of SPEC §2. Covers the Schnorr modes (Modes 1 and 2, where Mode 2 adds the server
> hardening of SPEC §10; records `schnorr-v1` and `schnorr-bcrypt-wrap-v1`) and compares them with OPAQUE
> (Mode 3, `opaque-v1`). Wire details: [`protocol.md`](protocol.md). SPEC.md is normative; where this
> document and SPEC disagree, SPEC wins and the gap is a bug to report.

---

## 1. System and trust boundaries

```mermaid
flowchart LR
    U([User])

    subgraph TB1["Trust boundary 1: user's device"]
        direction TB
        UI["Page / app UI<br/>(password typed here)"]
        WASM["Client code: TS + WASM<br/>normalize, Argon2id, Schnorr prover"]
        EXT["Optional: MV3 extension /<br/>native client (§13.3)"]
    end

    subgraph NET["Untrusted network"]
        TLS["TLS<br/>(may be terminated by a CDN / proxy)"]
    end

    subgraph TB2["Trust boundary 2: server application"]
        direction TB
        API["Unsaid server<br/>(verifier, rate limiter, sessions)"]
        CODE["Static asset delivery<br/>(serves the client code)"]
        LOGS[("Logs")]
    end

    subgraph TB3["Trust boundary 3: data stores"]
        DB[("User DB<br/>records, sessions, reset-token hashes")]
        CH[("Challenge store")]
    end

    subgraph TB4["Trust boundary 4: secret storage"]
        SEC[("server_secret,<br/>OPAQUE ServerSetup<br/>(env / secret file / KMS)")]
    end

    MAIL["Email provider and<br/>user's mailbox"]
    PHISH["Phishing site"]

    U --> UI --> WASM
    WASM <--> TLS <--> API
    CODE -- "code the browser will run" --> WASM
    EXT -. "binds browser origin into transcript" .-> WASM
    API --> LOGS
    API <--> DB
    API <--> CH
    API --> SEC
    API -- "verification / reset links" --> MAIL
    U -. "may type password into" .-> PHISH
```

**Boundary notes**
- **Device ↔ server.** Only proofs, public keys, salts and parameters cross it. No password crosses
  it, with one exception: the one-time legacy bcrypt login (SPEC §9.6).
- **Code delivery crosses boundary 2 → 1.** In plain web, the server you authenticate to also supplies
  the code that handles your password. This is the main structural weakness (rows 6–7 below).
- **Server ↔ secret storage.** Server secrets live outside the user DB (SPEC §7.2), so a DB-only breach and a
  DB-plus-secrets breach are different events (rows 3–4).
- **Server ↔ email.** Password reset trusts the mailbox. Whoever controls the mailbox controls the account (§6).

---

## 2. Assets (SPEC §2.1)

| Asset | Where it lives | Lifetime | If an attacker obtains it |
|---|---|---|---|
| **Password** | user's head; client memory during login, change and upgrade | seconds in memory, wiped after use | full account takeover, plus every other site where it is reused |
| **Derived private key `x`** | client memory only, zeroized after each proof (SPEC §8.2) | milliseconds to seconds | login-equivalent for this site until the password changes; does not reveal the password directly |
| **Stored records** (`salt`, `kdf`, `public_key`, `bcrypt{}`, `opaque_record`, `email`, `status`) | user DB | account lifetime | offline guessing in the Schnorr modes (row 3); enumeration of users and emails |
| **Session tokens** | browser cookie `__Host-unsaid_session` (HttpOnly); DB holds SHA-256 only | 24 h absolute / 2 h idle | session hijack until expiry or revocation |
| **Server secrets** (`server_secret`, OPAQUE `ServerSetup`) | env / secret file / KMS, never the user DB (SPEC §7.2) | until rotated ([`security.md` §7](security.md#7-rotating-secrets)) | `ServerSetup` + DB: OPAQUE offline guessing (row 4). `server_secret`: an attacker can compute fake salts and dummy keys, so it can tell real users from fake ones (§6) |

Supporting assets, not in SPEC §2.1 but protected by the same rules (CLAUDE.md rule 3; SPEC §9.4, §10.7):
**reset tokens** (DB holds SHA-256; 15 min; single use; login-equivalent while valid), **email verification
tokens** (format open, protocol.md OQ-7), and **challenges** (public values, but single use is what stops replay).

---

## 3. Attackers

| ID | Attacker | Capabilities |
|---|---|---|
| A1 | Passive network / TLS-terminating proxy / server log reader | reads every request and response in plaintext, including stored logs; cannot modify them |
| A2 | Replayer | A1, plus re-sends captured requests |
| A3 | DB thief | a full copy of the user DB, without server secrets |
| A4 | DB + secrets thief | the user DB plus `server_secret` and `ServerSetup` |
| A5 | Malicious server at login time | runs arbitrary server logic, but the client code is honest (pinned, verified, or not served by this server) |
| A6 | Malicious server that controls client code | A5, plus it serves the JS/WASM that the browser runs |
| A7 | Phisher | runs a look-alike site; the user types the password into it |
| A8 | Online guesser | sends login attempts for chosen usernames from many IPs |
| A9 | Quantum attacker | holds a stored DB and a cryptographically relevant quantum computer |

Assumptions for all rows: TLS is correctly configured unless the row says otherwise. Discrete log in
Ristretto255 is hard (classically). Argon2id with the v1 parameters is memory-hard. The client's OS RNG works,
although the hedged nonce tolerates a broken RNG (SPEC §8.2). The user's mailbox is secure.

---

## 4. What each mode protects (SPEC §2.2)

The table is copied verbatim from SPEC §2.2. The reasoning for each row follows it.

| Attacker | Mode 1/2 (Schnorr) | Mode 3 (OPAQUE) |
|---|---|---|
| Passive network / TLS-terminating proxy / server logs: **password disclosure** | ✅ password never sent | ✅ |
| Same attacker: **offline guessing from captured logins** | ⚠️ every captured login is a guessing oracle, as good as a DB record | ✅ not possible without `ServerSetup` |
| Replay of a captured login | ✅ single-use challenge | ✅ |
| DB breach only (no server secrets) | ⚠️ offline guessing possible (like a strong hash) | ✅ offline guessing impossible without `ServerSetup` |
| DB **and** server secrets breached | ⚠️ offline guessing | ⚠️ offline guessing (no precomputation) |
| Malicious server *at login time*, honest client code | ✅ learns nothing about password | ✅ |
| Malicious server that can **change the client code** (plain web) | ❌ can ship code that steals the password | ❌ |
| Same, with WEBCAT (Firefox + WEBCAT extension, enrolled domain) | ⚠️ tampering detectable / blocked for those users only; nothing changes for others (D-077) | ⚠️ same |
| Same, with extension mode as built (D-078) | ❌ the page, served by the server, still handles the typed password; only the engine's integrity improves (D-079) | ❌ |
| Same, with a native client | ✅ code installed and updated through a separate channel | ✅ |
| Phishing page where the user types the password (plain web) | ❌ | ❌ |
| Same, with extension mode (origin bound by the browser) | ✅ proof unusable at the real site; no protection while the password is typed into the page (D-078): with it the phisher computes a proof with any binding | ❌ not origin-bound (D-063); a relayed OPAQUE login succeeds. Binding needs a new protocol version (§18) |
| Online guessing | ✅ rate limiting §10.4 | ✅ |
| Quantum attacker with a stored DB | ❌ recovers `x` directly from `X` | ❌ (see §18) |

### Row 1: passive network / TLS-terminating proxy / server logs, password disclosure (A1)
- **What A1 sees (Schnorr):** `username`, `salt`, `kdf`, `mode`, `challenge_id`, `nonce`, `R`, `s`, and the
  session cookie that comes back.
- **Why ✅:** the password and `x` never cross the wire. A log line or a proxy capture holds nothing that
  can be replayed as a password at this site or at any other site where the user reused it. This is the main
  improvement over sending passwords over TLS, where every proxy and log sees the plaintext.
- **Mode 3:** OPAQUE messages are blinded OPRF exchanges plus an AKE; the password never appears.
- **Also:** the session cookie *is* visible to A1 and is a bearer token (§6). Unsaid protects the password,
  not the session.

### Row 1b: same attacker, offline guessing from captured logins (A1)
- **Why ⚠️ (Schnorr):** a captured transcript is enough to **test password guesses offline**. For a candidate
  password, A1 derives `x'` with the captured `salt`/`kdf` (and the realm and username, SPEC §6), computes
  `X' = x'·G`, and checks `s·G == R + c'·X'`. Each guess costs one Argon2id evaluation at the record's parameters
  (at least `kdf_floor`). So one captured login of a user is worth as much to A1 as that user's DB record
  (row 3). A TLS-terminating proxy collects that for every user who logs in, without touching the DB.
- **Why ✅ (Mode 3):** without the server's OPRF key a transcript cannot test guesses, so A1 gets no offline oracle.
  A captured `CredentialResponse` still lets A1 test a guess once A1 has the matching OPRF evaluation, so
  every route that evaluates under an account's login key must be counted or authorized: `/opaque/login/start`
  and `/opaque/password/change/start` are counted (SPEC §11), `/opaque/password/reset/start` needs a live reset
  token, and `/opaque/register/start` answers an active or locked name from a per-name fake key (R4 C1, D-066).
- Row added in R0f (D-031); before that, row 1's ✅ hid this.
- **Formal check (S32, D-089):** the ProVerif model finds the same. Password secrecy (`weaksecret`) holds when
  logins run over TLS that the attacker cannot read, and fails on an open network (one observed login proof is an
  offline guessing oracle) and once `X` leaks (`formal/expected.txt`). SPEC §2.4's first item states it for users.

### Row 2: replay of a captured login (A2)
- **Why ✅ (Schnorr):** every proof is bound to a 16-byte `challenge_id` and a 32-byte `nonce`, both in the
  transcript. The server consumes the challenge with an atomic delete-on-read before verifying, and the
  challenge expires after 60 s (SPEC §8.3, §8.4, §10.7). A replayed `login/finish` finds no challenge and gets
  the uniform 401. A proof cannot move to another purpose (`purpose` in the transcript), user (`username`),
  site (`realm`), origin in extension mode (`client-binding`), or replacement record (`action`, D-020): a change or
  upgrade proof replayed with a substituted `new` key fails.
- **Mode 3:** the OPAQUE AKE uses fresh ephemeral keys and nonces on both sides, so a replayed message
  produces no valid session key.
- **Depends on:** a truly atomic `consume` (e.g. `findOneAndDelete`). A read-then-delete store would let two
  concurrent replays both succeed. S07 tests this.

### Row 3: DB breach only, no server secrets (A3)
- **Why ⚠️ (Schnorr):** a record holds `salt`, `kdf` and `X = x·G` with `x = KDF(pw, salt)`. A3 guesses
  `pw'`, recomputes `X'`, and compares. That is exactly the work of cracking an Argon2id hash: a per-user salt
  defeats *cross-user* precomputation and rainbow tables, and each guess costs the full memory-hard KDF. The salt
  is public through `login/start`, so a targeted attacker can precompute guesses for **one** user before a breach;
  that saves no total work, but it can be done in advance. Strong passwords
  survive; weak ones fall.
- **Why it is still better than a hash in one way:** `X` is **not login-equivalent**. Logging in needs a
  proof of knowledge of `x`, and `X` alone cannot produce one (discrete log). A stolen DB does not let A3 log
  in as anyone without first cracking a password.
- **Wrap-mode caveat:** in `schnorr-bcrypt-wrap-v1`, `x` comes from `h = bcrypt(pw)`. The record holds the
  bcrypt salt/cost, so guesses cost bcrypt **plus** Argon2id. The legacy hash `h` itself must be deleted:
  it is now login-equivalent (SPEC §9.6). A leftover `h` in a backup, a replica or an **earlier breach** *is* a
  login-equivalent credential, which is worse than before wrapping, when it had to be cracked. SPEC §9.6 therefore
  gates the wrap tool behind an explicit "no old copies" flag, prefers the lazy path otherwise, and expires wrap
  records that are not upgraded within 180 days (default).
- **Why ✅ (Mode 3):** the OPAQUE record is useless for guessing without the OPRF key in `ServerSetup`, which
  lives outside the DB (SPEC §7.2). Testing a guess needs an OPRF evaluation that only the server can do,
  so A3 is back to online guessing, which is rate-limited: the server evaluates under an account's login key
  only at counted routes, with a live reset token, or for a free or pending name (R4 C1, D-066). **Gap (SPEC
  §2.4):** a *pending* record's key is still answered by the uncounted `/opaque/register/start`, so a dump that
  includes pending records allows per-IP-limited guessing against them until they are verified or expire.
- **Live read access (Mode 3):** the challenges collection holds each in-flight OPAQUE login's server state,
  which contains the expected client MAC. It is sealed with a key derived from `server_secret` and bound to its
  challenge (SPEC §11, R4 I1, D-067), so a reader of the live DB (a replica, a backup agent, a read-only
  injection) cannot finish someone else's login or change. Before R4f it was stored in plaintext.

### Row 4: DB and server secrets breached (A4)
- **Why ⚠️ (Schnorr):** the same offline guessing as row 3. The extra secret (`server_secret`) only derives
  fake salts and dummy keys for unknown users. It does not weaken real records. It does let A4 compute any
  username's fake salt and compare it with a live `login/start` response, so **user enumeration** becomes possible (§6).
- **Why ⚠️ (Mode 3):** with `ServerSetup`, A4 can evaluate the OPRF itself and test guesses against each
  record. OPAQUE still forces the work to start **after** the breach and to be done per user, because the
  OPRF output depends on a server key that A4 did not have before the breach. "No precomputation" means no
  pre-built dictionary tables.
- **Mitigation:** keep secrets in a KMS or a restricted secret file (SPEC §7.2) and rotate them by the
  documented procedure ([`security.md` §7](security.md#7-rotating-secrets)).

### Row 5: malicious server at login time, honest client code (A5)
- **Why ✅ (Schnorr):** the client sends only `(R, s)`. A Fiat–Shamir Schnorr proof is zero-knowledge in
  the random-oracle model: it shows the client knows `x` and reveals nothing else. The server picks
  `nonce`, but `c` comes from hashing the whole transcript, so it cannot pick `c` to extract `x`. The hedged
  nonce (SPEC §8.2) means that even a server that also controls the client's RNG cannot force `r` reuse,
  which would leak `x`.
- **Residual risk:** A5 already holds the user's record, so it can always guess offline as in row 3. A
  malicious server could also return **weaker `kdf` parameters or one salt for everyone** in `login/start`, to get a
  proof that is cheap to crack, or to crack every user with one dictionary pass. SPEC §6 (D-022) closes both: the client
  refuses `kdf` outside `[kdf_floor, kdf_ceiling]` (the ceiling also stops a memory-exhaustion DoS), and Argon2id's
  salt input includes the realm and the username, so a shared salt still gives a different key per user. What remains
  is offline guessing at full `kdf_floor` cost, the same as row 3.
- **Mode 3:** the client's password goes only into the OPRF (blinded) and the envelope. A malicious server
  learns nothing beyond what it could test online.

### Row 6: malicious server that can change the client code, plain web (A6)
- **Why ❌ (both modes):** in plain web the page and its WASM come from the same server. A6 can serve
  code that reads the password field and sends it anywhere. No protocol can defend against this, because the
  attacker *is* the code handling the password. SPEC §2.3 requires this to be stated plainly.
- **What still holds:** a server that is merely breached in its DB or logs (rows 1, 3) does not get the
  password. Unsaid protects against passive leaks and honest-but-breached servers, not against an actively
  malicious code supplier.

### Row 7: same, with WEBCAT / extension mode / native client
The three cases differ, so SPEC §2.2 splits the row (D-079). What decides the cell is who serves the code that
first receives the typed password.

- **7a, WEBCAT: ⚠️ for enrolled domains and WEBCAT users only.** With WEBCAT the browser checks every served
  HTML/JS/CSS response and WASM module against a signed manifest in a public transparency log, so a changed page
  is blocked or at least visible (`docs/code-integrity.md` §3). This holds only for Firefox users who run the
  WEBCAT extension, on a domain that is enrolled (D-077). Everyone else gets row 6. The demo is not enrolled.
  WEBCAT does not prevent the first malicious load if the user ignores the warning, and it does nothing against
  a build that is signed and logged by the developer or a stolen key.
- **7b, extension mode as built (D-078): ❌.** The extension hosts only the engine (WASM, Argon2id, proof). The
  password is typed into the page, which the server serves per request, and the page passes it to the extension
  through `window.postMessage`. A server that can change client code ships a page that reads the password field
  and posts it anywhere; the extension never sees that page and cannot stop it. Only the engine's integrity
  improves, and that does not matter once the password has passed through page JavaScript. `extension/README.md`
  ("Code integrity of the page: not addressed") says the same. This cell becomes ✅ only if password entry moves
  into UI the extension owns (D-078 follow-up, no card).
- **7c, native client: ✅.** The code that receives the password is installed and updated through a separate
  channel and cannot be swapped per request (SPEC §13).
- **All cases:** reproducible builds and SRI (S25) let third parties check that the published code matches the
  source; they do not stop the origin from serving other code (`docs/reproducible-builds.md`). A malicious
  *signed* update to an extension or app is outside this model.

### Row 8: phishing page, plain web (A7)
- **Why ❌ (both modes):** the user types the password into the phisher's page. Whatever the protocol, the
  phisher now has the password and can log in at the real site, running the honest client itself. The password
  is the root secret, and it was handed over. SPEC §2.3 requires this to be stated plainly, together with the
  advice to use a password manager (autofill is domain-bound) and a second factor (SPEC §10.5 hook).

### Row 9: phishing page, extension mode
- **Why ✅ for the proof:** in extension mode the browser, not the page, supplies the origin that goes into
  the transcript's `client-binding` (SPEC §13.3). A proof made on `examp1e.com` carries that origin. The real
  server accepts only `origin:` ‖ its own `expected_origin` (or, if `require_origin_binding` is off, `web-unbound`), so
  it rejects the proof (SPEC §13.3, D-021). A phisher who relays proofs in real time gains nothing. This depends on
  the verifier checking the binding against its accept set and never trusting the request's value.
- **Why the password is still exposed:** if the user types the password into the phishing page itself (not into
  the extension), the phisher has the password and can run an honest client against the real site (row 8).
  Extension mode stops relaying proofs; it does not stop the user from handing over the password. In D-078's
  design the password is always typed into the page and passed to the extension through `window.postMessage`, so
  in practice the ✅ protects nothing against a phisher: with the password, the phisher computes a proof with any
  binding in its own code (the binding is not a secret). It helps only against a relay of proofs whose password
  the relayer does not have. `requireOriginBinding` refuses only unbound proofs from a page's own client.
- **Mode 3: ❌ not origin-bound.** No OPAQUE message carries a client binding (D-063), so a relayed OPAQUE login
  succeeds at a server with `requireOriginBinding` on (the attack lab shows this at `/unsaid-strict`, D-078).
  The extension adds only downgrade pins for OPAQUE accounts. Binding OPAQUE to the origin (for example through
  opaque-ke's context or identifiers) changes the transcript and needs a new protocol version (rule 1); it is a
  roadmap item (SPEC §18, D-079).
- **Details:** what extension mode does and does not solve is listed in `extension/README.md`.

### Row 10: online guessing (A8)
- **Why ✅ (both modes):** each guess needs a full `login/start` + `login/finish` round trip. SPEC §10.4 adds
  per-account exponential backoff after 5 failures (1 s, doubling, up to 15 min), a lock at 50 consecutive
  failures (below NIST's cap of 100), and a per-IP token bucket. Limits are keyed by normalized username
  for unknown users too, so throttling does not reveal which accounts exist.
- **Residual risk:** a guesser spread across many IPs still gets at most the per-account allowance per account.
  The policy (SPEC §12) and blocklist checks reduce how many accounts have guessable passwords, for honest
  clients only: the client-side checks can be skipped, and a modified client can prove a compliant password other
  than the one behind `X` (SPEC §12.4), so a policy proof makes the policy auditable, not tamper-proof. The lock
  threshold also lets attackers **lock out** victims on purpose (§6).

### Row 11: quantum attacker with a stored DB (A9)
- **Why ❌ (Schnorr):** `X = x·G` in Ristretto255. Shor's algorithm solves discrete log, so A9 recovers `x`
  directly from `X`, with no password guessing at all. `x` is login-equivalent until the password changes.
  The password itself stays as hard to recover as Argon2id makes it, but A9 does not need it to log in.
- **Why ❌ (Mode 3):** OPAQUE in v1 is built on the same group. The record stores the client's AKE public
  key, so A9 recovers the matching private key and can complete the AKE as that user without the password.
  The server's static AKE key falls the same way, so A9 can also impersonate the server.
- **Plan:** no post-quantum mode in v1. Record versions and the upgrade flow allow a hybrid mode later
  (SPEC §18, D-016, [`pq-roadmap.md`](pq-roadmap.md)).

---

## 5. Explicit statements (SPEC §2.3)

These three statements are part of the threat model. SPEC §2.3 also requires them verbatim in
[`security.md`](security.md), together with the known-limitations list of SPEC §2.4:

> "In a plain web deployment, the server delivers the code that does the hashing. Unsaid then protects against passive leaks and honest-but-breached servers, not against a server that actively serves malicious code."

> "If you type your password into a fake site, that site has your password. Use a password manager (autofill is domain-bound) and a second factor."

> "Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash. Use Mode 3 for breach resistance."

---

## 6. Threats outside the §2.2 table

| Threat | Exposure | Mitigation in SPEC |
|---|---|---|
| **User enumeration** via login, register, reset, logs or timing | Fake salts, dummy-key verification, constant 202s, keyed rate limits, uniform log identifier | §9.1, §10.2–§10.6. Accepted gaps, listed in SPEC §2.4: non-default `kdf` or `mode` (wrap, legacy, OPAQUE) visible at `login/start`; salts that change over time; usernames through the registration mailbox side channel; `server_secret` breach (row 4). Pending/locked accounts look normal (SPEC §10.2) |
| **Registration squatting / pre-hijacking** | Someone registers the victim's email with their own key; if the victim (or a link-prefetching mail scanner) activates it, the attacker's key guards the victim's account | §9.1 (D-028): pending records expire after 24 h; a later registration for the same email replaces a pending one; verification needs a POST from the landing page (scanners only GET); reset on a pending account activates it with the owner's new key |
| **Account lockout DoS** | Anyone who knows a username can make 50 failures and lock it. With backoff (1 s doubling, cap 15 min after 5 failures) that takes about 9 hours per account, but accounts can be attacked in parallel | Unlock by email only (§10.4). This trades availability for guessing resistance, and is a deliberate trade-off to document for users |
| **Mailbox compromise** | Reset (and probably unlock) goes through email, so mailbox control is account control | Out of scope for the protocol; second-factor hook (§10.5) |
| **Reset token leak** (logs, referrer, mail scanners) | Login-equivalent for up to 15 min | Stored only as SHA-256, single use, 15 min TTL (§9.4); never logged (§10.6); carried in the URL fragment and redeemed only by POST, so it reaches neither logs nor `Referer`, and pre-fetching scanners cannot consume it (§9.1, §9.4) |
| **Session theft** (XSS reading pages, malware, cookie leak) | Bearer token valid until expiry | HttpOnly, Secure, SameSite=Lax; DB stores SHA-256; 24 h / 2 h lifetimes; revocation API; other sessions revoked on change, all on reset (§9.3, §9.4, §10.5) |
| **CSRF** on state-changing endpoints, including **login CSRF** (victim's browser logged into the attacker's account) | `SameSite=Lax` alone is not enough: it is per *site*, so a sibling subdomain counts as same-site, and it does not stop a cross-site login post that *sets* a cookie | §10.5 (D-027): strict `Content-Type: application/json` (no HTML-form posts, preflight for cross-origin fetch), `Origin` allow-list on every POST, `__Host-` cookie prefix against subdomain cookie tossing. Change also needs a fresh proof |
| **Downgrade of records** | An attacker cannot force an old record version, because upgrades only move forward and need a proof of the old key | §9.5 |
| **Timing side channels** | Known vs. unknown users; secret-dependent client code | Dummy-key verification, timing smoke test in S07 (§10.2); constant-time secret operations (CLAUDE.md rule 4) |
| **Nonce reuse / bad RNG** in the client | A repeated `r` with two different challenges reveals `x` | Hedged nonce mixes transcript, witness and OS randomness (§8.2) |

---

## 7. Out of scope

Compromised user devices (keyloggers, malicious browser extensions other than ours). Malicious signed
updates of our own extension or native client. TLS PKI failures beyond row 1. Denial of service other
than lockout. Side channels on the server's hardware. The legacy bcrypt endpoint's single plaintext
password transmission (SPEC §9.6 accepts it, once per migrated account).

---

## 8. Notes for R0

Points this document found while explaining the table. They are not resolved here: R0 decides whether
SPEC changes.

1. **Row 1 overstates Mode 1/2.** A captured `login/start` + `login/finish` pair is an offline guessing
   oracle at Argon2id cost, the same as a DB record. *Resolved in R0f: SPEC §2.2 row 1b (D-031).*
2. **Row 5 depends on a client-side KDF floor.** Without one, a malicious server can serve weak `kdf`
   parameters and get a proof that is cheap to crack. *Resolved in R0f: SPEC §6 window + salt binding (D-022).*
3. **Wrap mode leaks that an account exists** through `mode` in `login/start` (protocol.md OQ-25), and the
   `login/start` response has no field for the bcrypt parameters wrap mode needs (OQ-15). *Resolved in R0f:
   accepted leak in SPEC §2.4 and §10.2; `bcrypt` field added (D-030).*
4. **`server_secret` breach enables enumeration** (row 4). This is worth stating in `docs/security.md`.
   *Resolved in R0f: listed in SPEC §2.4.*
5. The full list of protocol-level gaps is in [protocol.md §11](protocol.md#11-resolved-questions); all were resolved
   in R0f (D-030). User-facing limitations are collected in SPEC §2.4 (D-031).
