# Unsaid security guide

For people who log in with Unsaid and for operators who deploy it. It says what Unsaid protects, what it
does not, how to deploy it safely and how to rotate its secrets. The reasoning behind each claim is in
[`threat-model.md`](threat-model.md); the wire format is in [`protocol.md`](protocol.md). SPEC.md is
normative: where this guide and SPEC disagree, SPEC wins and the gap is a bug to report
([SECURITY.md](../SECURITY.md)). Section signs (§) below refer to SPEC.md.

> **Status:** pre-release (v0.1 in progress). Unsaid has had internal reviews (`docs/reviews/R0.md`…`R7.md`)
> and a symbolic ProVerif model of the Mode 1/2 login (`formal/`), but **no external audit**. Do not protect
> real accounts with it yet.

---

## 1. The three statements

SPEC §2.3 requires these three statements here, word for word. They are the most important part of this page.

> "In a plain web deployment, the server delivers the code that does the hashing. Unsaid then protects against passive leaks and honest-but-breached servers, not against a server that actively serves malicious code."

> "If you type your password into a fake site, that site has your password. Use a password manager (autofill is domain-bound) and a second factor."

> "Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash. Use Mode 3 for breach resistance."

---

## 2. What Unsaid protects and what it does not

Modes (§3): **Mode 1** is a Schnorr proof of knowledge of a key derived from the password with Argon2id in the
browser. **Mode 2** is Mode 1 plus the server hardening of §10 (uniform errors, unknown-user handling, rate
limits, lockout). **Mode 3** is OPAQUE (`opaque-ke`). The full per-attacker table is SPEC §2.2, repeated with
reasons in [`threat-model.md` §4](threat-model.md#4-what-each-mode-protects-spec-22).

**Unsaid protects against:**

| Threat | Mode 1/2 | Mode 3 |
|---|---|---|
| Password read from the network, a TLS-terminating proxy, a CDN or server logs | ✅ the password is never sent¹ | ✅ |
| Replay of a captured login | ✅ single-use 60 s challenge, bound to purpose, user, realm and origin binding | ✅ |
| A stolen database used to **log in** | ✅ the stored public key `X` is not login-equivalent | ✅ |
| A stolen database used to **guess passwords offline** | ⚠️ as costly as cracking an Argon2id hash per guess | ✅ impossible without the server's `ServerSetup` |
| A malicious server at login time, with honest client code | ✅ learns nothing about the password; weak KDF parameters are refused by the client (§6) | ✅ |
| Online guessing | ✅ backoff after 5 failures, lock at 50, per-IP buckets (§10.4) | ✅ |
| Learning which accounts exist | ✅ fake salts, dummy keys, identical responses and timing, with the gaps listed in §3 below | ✅ same |
| A proof relayed from a phishing origin (extension mode only) | ✅ the browser binds the origin into the proof | ❌ OPAQUE logins carry no origin binding (D-063) |

¹ Except the one-time lazy bcrypt migration (§9.6): an imported account's first login sends the password once,
over TLS, and only from a client created with `legacyLogin: true`.

**Unsaid does not protect against:**

- **A server that serves malicious client code** (plain web, and extension mode as built: the page still
  receives the typed password, D-078, D-079). Reproducible builds and SRI let others check the published code;
  they do not stop the origin from serving other code ([`reproducible-builds.md`](reproducible-builds.md)).
  WEBCAT would, for Firefox users with its extension on an enrolled domain; the integration is planned, not
  shipped ([`code-integrity.md`](code-integrity.md)).
- **Phishing** where the user types the password into the fake page.
- **Offline guessing from a captured login in Mode 1/2.** Anyone who records one `login/start` + `login/finish`
  pair can test guesses against it, exactly as against the database record. S32's ProVerif model confirms this:
  password secrecy (`weaksecret`) holds under TLS and fails on an open network and once `X` leaks (D-089,
  `formal/expected.txt`).
- **Stolen session cookies.** A session is a bearer token for up to 24 h (2 h idle).
- **A compromised device** (keylogger, malicious browser extension) or **a compromised mailbox** (password reset
  and unlock go through email).
- **Quantum attackers** ([`pq-roadmap.md`](pq-roadmap.md)).

---

## 3. Known limitations

SPEC §2.4 (D-031) requires this list here, word for word. It is written for users and operators alike.

- **Captured logins can be cracked offline (Modes 1/2).** Anyone who records a login (a TLS-terminating proxy, a log of request bodies) can test password guesses against it at the cost of one Argon2id per guess, exactly as with a stolen database record. Mode 3 does not have this problem.
- **The client must enforce KDF limits.** Protection against a malicious server serving weak parameters rests on the client's `kdf_floor`/`kdf_ceiling` checks and the realm/username-bound salt (§6). A modified client loses this.
- **Some account existence still leaks** (§10.2, §10.3): non-default `kdf` or `mode` (wrap, legacy, OPAQUE in mixed deployments) at `login/start`; salts that change after a password change; usernames through the registrant's own mailbox unless usernames are emails; and everything, if `server_secret` leaks.
- **A pending OPAQUE registration answers `/opaque/register/start` from the account's real OPRF key** (§11, R4 C1, D-066): its owner re-registers through that route. Someone holding a database dump with the pending `opaque_record` can therefore test password guesses through `register/start` (uncounted, per-IP limited) until the pending record is verified, replaced or expires (24 h). Once the account is active or locked the route answers from a per-name fake key.
- **An OPAQUE password change does not bind the new record to the proof** (§11, D-064 (3)): OPAQUE has no Schnorr `ACTION`, so the finalization authorizes "this session's change", not a specific new `upload`. Someone who can rewrite the request in flight (TLS broken) could swap in their own `upload`; the single-use challenge, the session and TLS carry that binding.
- **Wrap mode makes old bcrypt hashes login-equivalent** (§9.6). Any surviving copy of a wrapped account's old hash logs in directly. Use the lazy path unless old copies can be ruled out.
- **The lazy bcrypt migration sends the password once** (§9.6), over TLS, on each account's first login after import. A client with `legacyLogin` on trusts the server's mode answer: whoever answers `login/start` (a compromised server, an active TLS-terminating proxy) can make it send the password. Keep the option off (the default) outside a migration window; the extension (§13.3) never turns it on (D-057).
- **Policy proofs do not prove that the policy-compliant password is the one behind `X`** (§12.4). A modified client can lie.
- **`requireProof` checks registration only** (D-085): password change, reset and OPAQUE registration set passwords without a policy proof, so an account registered with a proof can change to a weak password at once. The upgrade out of wrap/legacy never enforces the policy (§9.6).
- **Lockout can be abused**: anyone who knows a username can, over about nine hours of backoff, lock the account; the owner unlocks it by password reset (§10.4).
- **Sessions are bearer tokens**: whoever steals the session cookie is logged in until it expires or is revoked. Unsaid protects the password, not the session.
- **Plain-web code delivery and phishing** (§2.3) and **quantum attackers** (§18) as stated above.

### Further limits of this release

Not in SPEC §2.4, but true of v0.1 as built:

- **Not every client file is hash-pinned.** `index.html` pins the entry script and stylesheet with SRI, and the
  entry script pins the `.wasm` (D-091). The Web Worker scripts and the policy prover's code (NoirJS, bb.js) are
  loaded by URL without a hash ([`reproducible-builds.md`](reproducible-builds.md#the-wasm-pinned-from-the-entry-script-s33b-d-091)).
  A deployment that leaves out the client's `wasm: { url, integrity }` option gets no `.wasm` pin at all.
- **A locked account's owner may get an unlock mail.** A correct proof for a `locked` Schnorr account still gets
  the uniform 401, but the server mails an unlock (reset) link to the account's address, at most 3 reset mails
  per address per hour (§10.2, D-093). OPAQUE accounts unlock by reset only.
- **Two Rust advisories are ignored by an owner ruling** (D-098): RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, used
  only for NIST-curve arithmetic that no Unsaid build instantiates) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3,
  an AVX-512 backend compiled only by nightly toolchains, never in a release or WASM build). `.cargo/audit.toml`
  names the condition that ends each ignore. `pnpm audit` is clean.
- **CI** first passed in full (all 11 jobs, including the reproducible double build) on `fa4da7f` (D-099). Check
  the status table in PLAN.md before relying on a "passes in CI" claim for a later commit.
- **The mobile performance target is unmeasured** on a real Android device; on an emulated slow CPU, bcrypt wrap
  at cost 12 takes 1.4–2.3 s ([`benchmarks.md`](benchmarks.md)).

---

## 4. Advice for users

- Use a **password manager**. Its autofill is bound to the real domain, so it will not fill a look-alike site.
- Turn on a **second factor** where the site offers one. Unsaid protects the password, not what happens after a
  phishing page has it.
- Use a **long, unique password** (15 characters or more). Unsaid makes stolen databases and logs much less useful,
  but in Modes 1/2 a weak password can still be guessed offline from either.
- If you get an **unlock mail you did not expect**, **someone knows your password**: the mail is sent only after
  your correct password was entered while the account was locked. Reset it now, and change it wherever you reused
  it. (The lock itself may come from someone else's failed guesses.)

---

## 5. Deployment checklist

Every item names the setting or tool it concerns. Server options are those of `unsaidRouter` (§15.2).

**Before the first user**

- [ ] **HTTPS only.** The session cookie is `__Host-unsaid_session` with `Secure` (§10.5); browsers allow it over
      plain HTTP only on `localhost`.
- [ ] **Pick `realm` once and never change it.** It is mixed into every Schnorr key derivation (§6) and every
      transcript (§8.1): changing it locks every Schnorr user out.
- [ ] **`expectedOrigin` and `allowedOrigins`** list exactly the HTTPS origins your pages run on. Every `POST`
      without one of them in `Origin` gets `403` (§10.5).
- [ ] **`serverSecret`**: 32 random bytes from a secret store (env var from a vault, a file readable only by the
      service, or a KMS), never in the user database or the repository (§7.2). **Every instance uses the same
      value**: instances with different secrets answer unknown users with different fake salts, which tells them
      apart from real ones.
- [ ] **`opaqueServerSetup`** (Mode 3 only): generate once with `generateOpaqueServerSetup()` from
      `@unsaid/server`, store it like `serverSecret`, and **back it up**. Every OPAQUE record depends on it: if
      it is lost or changed, every OPAQUE user must reset (§7 below).
- [ ] **Mode choice.** Prefer Mode 3 (client option `mode`) where breach resistance matters (statement 3, §1).
      Mixing modes shows which accounts are in the minority mode (§10.2).
- [ ] **Password policy.** Client and server `policy.minLength` 15, or 8 only where a second factor is enforced
      (§12.1); serve the blocklist `tree.bin`, `policy.json` and `policy.crs` from your own origin (D-086, D-092);
      server `policy.requireProof: true` to verify the proof at registration (registration only, §3 above).
- [ ] **Mail.** `mail.send` delivers verification, reset, unlock and "already registered" mail (all five kinds of
      SPEC §15.2), and both `mail.verifyUrl` and `mail.resetUrl` are on an allowed origin. Without working mail, nobody can verify, reset or unlock.
- [ ] **Second factor.** Wire `onPrimaryAuthSuccess` to your second factor if you have one (§10.5).
- [ ] **One `unsaidRouter` per user store.** Routers sharing a store accept whatever the most permissive of
      them accepts: an account registered without a proof on a router without `policy.requireProof` logs in on
      one that requires it, a router without `requireOriginBinding` accepts unbound proofs for every account in
      the store, and one with `legacy.enabled` accepts bcrypt logins for all of them. If you do mount several routers on one app (the attack lab does, on purpose, D-092), pass the
      router to `requireSession(router)` / `readSession(req, res, router)` / `UnsaidStrategy({ router })`: without
      it they throw (a `500`) rather than pick one.
- [ ] **Release builds only.** Build with `tools/release-build.sh` and check the result with
      `node tools/check-release-wasm.mjs`; never set `UNSAID_LAB_INSECURE_DEMO` or enable the `insecure-demo` /
      `deterministic-rng` features outside the attack lab (CLAUDE.md rule 7, [`demo.md` §6](demo.md#6-the-insecure-demo-build-in-a-deployment)).
- [ ] **Pin the client's `.wasm`.** Pass the client `wasm: { url, integrity }` with the build's sha384 SRI
      string, and load the entry script with SRI ([`reproducible-builds.md`](reproducible-builds.md)).
- [ ] **Content-Security-Policy** with at least `connect-src 'self'` and `worker-src 'self'`, so page code cannot
      post the password elsewhere ([`code-integrity.md` §4](code-integrity.md#4-compatibility-of-the-demo-with-webcats-rules)).
- [ ] **Run under a supervisor.** After a WASM trap the router answers `500` and exits the process (D-049).

**Logging and infrastructure**

- [ ] **Never log request bodies** at the proxy, CDN, load balancer, APM agent or web framework. In Modes 1/2 a
      logged login is an offline guessing oracle (§3 above, first item). The router's own events carry no secrets
      ([`logging.md`](logging.md)).
- [ ] **Per-IP limits behind a proxy.** The per-IP buckets (§10.4) key on the address Express reports. Behind a
      reverse proxy every visitor shares the proxy's address unless Express's `trust proxy` names your proxy
      hops (the demo does not set it, [`demo.md` §5](demo.md#5-public-deployment-build--start)).
- [ ] **MongoDB** reachable only by the service, with backups encrypted. Backups of the user database hold every
      record: in Modes 1/2 each one is an offline guessing target.

**Migrations (only if you import bcrypt hashes)**

- [ ] Prefer the **lazy path** (`legacy.enabled: true`, `legacy.dummyCost` = the imported cost) and turn it off
      once no `legacy-bcrypt` records remain (D-060). Clients use `legacyLogin: true` only during that window.
- [ ] Use **wrap** (`tools/migrate-bcrypt`) only if no copy of the old hashes survives anywhere, not in backups,
      replicas, exports or an earlier breach (§9.6). Set `wrap.maxAgeDays` (default 180).
- [ ] Run **`tools/force-reset`** periodically: it lists records still on an old `kdf` or mode and wrapped records
      past their period, and with `--apply` locks them and ends their sessions so their owners reset (D-090).

**Ongoing**

- [ ] Raise `kdf.default` as hardware gets faster; records below it upgrade at their next login (§9.5).
- [ ] Watch `rate_limited` and `invalid_credentials` events per `user_ref` for lockout abuse (§3 above).
- [ ] Subscribe to this repository's security advisories, and run `cargo audit` and `pnpm audit` on each update.

---

## 6. What is a secret, and where it lives

| Secret | Where | Stored as | If it leaks |
|---|---|---|---|
| Password | the user's head; client memory for seconds | never stored or sent (except the lazy migration, §9.6) | account takeover |
| `x`, `r`, KDF output | client memory, wiped after each proof (§8.2) | never stored | `x` is login-equivalent until the password changes |
| `server_secret` | secret store (§7.2) | never in the user database | account enumeration (§3 above) |
| OPAQUE `ServerSetup` | secret store (§7.2) | never in the user database | with the database: offline guessing against OPAQUE records and impersonation of the server |
| Session, reset, verification and upgrade tokens | browser cookie / mail link | SHA-256 only in the database | session: login until expiry or revocation; reset: login-equivalent for 15 min |

None of these is ever logged (§10.6, CLAUDE.md rule 3).

---

## 7. Rotating secrets

There is no periodic rotation schedule: rotate when a secret may have leaked or when someone who could read it
leaves. The router holds one value of each secret at a time.

### 7.1 `server_secret`

**What depends on it** (SPEC §10.2, §10.6, §11): unknown users' fake salts and dummy keys, the `user_ref` in
pre-auth log events, the key that seals in-flight OPAQUE login states, and the fake OPAQUE credentials that
`/opaque/register/start` answers for taken names. **No stored record depends on it**, so users do nothing.

**Procedure**

1. Generate a new value:
   `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`.
2. Put it in the secret store and restart **all instances together** with it (one value across instances, §5).
3. Destroy the old value.

**What to expect**

- OPAQUE logins and password changes in flight at the moment of the switch (at most 60 s, §10.7) fail with the
  uniform 401; users retry.
- `user_ref` values change: log events before and after the switch cannot be joined by `user_ref`. Record the
  time of the switch.
- Fake salts and fake OPAQUE credentials change. Someone who recorded `login/start` answers for a name before the
  switch can tell afterwards whether the name exists (a fake salt changes, a real one does not). That is the cost
  of rotating; after a leak it is still better than keeping a secret that lets anyone compute every fake salt.

### 7.2 OPAQUE `ServerSetup`

**What depends on it:** every `opaque-v1` record (the OPRF seed and the server's key pair, §11). It cannot be
rotated in place: with a new setup, no existing OPAQUE account can log in.

**If it may have leaked**, treat it as a breach of every OPAQUE account:

1. Run `tools/force-reset` selecting mode `opaque-v1` (dry run first, then `--apply`; flags in
   `tools/force-reset/README.md`). It locks every *active* OPAQUE record and ends its sessions (D-090); pending ones expire within 24 h, and any
   account can still reset.
2. Generate a new setup with `generateOpaqueServerSetup()`, store it, and restart all instances with it.
3. Tell OPAQUE users to reset their password (§9.4). The reset writes a new record under the new setup, in the
   mode the client is configured for. Tell them that anyone holding the old setup and the database could guess
   their old password offline, so a password reused elsewhere should be changed there too.

**If it is lost**, follow the same steps; there is nothing to recover.

### 7.3 Sessions and one-time tokens

Sessions, reset, verification and upgrade tokens have no key to rotate: the database holds only their SHA-256.
To cut off stolen sessions, use the revocation API (per session, or all sessions of a user, §10.5). A password
change revokes the user's other sessions and a reset revokes all of them (§9.3, §9.4). Reset and upgrade tokens
expire after 15 min.

### 7.4 The policy blocklist

`tree.bin`, `policy.json` and `policy.crs` are public, but pinned: the server checks `tree.bin` against the
committed blocklist root at startup, and the CRS by SHA-256 (D-086, D-092). Rebuilding the blocklist changes the
root; clients and server must switch to the new root together, or registrations with a proof fail.

---

## 8. NIST SP 800-63B-4 compliance mapping

SPEC §19's mapping, with how Unsaid meets each requirement and what the deployment must still do. It is a mapping
for self-assessment, not a certification.

| Requirement | How Unsaid meets it | SPEC | The deployment must |
|---|---|---|---|
| No composition rules | The client checks length and the blocklist only; the policy circuit has no character-class constraint | §12.1 | not add composition rules in its own forms |
| Length minimums (15 single-factor / 8 with MFA) | `policy.minLength` (client, and the proof's public `min_len` on the server), counted in Unicode code points | §12.1 | use 15, or 8 only where a second factor is enforced; turn on `requireProof` for a server-side check (registration only, §12.4) |
| Blocklist screening | Client check against the blocklist; ZK non-membership proof checked at registration with `requireProof`; optional HIBP range check | §12.2, §12.3 | serve `tree.bin` and set `requireProof`; accept that change, reset and OPAQUE registration are not proven (D-085) |
| ≥ 64-character maximum | Up to 256 bytes after OpaqueString normalization | §5, §12.1 | not cap length in its own forms |
| Rate limiting, ≤ 100 consecutive failures | Backoff after 5 failures, lock at 50, per-IP buckets, every proof verification counted | §10.4 | keep the defaults or stricter; set `trust proxy` correctly behind a proxy |
| No forced periodic rotation | No password expiry. Exception: wrapped bcrypt records must reset if not upgraded within `wrap.maxAgeDays` (a migration control, §9.6) | §12.1 | not add periodic expiry |
| Paste / password managers allowed | SPEC requires `autocomplete="new-password"` / `"current-password"` and paste | §12.1 | keep paste and autofill on in its own forms |
| Salted, memory-hard storage | Client-side Argon2id (`kdf_v1`: 19 456 KiB, t = 2, p = 1), salt bound to realm and username; Mode 3: OPAQUE with Argon2id key stretching | §6 / §11 | keep `kdf.default` at or above `kdf_v1`; prefer Mode 3 for breach resistance |

Because the server never sees the password, it cannot check length or the blocklist itself. Server-side
enforcement exists only through the policy proof, and the proof does not show that the checked password is the
one behind `X` (§12.4). A modified client can therefore register a password that breaks the policy.

---

## 9. Reporting a vulnerability

Privately, through GitHub's "Report a vulnerability" on this repository. Details: [SECURITY.md](../SECURITY.md).
