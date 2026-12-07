# DECISIONS.md — Unsaid

Format: one entry per decision. Never edit an accepted entry; supersede it with a new one.

```
## D-NNN — <title>
Date: YYYY-MM-DD · Session: SNN · Status: accepted | superseded by D-MMM
Context: <why a decision was needed>
Decision: <what we chose>
Alternatives: <what we didn't choose, and why>
Consequences: <what this forces or rules out>
```

---

## D-001 — Project scope: universal ZK password auth, not blockchain
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Wanted a substantial ZK project that solves an everyday problem.
Decision: Build a password authentication library where the password never leaves the device, with an attack lab demo.
Alternatives: Blockchain ZK projects (coprocessor, bridges); other everyday ZK apps (Aadhaar proofs, zkTLS income proofs).
Consequences: Success is judged by security correctness and honest documentation, not novelty of primitives.

## D-002 — Positioning next to passkeys
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Passkeys/WebAuthn beat any password scheme because there is no password to guess.
Decision: Present ZeroPass as the best password handling where passwords still exist; ship a second-factor hook.
Consequences: README and docs must not claim to replace passkeys.

## D-003 — Group and transcript: Ristretto255 + merlin
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Need a prime-order group without cofactor pitfalls and a Fiat–Shamir transcript with domain separation.
Decision: `curve25519-dalek` Ristretto255; `merlin` transcripts with the labels in SPEC §8.1; hedged nonces via merlin's witness RNG.
Alternatives: secp256k1/P-256 (cofactor-free but less ergonomic in Rust/WASM); hand-rolled SHA-512 Fiat–Shamir (easy to get wrong — Frozen Heart).
Consequences: Same crate family as opaque-ke's Ristretto suite; transcript changes require a protocol version bump.

## D-004 — Strong Fiat–Shamir rule
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Trail of Bits' Frozen Heart disclosures: weak Fiat–Shamir (missing public values) allows forged proofs.
Decision: Every public value of the statement and every prover message goes into the transcript before the challenge. One shared transcript builder for prover and verifier. One tamper test per field.
Consequences: Adding context later = new version.

## D-005 — KDF: Argon2id client-side, kdf_v1 = 19 MiB / t=2 / p=1, 64-byte output, wide reduction
Date: 2026-12-06 · Session: planning · Status: accepted (revisit after S12 benchmarks)
Context: KDF runs in browsers including low-end phones; mobile browsers can abort large WASM allocations.
Decision: OWASP baseline parameters, stored per record, upgradable via the upgrade flow. 64-byte output reduced with `from_bytes_mod_order_wide`. Runs in a Web Worker.
Alternatives: Higher memory (better against GPUs, breaks on low-end phones); scrypt/PBKDF2 (weaker).
Consequences: Mode 1/2 breach resistance ≈ Argon2id at these parameters; Mode 3 needed for real breach resistance.

## D-006 — Password normalization: RFC 8265 OpaqueString
Date: 2026-12-06 · Session: planning · Status: accepted
Context: The same password typed on different OSes/keyboards can produce different bytes → different key → unexplained login failures.
Decision: OpaqueString (non-ASCII spaces → U+0020, NFC, FreeformClass rules); usernames with UsernameCaseMapped. Max 256 bytes.
Consequences: bcrypt wrap mode must skip normalization (legacy hashes used raw bytes).

## D-007 — One WASM build for browser and Node
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Server SDK needs the same verification code as the client.
Decision: `zeropass-wasm` built with wasm-pack for `web` and `nodejs` targets; no napi-rs native addon in v1.
Alternatives: napi-rs (faster, but platform-specific binaries and a second build pipeline).
Consequences: Server verification runs in WASM in Node; fine for a ≤ 1 ms target. Revisit if benchmarks disagree.

## D-008 — OPAQUE via opaque-ke, no custom implementation
Date: 2026-12-06 · Session: planning · Status: accepted
Context: OPAQUE is complex; opaque-ke was audited (NCC Group, 2021) and tracks RFC 9807.
Decision: Wrap opaque-ke 4.x. `ServerSetup` stored as a server secret, never in the user DB. Exact ciphersuite types recorded in S19.
Alternatives: Writing OPAQUE ourselves (no); @serenity-kit/opaque directly in JS (possible, but we want one Rust API — revisit in S20 if wrapping is painful).

## D-009 — Password policy follows NIST SP 800-63B-4 (final July 2025)
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Earlier idea of proving "contains a digit and symbol" conflicts with NIST, which forbids composition rules.
Decision: Policy = length (15 single-factor / 8 with MFA) + mandatory blocklist + ≥ 64-char maximum; no composition rules, no forced rotation.
Consequences: ZK policy proofs cover length + blocklist non-membership only.

## D-010 — Blocklist source and hashing
Date: 2026-12-06 · Session: planning · Status: accepted (license confirmed in S29)
Context: HIBP distributes only SHA-1/NTLM hashes, so its list cannot be rehashed into a circuit-friendly hash.
Decision: Circuit blocklist built from a permissively licensed plaintext common-password list, normalized, hashed with Poseidon2, sorted Merkle tree. HIBP range API (k-anonymity + Add-Padding) used separately as a client-side fallback.
Consequences: Circuit blocklist is smaller than HIBP; HIBP check is not server-verifiable.

## D-011 — Policy proofs are not linked to the login key
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Proving Argon2id inside a circuit is impractical.
Decision: Policy proofs show the client knows *a* compliant password, bound to the registration payload via `reg_binding`; they do not prove it is the password behind `X`. Documented as a limitation and a research item.
Consequences: Policy proofs give auditability against honest-client bugs, not protection against modified clients.

## D-012 — Enumeration-safe registration via email verification
Date: 2026-12-06 · Session: planning · Status: accepted
Context: "Username taken" responses reveal which accounts exist.
Decision: Registration always returns `202 check_email`; ownership decided by email link. Demo uses Mailpit.
Alternatives: Plain "taken" errors (simpler, leaks existence).
Consequences: Apps need an email sender; documented in setup.

## D-013 — Sessions: random token, hashed at rest, HttpOnly cookie
Date: 2026-12-06 · Session: planning · Status: accepted
Decision: 32-byte random token, SHA-256 in DB, `HttpOnly; Secure; SameSite=Lax`, 24 h absolute / 2 h idle defaults, revocation APIs.
Alternatives: JWTs (hard to revoke).

## D-014 — Plain-web limits are documented, not hidden
Date: 2026-12-06 · Session: planning · Status: accepted
Context: In plain web deployments the server serves the hashing code, and phishing pages receive typed passwords.
Decision: Threat model states both plainly; mitigations shipped as reproducible builds + SRI, WEBCAT evaluation, and an MV3 extension mode that binds the browser-provided origin into the transcript (`client-binding`).
Consequences: `client-binding` is part of the v1 transcript from day one (value `web-unbound` in plain web).

## D-015 — Demo stack: React + Express + MongoDB
Date: 2026-12-06 · Session: planning · Status: accepted
Context: Familiar stack, fast to build, matches the Express-first server package.
Consequences: Mongo adapters are the first storage backend; others via the store traits.

## D-016 — Post-quantum deferred, crypto agility built in
Date: 2026-12-06 · Session: planning · Status: accepted
Context: A quantum attacker could recover `x` from stored `X`; no efficient PQ OPRF exists yet; hybrid PQ aPAKE drafts (draft-vos-cfrg-pqpake) are still evolving.
Decision: No PQ mode in v1. Record versions + upgrade flow make a later hybrid mode possible. `docs/pq-roadmap.md` in S33.

## D-017 — Toolchain pins and scaffold lint baseline
Date: 2026-12-07 · Session: S00 · Status: accepted
Context: S00 needs reproducible local/CI toolchains and a baseline for the "doc comments on every public item" convention.
Decision: Rust pinned to `1.99.0` (edition 2024, resolver 3) via `rust-toolchain.toml`, with rustfmt, clippy and the `wasm32-unknown-unknown` target. pnpm pinned to `10.32.0` via `packageManager` (corepack). TypeScript 7 and vitest 5 as per-package dev deps; strict base config adds `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`. `core`, `server` and `opaque` crates carry `#![forbid(unsafe_code)]`; all crates carry `#![deny(missing_docs)]`. `zeropass-wasm` does not forbid unsafe, because wasm-bindgen's generated code needs it. CI additionally runs `pnpm -r typecheck` and `pnpm audit` (SPEC §16 asks for an npm audit). `Cargo.lock` and `pnpm-lock.yaml` are committed, and CI uses `--locked` / `--frozen-lockfile`.
Alternatives: Floating `stable` channel (builds would not be reproducible, which S25 needs); npm workspaces (the plan already names pnpm).
Consequences: Toolchain bumps are explicit commits. No dependency crates were added in S00.

## D-018 — Project renamed ZeroPass → Unsaid
Date: 2026-12-07 · Session: S00a · Status: accepted
Context: The `zeropass` crate on crates.io and the `@zeropass` org on npm are already taken, so `@zeropass/client` could never be published. `unsaid` was free on npm (package and scope) and crates.io when checked on 2026-12-07. The name says what the protocol does: the password is proven, never said.
Decision: The project is now **Unsaid**. Crates are `unsaid-{core,server,opaque,wasm}`; npm packages are `@unsaid/{client,server,react}`. The protocol constants change while staying at **v1**: transcript label `b"unsaid/v1/schnorr"` (SPEC §8.1) and HMAC labels `"unsaid/fake-salt/"` and `"unsaid/fake-key/"` (SPEC §10). No version bump, because v1 has never been implemented: no code computes a transcript, and no records, vectors or deployments exist. The transcript freezes when it is first implemented (S05). From then on, CLAUDE.md rule 1 applies in full. API/config names follow the new name: base path `/unsaid`, cookie `unsaid_session`, env `UNSAID_*`, `createUnsaidClient()`, `unsaidRouter()`, `useUnsaid()`, `passport-unsaid`. Accepted entries D-001…D-017 are not edited; wherever they say "ZeroPass" or `zeropass-*`, read "Unsaid" or `unsaid-*`.
Alternatives: Tacitkey (also free everywhere, including the GitHub org, but less memorable); bumping to v2 (a "v2" with no v1 would only confuse readers); keeping the old labels (the old name would stay in the protocol forever).
Consequences: The owner must create the `@unsaid` npm org and the GitHub repo by hand before publishing. A GitHub user `unsaid` exists, so the repo lives under the owner's account, not an `unsaid` org.

## D-019 — Protocol doc records SPEC gaps as open questions instead of filling them
Date: 2026-12-07 · Session: S01 · Status: accepted
Context: Writing `docs/protocol.md` byte by byte showed that SPEC §7–§10 leaves several wire details unstated. Examples: success bodies for change/reset/upgrade, the `expires_at` format, the shape of `password/change/start`, the email-verification and legacy-bcrypt endpoints, rate-limit responses, and the bcrypt parameters that wrap-mode `login/start` must return. CLAUDE.md says "don't guess", and R0 exists to review the spec.
Decision: `docs/protocol.md` describes only what SPEC states and marks every gap as **OQ-1…OQ-25** (table in protocol.md §11). Example JSON for unspecified shapes is labelled illustrative. The few readings that SPEC forces, not chooses, are written out and also listed as OQs to confirm: the hedged-nonce clone point, the conventional `challenge_scalar`, and normalized-username input to the fake salt. `docs/threat-model.md` §8 lists four threat-model findings for R0: transcripts give an offline-guessing oracle in Mode 1/2 (row 1), row 5 needs a client-side KDF floor, wrap mode reveals that an account exists, and a `server_secret` breach enables enumeration. SPEC.md is unchanged.
Alternatives: Resolve the gaps in S01 (would set wire formats without review; CLAUDE.md rule 1); stop S01 until SPEC is complete (R0 is the planned place to resolve them).
Consequences: R0 must rule on each OQ. Any resolution touching the transcript or wire formats gets its own DECISIONS entry. Implementation cards that depend on an OQ (S05: OQ-3/5; S07: OQ-6/14/16/23; S13: OQ-7; S14–S16: OQ-8/9/17/20–22; S17–S18: OQ-11/15/24/25) must not start until R0 resolves it.

## D-020 — Transcript field `action` binds change/upgrade proofs to the new record
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 C1. Change-password and upgrade proofs authorized "replace `X`" but did not commit to the replacement. Anyone able to alter the request in flight (TLS-terminating proxy, injected script, buggy middleware) could keep the proof and substitute their own `new.public_key`, turning session-level access into a permanent credential takeover.
Decision: SPEC §8.1 gains `append_message(b"action", ACTION)` after `nonce` and before `commitment`. `ACTION` is empty for `login` and the 61-byte `NEW_RECORD` (`0x01 ‖ salt ‖ u32_le m_kib ‖ u32_le t ‖ u32_le p ‖ public_key`) for `change-password` and `upgrade`. The hedged-nonce clone point is after `action`. Raw bytes, not a hash: Merlin frames them, and no new primitive is used. The label stays `unsaid/v1/schnorr`: v1 is still a draft until S05 implements it (D-018).
Alternatives: SHA-512 of a canonical JSON `new` (needs a JSON canonicalization and an extra hash); binding only `new.public_key` (salt/kdf could then be swapped to break the account); bumping to v2 (rejected for the same reason as in D-018).
Consequences: S05 adds `action` to `ProofContext` and a tamper test for a substituted `new` payload. Token-authorized upgrades (lazy bcrypt path) carry no proof and are not covered by this field.

## D-021 — Client binding is checked against a server-side accept set
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 C2. protocol.md had the verifier use "the `client_binding` from the request". A phisher could relay an extension-made proof bound to its own origin together with that binding, and it would verify. SPEC §13.3 only rejected `web-unbound` when `require_origin_binding` was set.
Decision: The verifier accepts `client_binding` only if it equals `origin:` ‖ `expected_origin`, or is absent/`web-unbound` while `require_origin_binding = false`. Anything else is the uniform 401 before the transcript is built. The origin is the HTML ASCII serialization (`scheme://host[:port]`, lowercase host, default port omitted, no trailing slash). The rule covers login, change-password and upgrade proofs.
Alternatives: Always require origin binding (breaks plain web); compare origins after verification (same result, but leaves a code path that trusts the request).
Consequences: S05/S07 test that a valid proof bound to another origin is rejected. S27 must obtain the origin from the browser in exactly this serialization.

## D-022 — KDF parameter window and realm/username-bound salt input
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 C3. SPEC §6 had no client-side floor or ceiling, and `login/start` lets the server pick the salt. A malicious or briefly compromised server could serve weak `kdf` (cheap offline oracle), one salt for every user (one dictionary pass cracks everyone who logs in), or huge parameters (client DoS). SPEC §2.2 row 5's ✅ did not hold.
Decision: (1) Argon2id salt input `salt_in = "unsaid/v1/salt" ‖ u32_le(len REALM) ‖ REALM ‖ u32_le(len USERNAME_NORM) ‖ USERNAME_NORM ‖ salt16`. (2) Client and server enforce `kdf_floor` (`m_kib ≥ 19456, t ≥ 2, p ≥ 1`, i.e. kdf_v1) and `kdf_ceiling` (`m_kib ≤ 262144, t ≤ 10, p ≤ 4`), `alg = argon2id`; wrap mode also bounds `bcrypt.cost` to 4…16. The floor stays at the oldest still-accepted parameters when the default rises. Supersedes nothing; refines D-005.
Alternatives: Floor only (leaves the shared-salt amortization); bind only the username (SRP-style; leaves cross-site salt reuse for the same username); hash the salt input with SHA-512 first (unnecessary: Argon2 accepts long salts).
Consequences: `REALM` becomes a permanent deployment identifier; changing it, or renaming a user, invalidates Schnorr records (v1 has no rename flow). S04's `derive_keypair` takes realm and username. `tools/migrate-bcrypt` needs the realm and each username. Test vectors (S06) include `salt_in`.

## D-023 — Dummy key via the Ristretto one-way map; unknown users always fail
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I2. SPEC §10.2 defined `X_dummy = wide_reduce(HMAC-SHA512(server_secret, …)) · G`. Its discrete log is the HMAC output, so anyone holding `server_secret` could build a *valid* proof for any unknown username, and protocol.md wrongly claimed nobody knows it.
Decision: `X_dummy = RistrettoPoint::from_uniform_bytes(HMAC-SHA512(server_secret, "unsaid/fake-key/" ‖ username_norm))` (RFC 9496 one-way map, part of the Ristretto255 group already pinned in §4, so not a new primitive). Independently, the verifier's result is `equation_ok & is_real_record`, combined with `subtle`, so the unknown-user path fails even if the equation holds.
Alternatives: Keep the scalar derivation and rely only on the forced failure (one safeguard instead of two); skip verification for unknown users (timing leak).
Consequences: S07 tests that a forged proof against `X_dummy` (computed with knowledge of `server_secret` in the old scheme) and a correct-equation unknown-user request both return 401. HMAC-SHA512 is listed in SPEC §4 (R0 M1).

## D-024 — Lazy bcrypt path: `legacy-bcrypt` mode, `/legacy/login`, upgrade token
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I5. SPEC §9.6's lazy path said "§9.5 flow", but §9.5 authorizes the swap with a proof of the old Schnorr key, which a legacy record does not have. §3/§7 also had no way to represent a not-yet-migrated record.
Decision: New record mode `legacy-bcrypt` with field `legacy_hash`. `login/start` returns `mode = "legacy-bcrypt"` for such records (accepted enumeration leak, documented). `POST /legacy/login {username, password}` checks bcrypt (dummy comparison for unknown/non-legacy users), creates a session, and returns an `upgrade` offer with a 32-byte `upgrade_token` (SHA-256 stored, bound to `user_id`, single use, 5 min). `POST /upgrade` accepts either a proof or an `upgrade_token` (exactly one); the token path swaps to `schnorr-v1` and deletes `legacy_hash` atomically.
Alternatives: Let the legacy endpoint accept `new` directly in the same request (couples password check and record swap; no client-side retry); hide the legacy mode by always trying `/legacy/login` first (sends passwords of migrated users over the wire, defeating Goal 1).
Consequences: S17 implements this. Token-authorized upgrades are not covered by the transcript `action` field (D-020); the token's binding to `user_id` and the session protects them instead. Mixed legacy/Schnorr populations reveal which accounts are unmigrated until migration finishes.

## D-025 — Email is required in v1
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I6. `email` was optional, but verification (§9.1), "taken" notices and unlock (§10.4, "only through the email flow") all need it. Anyone could lock a no-email account with ~50 failures and it could never be unlocked: a permanent DoS on any known username.
Decision: `email` is required at registration and stored normalized (trimmed, lowercased). Unlock = password reset (§9.4). Consistent with D-012 (ownership decided by email link).
Alternatives: A no-email profile with time-limited locks and no reset (two behaviours to test and document; weaker recovery story).
Consequences: Deployments without an email channel cannot use Unsaid v1 as-is. S13 rejects registrations without `email` with `400 invalid_request`.

## D-026 — Rate limiting: all proofs count, atomic enforcement at finish, mail limits, 429
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I7 and OQ-14. Change/upgrade proofs did not count toward lockout (a stolen session gave unlimited online guesses), backoff could be raced with parallel pre-fetched challenges, `reset/request` and owner notices allowed mail bombing, and the response for a tripped limit was unspecified.
Decision: Every proof verification (login, change, upgrade, legacy login) counts per normalized username. The verifying endpoint atomically increments and reads the backoff state before verifying; start endpoints keep issuing challenges. Per-IP buckets cover register, login/start, reset/request and legacy/login. Per-recipient mail caps: 3 reset mails and 3 registration notices per hour (excess requests still `202`, nothing sent). Tripped limits answer `429 {"error":"rate_limited"}` + `Retry-After`, identical for known and unknown usernames.
Alternatives: Refuse challenges at start during backoff (a second observable signal, and racing still possible at finish); count only login failures (leaves the session-thief gap).
Consequences: S08 implements atomic increment-then-verify and the tests for parallel finishes. Mail caps need a per-recipient counter store (S13/S15).

## D-027 — CSRF: strict JSON content type, Origin allow-list, `__Host-` session cookie
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I10. The threat model relied on `SameSite=Lax` alone. SameSite is per site (a sibling subdomain is same-site) and does not stop login CSRF, where a cross-site post *sets* the attacker's session in the victim's browser. Subdomains could also toss/fixate `unsaid_session`.
Decision: Every POST requires `Content-Type: application/json` (else `400 invalid_request`) and an `Origin` header in `allowed_origins` (default `expected_origin`; else `403 {"error":"forbidden_origin"}`). The session cookie is renamed `__Host-unsaid_session` (Secure, Path=/, no Domain). Refines D-013 and the cookie name in D-018.
Alternatives: Synchronizer CSRF tokens (more state and client plumbing for the same protection on a JSON API); `SameSite=Strict` (breaks top-level navigations from links into the app, and still per-site).
Consequences: Server config gains `allowedOrigins`. Non-browser clients must send an allowed `Origin`. S11 tests form posts, foreign origins and missing origins.

## D-028 — Pending registrations expire and yield to the mailbox owner; verification by POST
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I11 and OQ-7. Pending records had no TTL (anyone could squat a username or email indefinitely), and the verification link was unspecified. An attacker could register the victim's email with their own key; if the victim, or a mail scanner pre-fetching links, opened the link, the account would activate with the attacker's key (pre-hijacking).
Decision: Verification token = 32 random bytes, SHA-256 stored, 24 h, single use, delivered in the URL fragment and redeemed by `POST /verify {token}` from a landing page (GET never changes state). Pending records expire after 24 h. A registration for an email held only by a pending record replaces it. Reset on a pending account activates it. Reset links also carry the token in the fragment.
Alternatives: GET link that activates directly (scanner pre-fetch activates attacker registrations); first pending registration wins (squatting).
Consequences: S13 implements `/verify`, the TTL and the replace rule; S15 implements reset-activates-pending. The demo app needs `/verify` and `/reset` landing pages.

## D-029 — One pre-auth log identifier for known and unknown users
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 I12. SPEC §10.6 logged `user_id` for known users and an HMAC for unknown ones, so a log reader (attacker A1) could tell which usernames exist.
Decision: Every pre-auth event logs `HMAC-SHA256(server_secret, "unsaid/log-user/" ‖ username_norm)` (or of the email for reset requests), regardless of existence. `user_id` appears only after successful authentication.
Alternatives: Log `user_id` and a dummy random id for unknown users (distinguishable over time, since real ids repeat); log plaintext usernames (enumeration and PII in logs).
Consequences: Operators correlating pre-auth events with accounts compute the HMAC themselves. The label is fixed for v1.

## D-030 — R0 rulings on protocol.md OQ-1…OQ-25 (wire details)
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: D-019 left 25 open questions in protocol.md for R0. R0 recommended a ruling for each; the owner accepted the recommendations.
Decision: Written into SPEC as normative text, mainly the new SPEC §8.5 "Encodings and response conventions": RFC 3339 UTC timestamps; base64url cookie value; `challenge_scalar` = wide reduction of 64 challenge bytes; realm from client config only; explicit purpose check; `change/start` takes `{}` and returns the login-start shape; success bodies `200 {"status":"ok"}` and `202 {"status":"check_email"}`; `400 invalid_request` for malformed requests and invalid `new` payloads (validated before consuming a challenge or token; 64 KiB body cap, 256 KiB with a policy proof); `409 conflict` for a lost compare-and-swap; `200 {"status":"second_factor_required"}` without a cookie; `/upgrade` requires the session; upgrade offers carry `mode` and `expires_at`; swaps set `mode = schnorr-v1` and the current `record_version`; pending/locked accounts look normal at start and always fail at finish (a correct proof on a locked account triggers a reset email); reset tokens are consumed only on success, and reset unlocks/activates without logging in; fake salt and dummy key take the normalized username; wrap mode stores the raw 23-byte bcrypt digest input, `bcrypt.variant` and raw salt bytes, and `login/start` returns `bcrypt` for wrap records. OQ-7, OQ-11, OQ-14 and OQ-19 are covered by D-028, D-024, D-026 and D-021. Q6 is resolved.
Alternatives: Per-OQ alternatives are in docs/reviews/R0.md. Unix-second timestamps were the main rejected option (less readable in logs and demos).
Consequences: The cards D-019 blocked (S05, S07, S13–S18) may start. protocol.md §11 becomes an index of resolutions.

## D-031 — R0 documentation-honesty pass on SPEC §2 and the docs
Date: 2026-12-07 · Session: R0f · Status: accepted
Context: R0 found that SPEC §2 understated or omitted several limitations (I1, I3, I4, I8, I9) and listed minor inconsistencies (M1–M16). Goal 6 (§1.1) requires every limit to be documented honestly.
Decision: (1) SPEC §2.2 row 1 is split: password disclosure (✅/✅) and offline guessing from captured logins (⚠️ Mode 1/2, ✅ Mode 3) (I1). (2) New SPEC §2.4 "Known limitations", which S33's `docs/security.md` must reproduce alongside the §2.3 statements (I9); it lists the transcript oracle, the remaining enumeration channels (I3, I4), the wrap-mode hash-copy caveat (I8), the lazy path's one-time password transmission (an explicit exception to Goal 1), the policy-proof limit, lockout DoS and bearer sessions. (3) Registration and reset do equal work on every path, mail is sent asynchronously, and the S07 timing test covers E1/E7 (I4). (4) Wrap records expire after a configurable period and instant wrapping is recommended only when no old hash copies can exist (I8). (5) Text-level minor fixes from R0 (M1–M3, M5–M15) are applied in SPEC and the docs; M16 (Mermaid render) is a check, not a decision.
Alternatives: Keep limitations only in threat-model.md (not where users read them; SPEC §2 is the source S33 copies).
Consequences: S33 copies §2.3 and §2.4 verbatim into `docs/security.md`. Several hardening items become explicit requirements for S07, S13, S15, S16 and S18.

## D-032 — Non-cryptographic dependencies of `unsaid-core`
Date: 2026-12-07 · Session: S02 · Status: accepted
Context: S02 needs base64url, serde and an error derive. CLAUDE.md rule 2 asks for a record of every new crate. The crypto crates (`curve25519-dalek` 4.1, `subtle` 2.6, `zeroize` 1.8) are already pinned by SPEC §4.
Decision: Add `base64` 0.22 (its `URL_SAFE_NO_PAD` engine is strict: it rejects padding, non-alphabet bytes and non-zero trailing bits), `serde` 1 with `derive`, `thiserror` 2, and `serde_json` 1 as a dev-dependency only. No new primitives. `unsaid-core` builds for `wasm32-unknown-unknown`.
Alternatives: A hand-written base64url codec (more code to get right, no gain); `data-encoding` (equivalent, less common).
Consequences: Later crates reuse `unsaid_core::encoding`. They do not call `base64` directly, so there is one strict decoder.

## D-033 — S02 type design: where §8.5 types live, how the KDF window is enforced, strictness details
Date: 2026-12-07 · Session: S02 · Status: accepted
Context: The S02 card lists the wire newtypes. The session prompt also asked the types to cover SPEC §8.5 (encodings) and the §6 parameter window (D-022). Several details were left open.
Decision: (1) `Timestamp` (strict RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`: uppercase `T`/`Z`, no fractions or offsets, no leap second, years 1970–9999) and `SessionToken` (32 bytes, 43-character cookie value, zeroized, redacted `Debug`, constant-time equality, no serde) live in `unsaid-core`, so client, server and WASM share one codec. (2) `KdfWindow` has a built-in floor (`KdfWindow::FLOOR` = `kdf_v1`) and a configurable ceiling (`with_ceiling`, which refuses a ceiling below the floor; default 262144/10/4). Deserializing `KdfParams` checks only the shape (a JSON object; unknown, missing or duplicate fields are errors; the integers must be `u32`; `alg` must be `"argon2id"`). Every receiver must then call `KdfWindow::check`. (3) `Response` (`s`) is public on the wire, but CLAUDE.md rule 3 lists it, so it is zeroized on drop, has a redacted `Debug`, and is compared only with `ct_eq`. `SecretKey` has no serde, no `Clone` and no byte accessor. (4) Fixed-size decoders check the string length before decoding and decode without allocating. Secrets decode in place. (5) `Error` variants carry no data. The crate denies `unwrap`/`expect`/`panic`/indexing outside tests.
Alternatives: Put `Timestamp`/`SessionToken` in `unsaid-server` (the WASM client would then need its own timestamp parser for `expires_at`); check the window during deserialization (the ceiling is per-deployment config, which serde cannot see); a typestate "checked params" type (left to S04 if the KDF API wants it); unix-second timestamps (rejected in D-030).
Consequences: S04 must call `KdfWindow::check` before running Argon2id and will add the `kdf_out → SecretKey` step. S05 will need crate-internal access to `SecretKey`'s scalar. Wrap mode's `4 ≤ bcrypt.cost ≤ 16` check (§6) is not in S02; it belongs with the wrap record types (S18).

---

## D-034 — S03 normalization: `precis-profiles` adopted (resolves Q1); API and limits
Date: 2026-12-07 · Session: S03 · Status: accepted; (2) amended by D-039
Context: SPEC §5 asks for RFC 8265 OpaqueString, using `precis-profiles` "if it fits", otherwise a `unicode-normalization` subset. Q1 asked whether the crate covers OpaqueString fully and builds for WASM. SPEC §7.1 asks for UsernameCaseMapped. CLAUDE.md rule 2 asks for a record of every new crate.
Decision: (1) Q1: yes. `precis-profiles` 0.2.0 (Unicode 17.0 tables) implements OpaqueString (RFC 8265 §4.2) and UsernameCaseMapped (§3.3) in full: FreeformClass/IdentifierClass checks, width, space and case mapping, NFC, and the bidi rule. `unsaid-core` builds for `wasm32-unknown-unknown` with it. Its runtime dependencies are `unicode-normalization` and `tinyvec`. `regex` and `precis-tools` are build-time only, and the `networking` feature stays off. Add `precis-profiles` and `precis-core` pinned at `=0.2.0`, so a Unicode table change is always a deliberate upgrade. No fallback, and no new primitives. (2) API: `normalize_password(&str) -> Result<NormalizedPassword, Error>`. `NormalizedPassword` wraps `Zeroizing<Vec<u8>>` (the SPEC §5 `pw_bytes`). It has no `Clone` and no serde, its `Debug` is redacted, and `as_bytes()` is the only accessor. `normalize_username(&str) -> Result<String, Error>` implements UsernameCaseMapped. (3) Limits: inputs over 1024 bytes (`MAX_INPUT_LEN` = 4 × 256) are rejected before any Unicode work. Normalization shrinks a string by at most 3× (U+3000 → U+0020; U+03B9 U+0308 U+0301 → U+0390, checked over every code point), so the cap never rejects an input that would normalize to ≤ 256 bytes. The 256-byte limit after normalization (`MAX_NORMALIZED_LEN`) applies to usernames as well as passwords. (4) After enforcement, the string class is checked again on the output (RFC 8264 §7 puts the class check last; the crate checks it first). Usernames must also come back unchanged from a second preparation. (5) PRECIS errors carry the offending code point and its position. They are mapped to four data-free variants: `EmptyString`, `DisallowedCodePoint`, `InvalidString` and `TooLong`.
Alternatives: A hand-written subset over `unicode-normalization` (more code; it would miss the unassigned-code-point, OldHangulJamo and bidi rules); the `stringprep` crate (SASLprep, which RFC 8265 obsoletes); an unpinned `0.2` requirement (a patch release could change the Unicode tables on one side only).
Consequences: (a) Conjoining Hangul jamo (U+1100–U+11FF) are rejected, as RFC 8264 §9.10 requires (OldHangulJamo). Hangul in NFD form, for example pasted from a macOS filename, fails with `DisallowedCodePoint` and is not composed, so the client UI needs a clear message for it. (b) When mapping or NFC changes the input, the crate allocates intermediate `String`s that are freed without zeroizing. Only the final buffer is zeroized. JS strings cannot be zeroized either, so this is the same limitation, documented rather than fixed. Normalization branches on password content, but it runs only on the client. (c) Byte identity: the PRECIS tables are pinned, but case mapping uses Rust std `char::to_lowercase`, whose tables follow the rustc version. The WASM client and the native server must be built with the same toolchain, or a code point newer than the older std's Unicode version could lowercase differently. Follow-up: pin the toolchain (S09/R1). **Resolved in R1f (M2):** `rust-toolchain.toml` pins 1.99.0, and the unit test `std_and_precis_unicode_versions_match` fails if `char::UNICODE_VERSION` and `precis_profiles::UNICODE_VERSION` drift apart (both 17.0.0 today). (d) The `"email"` username profile and the `username_profile` setting (SPEC §7.1, M9) are not in S03. SPEC does not say whether "lowercase" means ASCII or full Unicode, nor what "trim" removes. Resolve that in the card that adds the setting.

---

## D-035 — S04 KDF: `derive_keypair` signature, Argon2 memory wiping, `KdfFailed`, Criterion
Date: 2026-12-07 · Session: S04 · Status: accepted; (1) and (2) amended by D-039
Context: SPEC §15.3 gives `derive_keypair(pw: &[u8], realm, username_norm, salt: &[u8; 16], kdf)`. That signature predates D-033 (every receiver must call `KdfWindow::check`, and the ceiling is per-deployment config) and D-034 (`NormalizedPassword`). The card also asks for zeroized intermediates and a Criterion bench. The `argon2` crate is already pinned in SPEC §4, so it needs no new-crate entry. Criterion is a new dev-dependency.
Decision: (1) Signature: `derive_keypair(pw: &NormalizedPassword, realm: &[u8], username_norm: &[u8], salt: &Salt, kdf: &KdfParams, window: &KdfWindow) -> Result<(SecretKey, PublicKey), Error>`. It calls `window.check(kdf)` first, so no caller can skip the window, and the deployment's configured ceiling applies. `NormalizedPassword` and `Salt` make un-normalized bytes and wrong-length salts compile errors. SPEC §15.3 is updated to match. (2) `kdf_salt_input(realm, username_norm, salt)` is public (for S06 test vectors). It rejects an empty realm or username (`EmptyString`), a username over 256 bytes, and a realm whose length does not fit a `u32` (`TooLong`). (3) Argon2id version 0x13, output 64 bytes. `argon2 = "0.6"` with `default-features = false, features = ["alloc", "zeroize"]` (no `password-hash`/`getrandom`). In 0.6.0, `hash_password_into` frees its block memory **without** wiping it (`Blocks::drop` only deallocates). So `derive_keypair` allocates the blocks itself in a `Zeroizing<Vec<Block>>`, fallibly (`try_reserve_exact`: an allocation failure returns an error instead of aborting, which matters on WASM), and calls `hash_password_into_with_memory`. A test checks that the output equals the crate's own `hash_password_into`. `kdf_out` is `Zeroizing<[u8; 64]>`, and the local copy of `x` is zeroized after it moves into `SecretKey`. (4) New `Error::KdfFailed` covers an Argon2 error (for example, out of memory) and `x = 0` (SPEC §6: "treat as KDF failure"). (5) `kdf_v1()` is a `const fn` returning `KdfParams::V1`, and `KdfParams::default()` is `kdf_v1()`. "Versioned" means `alg` plus one function per default (`kdf_v2`, … later), never an in-place change. Per-record parameters still travel in the record. (6) `criterion = "0.8"` (dev-dependency only, `default-features = false`, `cargo_bench_support`: no rayon/plotters) with `benches/kdf.rs`. Reference result: about 34 ms per `kdf_v1` derivation (native x86_64, release build, author's machine). Device numbers stay with S12/Q2.
Alternatives: Keep the SPEC signature and check `KdfWindow::DEFAULT` inside (ignores a configured ceiling); `pw: &[u8]` (accepts un-normalized bytes; wrap mode can add a raw-bytes entry point in S18 if §9.6 needs one); a typestate `CheckedKdfParams` (one more type for the same guarantee); trust `hash_password_into` (leaves 19 MiB of password-dependent memory unwiped on the heap); reuse `ZeroScalar` for the zero case (SPEC calls it a KDF failure).
Consequences: S05/S09/S10 call `derive_keypair` with the client's `KdfWindow`. S06 vectors can include `salt_in` via `kdf_salt_input`. If `argon2` starts wiping its own memory, the custom allocation can go, but the equality test must stay. A later `argon2` upgrade must keep `Block: Zeroize` and `hash_password_into_with_memory`. Follow-up: SPEC §15.3's `normalize_password` line still shows the pre-D-034 return type.

---

## D-036 — S05 transcript + Schnorr: `ProofContext` shape, deps, nonce and verify details; v1 transcript frozen
Date: 2026-12-07 · Session: S05 · Status: accepted; (2) amended by D-039
Context: The S05 card lists `ProofContext {purpose, realm, username, mode, client_binding, challenge_id, nonce}` without `action`, while SPEC §8.1 and §15.3 bind `action` (D-020). SPEC §15.3 makes `prove` infallible, but Merlin asserts (panics) on a message longer than `u32::MAX`, and CLAUDE.md rule 5 forbids panics on untrusted input. The transcript needs `merlin` and the hedged nonce needs `OsRng`, and neither was a dependency yet.
Decision: (1) `Purpose` carries the action: `Login | ChangePassword(NewRecord) | Upgrade(NewRecord)`. A login proof with an action, or a change/upgrade proof without one, cannot be represented. `NewRecord { salt, kdf, public_key }::to_bytes()` is the single 61-byte `NEW_RECORD` encoder, and the verifier rebuilds it from the request's `new` payload. `Mode` is `SchnorrV1 | SchnorrBcryptWrapV1`. (2) `ProofContext<'a>` borrows its byte fields, keeps them private, and is built with `ProofContext::new`. That constructor rejects an empty realm, username or client binding (`EmptyString`), and rejects a username over 256 bytes or a realm or binding whose length does not fit a `u32` (`TooLong`). After construction, `prove` and `verify` cannot panic, and `prove` stays infallible as in §15.3. An absent binding must be mapped to `WEB_UNBOUND` by the caller (§8.3). (3) There is one transcript builder: `statement_transcript` appends every field through `action`, and `challenge` appends `commitment` and returns `from_bytes_mod_order_wide(challenge_bytes(64))`. Prover and verifier both call these two functions. A test rebuilds both a login and a change-password transcript from the SPEC §8.1 text with Merlin directly. **The v1 transcript is now frozen (D-018):** any change needs a new protocol label and a version bump. (4) The hedged nonce follows §8.2 exactly. `build_rng` works on a copy of the transcript state, which is the SPEC's `t_clone`. If `r = 0`, it is drawn again, because it would make `R` the identity and reveal `x = s/c`; the branch is public and has probability 2⁻²⁵². `prove_with_rng` is crate-internal and is the hook for S06's `deterministic-rng`. `r` is `Zeroizing<Scalar>`, and `c·x` is zeroized after use. (5) `verify` uses `vartime_double_scalar_mul_basepoint` (all inputs are public, §8.3) and compares the points with `ct_eq`. It returns the new `Error::InvalidProof` and refuses an identity `R` before evaluating the equation (defence in depth; the decoders already reject it). The stateful §8.3 steps stay in S07. `Proof` has no serde, because wire field names belong to §8.4/S07. (6) Dependencies: `merlin = "3.0"` (SPEC §4, D-003); `rand_core = "0.6"` with `getrandom` for `OsRng` (SPEC §4 "Randomness", the same major version that merlin and dalek use); dalek's `rand_core` feature for `Scalar::random`; and `getrandom = "0.2"` with the `js` feature, on `wasm32-unknown-unknown` only (named in SPEC §4). Without that last one, `unsaid-core` no longer built for wasm32. No new primitives. (7) Tamper tests run at the raw-field level through a crate-internal `Fields` struct: `group` and `generator` are constants and cannot be changed through the public API. The public API gets its own tamper tests as well.
Alternatives: A separate `action` field checked at run time (`prove` would then return a `Result`, which departs from §15.3); public `ProofContext` fields (no length check, so a > 4 GiB input could make Merlin panic); a deterministic RFC 6979-style nonce (not what §8.2 specifies, and loses the fresh-randomness hedge).
Consequences: S06 vectors can drive `prove_with_rng` with a fixed RNG (`nonce_follows_spec_construction` already checks §8.2 byte for byte). S07 must map an absent binding to `WEB_UNBOUND`, build `Purpose` from the request's `new` payload, run `KdfWindow::check` on `new.kdf`, and combine `verify(...).is_ok()` with `is_real_record` through `subtle` (D-023). SPEC §15.3's `prove` comment is updated. Follow-up: CI does not yet run `cargo check -p unsaid-core --target wasm32-unknown-unknown`; S09 should add it, since a dependency change broke that build silently here.

---

## D-037 — S06 test vectors, property tests, fuzzing: `deterministic-rng` design, new test-only crates, fuzz scope
Date: 2026-12-07 · Session: S06 · Status: accepted; (2) and (d) amended by D-038
Context: SPEC §16 asks for `test-vectors/v1.json` (inputs → normalized bytes → `x` → `X` → proof for fixed RNG seeds, under a test-only `deterministic-rng` feature that must never reach a release build), `proptest` round-trips, and `cargo-fuzz` targets for every decoder, run 60 s each in CI. The card names point, scalar, proof and record targets. D-036 left `prove_with_rng` crate-internal as the hook. `SecretKey` has no byte accessor (D-033), but the vectors list `x`. `proptest` and `libfuzzer-sys` are new crates (CLAUDE.md rule 2).
Decision: (1) **Feature.** `deterministic-rng` (default off) adds a public module `unsaid_core::deterministic` with exactly two functions. `prove_with_seed(ctx, sk, pk, &[u8; 32])` runs the production `prove_with_rng` with an outer RNG that returns the seed bytes, repeated. Merlin's `TranscriptRngBuilder::finalize` reads exactly 32 bytes from that RNG, once, so the outer input *is* `rng_seed`. That definition is simple enough for another implementation to reproduce. `expose_secret_key_bytes(&SecretKey) -> Zeroizing<[u8; 32]>` exists only to write and check `x`. (2) **Never in release.** `lib.rs` has `compile_error!` under `all(feature = "deterministic-rng", not(debug_assertions))`, and CI checks that `cargo build --release --features deterministic-rng` fails. No other crate depends on the feature. (3) **Vectors.** Six vectors: ASCII login; NFC composition plus U+3000 space mapping; non-Latin scripts and an emoji with a Unicode username and `t = 3`; change-password with a non-default client binding; upgrade to stronger parameters; and a 256-byte password (the §5 maximum). Every step is a field: `password_utf8`, `normalized_password`, `username_norm`, `salt_in`, `x`, `public_key`, `action`, `commitment`, `response`. `password_utf8` guards against an editor re-normalizing the JSON. One serde schema (`tests/common/vector_schema.rs`, `deny_unknown_fields`, typed core fields, so reading the file also runs the strict decoders) is shared by the generator (`examples/gen_vectors.rs`, `required-features = ["deterministic-rng"]`) and the checker (`tests/vectors.rs`). Without the feature, the checker recomputes every public step and requires every proof to verify, but not in another context. With it, `x`, `R` and `s` must also match byte for byte. A mutation test confirmed that a changed `rng_seed` passes without the feature and fails with it, which is why CI runs both. (4) **proptest** `1` as a dev-dependency, with `default-features = false, features = ["std"]` (no `fork`/`timeout` subprocess machinery). Fourteen properties: prove/verify round-trips over random keys, purposes, modes and byte fields; failure under another key, another statement and random proofs; random bytes decode only to canonical, non-identity points and canonical scalars; base64url has one encoding per value; no panics in any string decoder; timestamp and KDF JSON round-trips; and an exact window predicate. Password normalization is idempotent (a property that was not checked before; it holds), and so is username normalization. (5) **Fuzzing.** `fuzz/` is its own workspace (`unsaid-fuzz`, `libfuzzer-sys = "0.4"`, fuzz-only). Its other dependencies (`curve25519-dalek`, `serde`, `serde_json`) are already in the tree. The four targets have oracles, not only "no panic": `point` (accepted ⇒ canonical re-encoding, non-identity, `PublicKey`/`Commitment` agree); `scalar` (accepted ⇔ `from_bytes_mod_order` leaves it unchanged); `proof` (a fuzzer-built `(R, s)` must never verify, over fuzzed nonce, challenge id, purpose, mode and username; raw and `R.s` base64url forms); and `record`. Seed inputs taken from vector 1 live in `fuzz/seeds/<target>/` and are copied into the default corpus before each run. CI job `fuzz` runs each target for 60 s on nightly and uploads `fuzz/artifacts/` on failure. `fuzz/Cargo.lock` is committed.
Alternatives: `rand_chacha` as the seeded RNG (a new crate, and an implementation would need ChaCha to reproduce the vectors); a public `prove_with_rng` (would let production code pass a weak RNG); a feature-gated `kdf_out` hook as well (`x` already pins down the Argon2 output modulo ℓ, so it would only add one more secret accessor); generating vectors from an `#[ignore]` test (writing files from tests is surprising).
Consequences: (a) **Record target scope.** `unsaid-core` has no stored-record type yet, so `record` fuzzes the `{salt, kdf, public_key}` object shared by SPEC §7 records and the `new` payload, plus `KdfParams` and `Timestamp`. S07 must extend it to the real record type, and add `message` targets for the §8.4 request bodies. S19 adds OPAQUE message targets (SPEC §16 "every decoder"). (b) No vector uses `schnorr-bcrypt-wrap-v1`: in wrap mode the KDF input is the bcrypt output (§9.6), not a normalized password, so S18 adds those vectors. (c) The vectors use kdf_v1-sized Argon2, which takes about 4 s for the vector test in a debug build. (d) Regenerate with `cargo run -p unsaid-core --example gen_vectors --features deterministic-rng`. Any change to the bytes of `v1.json` is a protocol change (D-018) unless it only adds vectors.

---

## D-038 — R1f (I1): `deterministic-rng` also needs the explicit `--cfg unsaid_test_vectors` opt-in
Date: 2026-12-07 · Session: R1f · Status: accepted (amends D-037 (2) and (d); not a protocol change)
Context: R1 finding I1. D-037 (2) refuses `deterministic-rng` only under `not(debug_assertions)`. `debug_assertions` is a profile option: `[profile.release] debug-assertions = true`, or a custom optimized profile that inherits from `dev`, compiled the feature into an optimized build, which exposes `expose_secret_key_bytes` (`x`) and `prove_with_seed`. R1 confirmed this with `--config profile.release.debug-assertions=true`. The CI probe also passed whenever the build failed for any reason. CLAUDE.md rule 7 says "never", and S24's `insecure-demo` will need the same mechanism.
Decision: (1) Keep the `debug_assertions` guard and add a second `compile_error!` under `all(feature = "deterministic-rng", not(unsaid_test_vectors))`. The cfg is set only through `RUSTFLAGS="--cfg unsaid_test_vectors"`, which no Cargo profile or feature can supply. `[lints.rust] unexpected_cfgs` declares the cfg in `crates/unsaid-core/Cargo.toml`. (2) CI sets the flag only in the vector step (`RUSTFLAGS: -D warnings --cfg unsaid_test_vectors`). The `gen_vectors` instructions (`Cargo.toml`, the example's doc) include it. (3) The CI release step runs two probes: a plain `--release` build, and one with `--config profile.release.debug-assertions=true`. Each must fail, and its log must contain that guard's own message. Otherwise the step fails. (4) A CI step fails if `cargo tree --workspace -e normal,build -f '{p} {f}'` shows `deterministic-rng`, so no workspace member can enable it outside dev-dependencies. (5) S24's `insecure-demo` reuses this pattern with its own cfg name.
Alternatives: Move the generator and checker into an unpublished crate (needs a `#[doc(hidden)] pub` hook in `unsaid-core`, which is weaker); rely on `debug_assertions` alone (a profile setting defeats it); check `cfg!(debug_assertions)` at run time (the code would still be compiled in).
Consequences: Running the byte-for-byte vector check is now `RUSTFLAGS="--cfg unsaid_test_vectors" RUSTDOCFLAGS="--cfg unsaid_test_vectors" cargo test -p unsaid-core --features deterministic-rng`. `RUSTDOCFLAGS` is needed because rustdoc compiles the doctests and ignores `RUSTFLAGS`. `clippy` and the `gen_vectors` example need only `RUSTFLAGS`. Setting `RUSTFLAGS` rebuilds every dependency, so the vector run takes longer the first time. D-037 (d)'s regenerate command gains the same prefix.

---

## D-039 — R1f (M3): `NormalizedUsername` type for `username_norm`
Date: 2026-12-07 · Session: R1f · Status: accepted (amends D-034 (2), D-035 (1)–(2), D-036 (2); public-API change, not a protocol change)
Context: R1 finding M3. The password has a type (`NormalizedPassword`), so un-normalized bytes cannot reach the KDF. The username had none: `normalize_username` returned a `String`, and `ProofContext::new`, `kdf_salt_input` and `derive_keypair` took `&[u8]`. Yet `username_norm` enters both the KDF salt (SPEC §6) and the transcript (SPEC §8.1), and it must be byte-identical on client and server (SPEC §7.1). S07 also derives the fake salt, dummy key and log reference from it (§10.2, §10.6). A raw request username passed anywhere would compile, then fail only at run time or silently give a different fake salt. The owner chose to fix it in R1f, before S07 is the first consumer.
Decision: (1) `pub struct NormalizedUsername(String)`, built only by `normalize_username` (now `-> Result<NormalizedUsername, Error>`). So its value is always UsernameCaseMapped output of 1 to 256 bytes. Accessors are `as_str()` and `as_bytes()`. It derives `Clone, Debug, PartialEq, Eq, Hash`: a username is public, so `Debug` is allowed (unlike `NormalizedPassword`). It has no serde and no unchecked constructor. A stored `username_norm` is turned back into one by normalizing it again (idempotent, covered by unit and property tests). (2) `ProofContext::new(purpose, realm, username: &NormalizedUsername, …)`, `kdf_salt_input(realm, username_norm: &NormalizedUsername, salt)` and `derive_keypair(pw, realm, username_norm: &NormalizedUsername, …)`. `ProofContext::username()` returns `&NormalizedUsername`. (3) The runtime checks for an empty or over-256-byte username in those three functions are removed, because the type makes those states unrepresentable. Their tests are replaced with a test that the longest accepted username (256 bytes) passes, while `normalize_username`'s own tests still cover the rejections. The realm and client-binding checks are unchanged. The transcript's raw-field tamper tests (`Fields`, D-036 (7)) still work on bytes. (4) The proptest `Statement` draws usernames from a multi-script identifier regex that must normalize, instead of random bytes. The `proof` fuzz target normalizes its username bytes and falls back to `alice`, so its forgery check still runs on every input. (5) SPEC §15.3 lists the new signatures. Transcript bytes, KDF bytes and the test vectors are unchanged.
Alternatives: Do it as S07's first step (R1 allowed either; S07 would have started against the old signatures); a `NormalizedUsername::new_unchecked` for stored values (an escape hatch around the invariant; re-normalizing is cheap); keep the runtime checks as defence in depth (unreachable code, untestable through the public API).
Consequences: S07 must call `normalize_username` on every request username before building a context, deriving the fake salt (§10.2) or the log reference (§10.6), and must store `as_str()`. S09/S10 expose the same type through WASM. The username-profile setting (D-034 (d)) will select the profile inside `normalize_username` without changing this type.

---

## Open questions (resolve in the session named)
- ~~Q1 (S03): Does `precis-profiles` cover OpaqueString fully and compile to WASM?~~ Resolved in S03: yes (D-034).
- Q2 (S12): Do kdf_v1 parameters meet ≤ 1.5 s on a mid-range Android? If not: lower, keep, or offer per-deployment config?
- Q3 (S19/S20): opaque-ke wrapped in our WASM crate vs using @serenity-kit/opaque on the JS side?
- Q4 (S26): Is WEBCAT tooling usable for a third-party site yet?
- Q5 (S28): Noir/Barretenberg versions and in-browser proving time for the policy circuit.
- ~~Q6 (R0): Resolve protocol.md OQ-1…OQ-25 and threat-model.md §8 findings (D-019).~~ Resolved in R0f: D-020…D-031.
