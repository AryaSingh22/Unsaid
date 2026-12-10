# Changelog

All notable changes to Unsaid are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor version may
break APIs, and a protocol change always gets a new protocol version (SPEC §8.1).

## [Unreleased]

### Changed

- `@unsaid/server`: `requireSession()` and `readSession()` without a router argument (and
  `passport-unsaid`'s `UnsaidStrategy` without `router`) now throw when several different
  `unsaidRouter`s are mounted on the app, instead of silently using the one mounted last. Pass the
  router explicitly in that case. `docs/security.md` §5 now says to use one router per user store.

### Security

- The release workflow pins every action to a commit SHA, and its npm job installs without
  lifecycle scripts.

## [0.1.0] - 2026-12-11

First release. Pre-1.0: internally reviewed (R0–R8, `docs/reviews/R0.md`–`R8.md`), no
third-party audit. Read `docs/security.md` before deploying.

### Added

**Protocol and Rust crates** (`unsaid-core`, `unsaid-server`, `unsaid-opaque` on crates.io)
- Schnorr proof of password knowledge over Ristretto255 with a frozen v1 Merlin transcript and a
  hedged nonce (Modes 1 and 2); the password and the key `x` never leave the client.
- RFC 8265 OpaqueString password normalization and Argon2id key derivation with window-checked
  parameters and zeroized memory.
- Strict encodings for points, scalars, records and messages; test vectors (`test-vectors/v1.json`),
  property tests and cargo-fuzz targets for every decoder.
- Server state machine: enumeration-safe registration, login challenges, equal-work verification
  with a dummy key for unknown users, uniform 401s, per-account backoff and lockout at 50 failures,
  per-IP token buckets.
- OPAQUE mode (Mode 3): a thin wrapper around `opaque-ke` 4.0.1 (Ristretto255 + Argon2id), with
  register, login, password change and reset; the sealed login state is XChaCha20-Poly1305.

**Account lifecycle**
- Email verification, password change (sessions revoked), password reset with hashed single-use
  15-minute tokens (3 per address per hour).
- Record versioning and transparent upgrade to the default KDF at login.
- bcrypt migration: lazy (on the next login) and instant wrapping (`tools/migrate-bcrypt`,
  `schnorr-bcrypt-wrap-v1`).
- Operator tool `tools/force-reset` for records on an old KDF or mode, and an unlock mail after a
  correct proof for a locked account.

**Jav**JavaScript packages** (seven packages on npm, published with provenance)
- `@unsaid/wasm`: the protocol core as WebAssembly (wasm-bindgen), with the web build for the
  browser worker and the Node build for the server.
- `@unsaid/client`: register, login, change, reset and upgrade, with Argon2id and the proof in a
  Web Worker; `.wasm` loaded with Subresource Integrity; client password checks (length, opt-in
  HIBP range check) and NIST-style guidance.
- `@unsaid/server`: Express router, MongoDB stores, hashed `__Host-` sessions, `requireSession()`,
  `readSession()`, logging that never carries secrets.
- `@unsaid/react`: `UnsaidProvider` and `useUnsaid()`, with an example app.
- `passport-unsaid`: Passport strategy over the Unsaid session, with an example app.
- `@unsaid/policy-circuit`: the password-policy circuit's witness builder, browser prover and
  Node verifier; ships the compiled circuit, verification key and pinned CRS.
- `@unsaid/blocklist`: the blocklist builder; ships the committed 100,000-entry `tree.bin` the
  prover needs.

sword policy proofs**
- Noir circuit proving, at registration, that the password meets the minimum length and is not
  in a 100,000-entry blocklist (Poseidon2 Merkle non-membership), with a vendored, pinned CRS;
  the server can require the proof.

**Code integrity**
- Reproducible release builds (pinned toolchain and wasm-pack, CI double build) with SHA-256 and
  SRI manifests for the WASM, the demo and the extension.
- Manifest V3 browser extension that binds Schnorr proofs to the origin the browser reports.
- WEBCAT evaluated; integration plan in `docs/code-integrity.md`.

**Attack lab** (`apps/demo`; deploy it only as a lab with throwaway passwords, never as a real login)
- Side-by-side legacy bcrypt and Unsaid logins with a network inspector; replay, breach /
  dictionary, nonce-reuse and phishing demonstrations.

**Assurance and docs**
- ProVerif model of Mode 1/2 login: agreement, replay resistance and secrecy of `x`; the expected
  offline-guessing result once `X` leaks.
- `docs/protocol.md`, `docs/threat-model.md`, `docs/security.md` (what is and is not protected,
  known limitations, deployment checklist, secret rotation, NIST SP 800-63B-4 mapping),
  `docs/pq-roadmap.md`, `docs/benchmarks.md`.
- `SECURITY.md` disclosure policy and the release process in `docs/release.md`.

### Known limitations
See `docs/security.md`. In short: a leaked Mode 1/2 verifier allows offline guessing; a server
that changes the page it serves can capture passwords (the extension does not prevent this, and
WEBCAT is not deployed yet); OPAQUE logins are not origin-bound; the policy proof is checked at
registration only.

[Unreleased]: https://github.com/AryaSingh22/Unsaid/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/AryaSingh22/Unsaid/releases/tag/v0.1.0
