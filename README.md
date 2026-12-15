

https://github.com/user-attachments/assets/043fefbe-9875-441b-86cb-229dd6d9ffe2

# Unsaid


**[v0.1.0 is out.](https://github.com/AryaSingh22/Unsaid/releases/tag/v0.1.0)** `npm i @unsaid/client @unsaid/server`
for the browser and Express, or the Rust crates `unsaid-core`, `unsaid-server` and `unsaid-opaque`.

With Schnorr and OPAQUE, the browser proves knowledge of a password without transmitting it.
Optional lazy bcrypt migration sends the password over TLS on each legacy attempt until
the record upgrades. The attack lab includes a classic login for comparison.
Use disposable credentials throughout the demo.

Rust core compiled to WebAssembly, a TypeScript client and Express router, a Noir circuit for password
policy proofs, a browser extension, and an attack lab that shows each attack against classic and
Unsaid login side by side.

> **Status: v0.1.0, pre-1.0, not externally audited. Do not protect real accounts with it yet.**
> What it protects, and what it does not, is in **[docs/security.md](docs/security.md)**. Read that first.

## What's new here

- **Attack lab** (`apps/demo`, `/lab`). Run the attacks yourself against a classic bcrypt login and an
  Unsaid login on the same page: a breached database cracked with a dictionary, a log or proxy that
  sees every password, a reused Schnorr nonce that gives the key away, and a phishing page that relays
  logins. [docs/demo.md](docs/demo.md)
- **Migration from bcrypt.** Import existing bcrypt hashes and move users without a mass reset: the
  opt-in lazy path transmits the typed password until the upgrade succeeds. The wrap
  tool (`tools/migrate-bcrypt`) converts every record at once when no copy of the old hashes survives.
  `tools/force-reset` retires accounts that never come back. SPEC §9.6.
- **Zero-knowledge blocklist proof.** The demo checks a minimum of 15 characters and a common-password
  blocklist at Schnorr registration. With `requireProof`, the server verifies that a compliant password
  was checked. The proof cannot link that password to the registered key. OPAQUE registration, password
  changes, recovery and upgrades do not require this proof. [Policy limitations](docs/security.md#3-known-limitations)
- **Code integrity.** Reproducible builds checked by a double build, SRI on the entry script, the
  `.wasm` pinned by hash from that script, a Manifest V3 extension that binds the browser's origin into
  Schnorr proofs, and a WEBCAT integration plan. [docs/reproducible-builds.md](docs/reproducible-builds.md),
  [docs/code-integrity.md](docs/code-integrity.md), [extension/](extension/)

## Quick start

Needs Linux, macOS or WSL2 Ubuntu (the WebAssembly build does not run on plain Windows), Rust through
`rustup` (the toolchain is pinned in `rust-toolchain.toml`), and Node ≥ 22.

```bash
cargo install wasm-pack --version 0.15.1 --locked
corepack enable          # pnpm, pinned in package.json; without root: corepack enable --install-directory ~/.local/bin

git clone https://github.com/AryaSingh22/Unsaid.git unsaid && cd unsaid
wasm-pack build crates/unsaid-wasm --target web    --out-dir pkg/web  -- --locked
wasm-pack build crates/unsaid-wasm --target nodejs --out-dir pkg/node -- --locked
pnpm install --frozen-lockfile
pnpm --filter @unsaid/blocklist build-list    # the blocklist tree the demo's policy proof needs
pnpm --filter demo dev                        # http://localhost:5173: register, log in, /lab
```

The dev server keeps everything in memory and activates new accounts without email. Tests, the
insecure-demo build for the lab's nonce panel, and a public deployment (as a lab with throwaway
passwords, never as a real login): [docs/demo.md](docs/demo.md).

## Development

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
pnpm -r test
bash crates/unsaid-wasm/scripts/build-insecure-demo.sh --locked
pnpm --filter @unsaid/extension build
pnpm --filter demo exec playwright install chromium
pnpm --filter demo exec playwright test
```

On memory-constrained machines, use the [serial test commands](docs/demo.md#4-tests).

## Modes

| | Mode 1 | Mode 2 | Mode 3 |
|---|---|---|---|
| Protocol | Schnorr proof of a key derived with Argon2id in the browser | Mode 1 + server hardening (uniform errors, fake answers for unknown users, rate limits, lockout) | OPAQUE (`opaque-ke`, Argon2id key stretching) |
| Password sent | never | never | never |
| Stolen database | offline guessing, as costly as an Argon2id hash | same | no offline guessing without the server's `ServerSetup` |
| Captured login | an offline guessing oracle, like the record | same | not useful |

Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash; use Mode 3 for breach
resistance. Full comparison: [docs/threat-model.md](docs/threat-model.md).

## Numbers

Client login (Argon2id + proof) **37 ms** median in a desktop browser; server verification **0.33 ms**
(Mode 1) and **1.33 ms** (Mode 3) in WASM; one-thread policy proof 2.3–2.8 s cold and 1.43–1.49 s warm. Details and
method: [docs/benchmarks.md](docs/benchmarks.md).

## Security

- [docs/security.md](docs/security.md): what Unsaid protects and does not, known limitations,
  deployment checklist, secret rotation, NIST SP 800-63B-4 compliance mapping.
- [docs/threat-model.md](docs/threat-model.md): every attacker, per mode, with the reasoning.
- [docs/pq-roadmap.md](docs/pq-roadmap.md): quantum attackers break both modes; the plan.
- [SECURITY.md](SECURITY.md): how to report a vulnerability (privately).

## Docs

- [SPEC.md](SPEC.md) what is built (normative) · [PLAN.md](PLAN.md) build order and status ·
  [DECISIONS.md](DECISIONS.md) why things changed
- [docs/protocol.md](docs/protocol.md) wire format and transcript ·
  [docs/logging.md](docs/logging.md) log events · [docs/reviews/](docs/reviews/) internal reviews R0–R8 ·
  [formal/](formal/) ProVerif model of the Mode 1/2 login

## Layout

`crates/` Rust (core, server, opaque, wasm) · `packages/` TypeScript (client, server, React, Passport and WASM) · `circuits/` Noir ·
`tools/` CLIs (blocklist, bcrypt migration, force reset, release checks) · `extension/` MV3 extension ·
`apps/demo/` demo and attack lab · `formal/` ProVerif · `test-vectors/` · `fuzz/` · `docs/`. SPEC §15.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
