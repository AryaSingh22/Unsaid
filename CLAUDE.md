# CLAUDE.md — ZeroPass

ZK password authentication: the client proves knowledge of a password (Schnorr over Ristretto255,
or OPAQUE via opaque-ke) instead of sending it. Rust core → WASM → TS client + Express server,
plus an attack-lab demo. Source of truth: **SPEC.md** (what), **PLAN.md** (order + status),
**DECISIONS.md** (why things changed).

## How we work
- One PLAN.md card per session. Do only that card; never start the next one.
- Read only what the card lists. Ask before exploring other files.
- Branch `sNN-<name>`; commit message `SNN: <summary>`.
- At the end: run the card's "Done when" checks, update the PLAN.md status table, add any
  decision to DECISIONS.md (next D-number), print the end-of-session log (format in PLAN.md).
- Review sessions (`RN`) write findings to `docs/reviews/RN.md` and do not change code.
- If the card is too big or SPEC is unclear/contradictory: stop and tell me. Don't guess.

## Non-negotiable security rules
1. Never change the transcript (SPEC §8.1) or wire formats without a DECISIONS entry and a protocol version bump.
2. No new cryptographic primitives or crates without a DECISIONS entry. No custom OPAQUE code.
3. Never log or `Debug`-print: passwords, normalized password bytes, `x`, `r`, `s`, KDF output,
   session/reset/verification tokens, `server_secret`, OPAQUE `ServerSetup`.
4. Secrets use `zeroize`; comparisons use `subtle`; no secret-dependent branches.
5. Untrusted input: strict decoding, no `unwrap()`/`expect()`, no panics.
6. Every auth failure returns the same generic 401 (SPEC §10.1).
7. `insecure-demo` and `deterministic-rng` features must never reach release builds.
8. Don't weaken a test to make it pass. A failing security test means stop and report.

## Commands (WSL2 Ubuntu)
```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo +nightly fuzz run <target> -- -max_total_time=60
wasm-pack build crates/zeropass-wasm --target web    # and --target nodejs
wasm-pack test --node crates/zeropass-wasm
pnpm -r test
pnpm --filter demo dev
pnpm --filter demo exec playwright test
cargo audit && pnpm audit
```

## Layout (SPEC §15)
`crates/` Rust (core, server, opaque, wasm) · `packages/` TS (client, server, react) ·
`circuits/` Noir · `tools/` CLIs · `extension/` MV3 · `apps/demo/` attack lab ·
`formal/` ProVerif · `test-vectors/` · `fuzz/` · `docs/` (protocol, threat model, reviews)

## Conventions
- Bytes in JSON/DB: base64url, no padding.
- Rust: `thiserror` for errors, doc comments on every public item.
- TS: strict mode, no `any` in public APIs.
- Keep this file short; put details in SPEC/PLAN.
