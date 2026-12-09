# Unsaid

Zero-knowledge password authentication: the client proves it knows the password
(Schnorr over Ristretto255, or OPAQUE via `opaque-ke`) instead of sending it.
Rust core compiled to WASM, a TypeScript client and Express server, and an attack-lab demo.

> **Status: pre-alpha scaffold.** Nothing here is usable yet. Do not use in production.

## Docs
- [SPEC.md](SPEC.md): what is being built
- [PLAN.md](PLAN.md): build order and status
- [DECISIONS.md](DECISIONS.md): design decisions and why they changed
- [SECURITY.md](SECURITY.md): how to report a vulnerability

## Layout
See SPEC.md §15. `crates/` Rust · `packages/` TypeScript · `apps/demo/` attack lab ·
`docs/` protocol, threat model and reviews.

## Development
Requires Rust (pinned in `rust-toolchain.toml`), Node ≥ 22 and pnpm (pinned via
`packageManager`; `corepack enable` picks it up).

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
pnpm install && pnpm -r test
```

The packages link the WASM builds, which must exist before `pnpm install`. To build them and run
the demo and attack lab, locally or as a public deployment, see [docs/demo.md](docs/demo.md).

## License
Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
