# Reproducible builds and SRI

SPEC §13.1 · D-076. The WASM bundles (`crates/unsaid-wasm/pkg/web`, `pkg/node`) and the demo
(`apps/demo/dist`) are built so that the same commit gives the same bytes on any machine with the
pinned tools. Anyone can rebuild and compare against the published hashes.

## Rebuild and verify

Needs: the Rust toolchain from `rust-toolchain.toml` (rustup installs it), `wasm-pack 0.15.1`
(`cargo install wasm-pack --version 0.15.1 --locked`), Node 22, pnpm 10.32.0 (`corepack` picks
it from `package.json`). Linux or WSL2.

```bash
git checkout <commit>
pnpm install --frozen-lockfile
bash tools/release-build.sh all          # wasm, demo, then the hashes
diff target/release-hashes/SHA256SUMS <published SHA256SUMS>
```

`target/release-hashes/` holds `SHA256SUMS` (`sha256sum -c` format) and `integrity.json`
(per file: size, SHA-256, and the SRI string `sha384-…`). `tools/hash-bundles.mjs` makes both
and can hash any other file or folder.

## What keeps the build reproducible

- Pinned tools: rustc (`rust-toolchain.toml`), wasm-pack (which pins wasm-opt), wasm-bindgen
  (`=` in `crates/unsaid-wasm/Cargo.toml`; wasm-pack fetches the matching CLI), Node major and
  pnpm, plus the committed `Cargo.lock` and `pnpm-lock.yaml`. The script refuses other versions.
- `--remap-path-prefix` for the checkout and `CARGO_HOME`, so the checkout path and the user's
  home directory never reach the `.wasm`.
- `SOURCE_DATE_EPOCH` (commit time), `TZ=UTC`, `LC_ALL=C`, `umask 022`; one codegen unit and
  fat LTO in the release profile.

CI (`reproducible` job) builds twice on fresh runners, from checkouts at different paths and with
different `CARGO_HOME`s, and fails if any hash differs.

## SRI in the demo

The production `index.html` carries `integrity="sha384-…"` on its script and stylesheet (Vite
plugin in `apps/demo/vite.config.ts`). `pnpm --filter demo e2e:sri` builds the demo, serves it
in production mode and checks in Chromium that the real files load and that a changed byte is
refused.

What SRI does **not** cover: the Web Workers and the `.wasm` are loaded by URL from inside the
pinned entry script, so the browser does not check them against a hash (they are in the published
manifest). And whoever serves `index.html` can change the hashes with it: SRI protects against a
changed CDN, cache or asset host, not against the origin itself. That is what WEBCAT (S26)
addresses, for Firefox users with the WEBCAT extension on an enrolled domain (`docs/code-integrity.md`).
Extension mode (S27) does not: the page that receives the password is still served by the origin
(`extension/README.md`, SPEC §2.2).
