# Reproducible builds and SRI

SPEC §13.1 · D-076 · D-080. The WASM bundles (`crates/unsaid-wasm/pkg/web`, `pkg/node`), the
demo (`apps/demo/dist`) and the browser extension (`extension/dist`) are built so that the same
commit gives the same bytes on any machine with the pinned tools. Anyone can rebuild and compare
against the published hashes.

## Rebuild and verify

Needs: the Rust toolchain from `rust-toolchain.toml` (rustup installs it), `wasm-pack 0.15.1`
(`cargo install wasm-pack --version 0.15.1 --locked`), Node 22, pnpm 10.32.0 (`corepack` picks
it from `package.json`). Linux or WSL2.

```bash
git checkout <commit>
pnpm install --frozen-lockfile
bash tools/release-build.sh all          # wasm, demo, extension, then the hashes
diff target/release-hashes/SHA256SUMS <published SHA256SUMS>
```

`target/release-hashes/` holds `SHA256SUMS` (`sha256sum -c` format) and `integrity.json`
(per file: size, SHA-256, and the SRI string `sha384-…`). `tools/hash-bundles.mjs` makes both
and can hash any other file or folder.

**The extension's hashes depend on its match list.** `extension/dist/manifest.json` lists the
origins the content script runs on, taken from `UNSAID_EXTENSION_MATCHES` at build time.
`release-build.sh` builds the published extension for the demo's origins (`EXTENSION_MATCHES` in
the script: `http://localhost/*`, `http://127.0.0.1/*`). A deployment builds its own copy with its
own origins (`extension/README.md`); the script then warns, and that build has its own hashes,
which the deployment publishes itself. Two builds with the same commit and the same match list
must still agree.

## What keeps the build reproducible

- Pinned tools: rustc (`rust-toolchain.toml`), wasm-pack (which pins wasm-opt), wasm-bindgen
  (`=` in `crates/unsaid-wasm/Cargo.toml`; wasm-pack fetches the matching CLI), Node major and
  pnpm, plus the committed `Cargo.lock` and `pnpm-lock.yaml`. The script refuses other versions.
- `--remap-path-prefix` for the checkout and `CARGO_HOME`, so the checkout path and the user's
  home directory never reach the `.wasm`.
- `SOURCE_DATE_EPOCH` (commit time), `TZ=UTC`, `LC_ALL=C`, `umask 022`; one codegen unit and
  fat LTO in the release profile.

CI (`reproducible` job) builds twice on fresh runners, from checkouts at different paths and with
different `CARGO_HOME`s, and fails if any hash differs. Both builds run on the same
`ubuntu-latest` image, with the same user, `HOME`, kernel and CPU count, so CI tests independence
from the checkout path and `CARGO_HOME`, not from the image or the core count (R6 M8). "Any
machine" above is the goal the pins aim at; a different image or `nproc` is not yet tested.

## What a matching hash does and does not prove

A hash that matches the published one shows that the build is **deterministic**: this commit,
built with these tool versions, gives these bytes. It does not show that the tools are genuine.
wasm-pack downloads the `wasm-bindgen` CLI and the `wasm-opt` binary at build time;
`release-build.sh` pins their *versions*, not their *hashes*, so a tampered download would be
reproduced identically by every build that fetches the same file. Node is pinned to its major
version only (D-076). A matching hash therefore means "built from this source by these tools",
and the tools are trusted as downloaded (R6 M7).

## SRI in the demo

The production `index.html` carries `integrity="sha384-…"` on its script and stylesheet (Vite
plugin in `apps/demo/vite.config.ts`). `pnpm --filter demo e2e:sri` builds the demo, serves it
in production mode and checks in Chromium that the real files load and that a changed byte is
refused.

### The `.wasm`, pinned from the entry script (S33b, D-091)

SRI attributes reach only what `index.html` loads directly. The `unsaid-wasm` `.wasm` is loaded
later, by the Web Worker, so S33b pins it a different way: the demo's Vite plugin
(`unsaid:wasm-pin` in `apps/demo/vite.config.ts`) hashes the `.wasm` the build ships (sha384) and
compiles the URL and the SRI string into the entry script, which passes them to
`@unsaid/client` as the `wasm` option. The client's worker then fetches it with
`fetch(url, { integrity })`. The chain is: `index.html` pins the entry script, and the entry
script pins the `.wasm`.

What this closes: a changed `.wasm` from a CDN, a cache or an asset host other than the page
itself. The browser refuses the bytes, the engine never loads, every operation fails with
`worker_error`, and nothing is sent to the server. The SRI e2e checks this with a changed file that
is still a valid module, so without the pin it would have loaded (`pnpm --filter demo e2e:sri`).
A deployment that uses `@unsaid/client` without the `wasm` option gets none of this: its worker
loads whatever `.wasm` its URL serves.

What SRI still does **not** cover:

- **The Web Workers.** The demo's worker scripts (three in the build, D-076), the client's
  engine worker among them, are loaded by URL from the entry script, without a hash. A changed
  engine worker can ignore the `wasm` option and load any `.wasm` it likes. Their hashes are in
  the published manifest, but the browser does not enforce them.
- **Other WASM code.** The `wasm` option pins `unsaid-wasm` only, not the prover code (NoirJS,
  bb.js) the worker imports for the policy proof (D-083). The prover's CRS is pinned by SHA-256
  (D-086).
- **The origin itself.** Whoever serves `index.html` can change every hash along with it: SRI
  protects against a changed CDN, cache or asset host, not against the origin. That is what
  WEBCAT (S26) addresses, for Firefox users with the WEBCAT extension on an enrolled domain
  (`docs/code-integrity.md`). Extension mode (S27) does not: the page that receives the password
  is still served by the origin (`extension/README.md`, SPEC §2.2).
