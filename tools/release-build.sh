#!/usr/bin/env bash
# Reproducible release build of the WASM bundles, the demo and the extension (SPEC §13.1, S25,
# D-076; extension: R6 I4, D-080).
#
#   tools/release-build.sh [wasm|demo|extension|all]     (default: all)
#
#   wasm       crates/unsaid-wasm/pkg/web and pkg/node (wasm-pack, release profile, --locked)
#   demo       apps/demo/dist (vite build, with SRI attributes in index.html), from pkg/web above
#   extension  extension/dist (esbuild bundles + manifest.json + the pkg/web .wasm), for the
#              content-script match list in EXTENSION_MATCHES below (or UNSAID_EXTENSION_MATCHES
#              if set: a deployment's own build, with its own hashes)
#   all        all three, then target/release-hashes/{SHA256SUMS,integrity.json}
#              (tools/hash-bundles.mjs)
#
# Two runs from the same commit must give byte-identical output on any machine with the pinned
# tools, whatever the checkout path or user name. What makes that hold:
#   - rustc from rust-toolchain.toml; wasm-pack pinned below (it pins wasm-opt, binaryen
#     version_130 for 0.15.1); wasm-bindgen pinned with `=` in crates/unsaid-wasm/Cargo.toml, and
#     wasm-pack fetches the CLI of exactly the version in Cargo.lock; Node and pnpm versions below
#     (pnpm also from package.json "packageManager"); Cargo.lock and pnpm-lock.yaml committed.
#   - --remap-path-prefix for the checkout and for CARGO_HOME: rustc embeds source paths in panic
#     locations, and the registry path contains the user's home directory.
#   - SOURCE_DATE_EPOCH = the commit time, TZ=UTC, LC_ALL=C, umask 022. Nothing in today's output
#     embeds a time, but any tool that would honours SOURCE_DATE_EPOCH.
#   - The release profile has one codegen unit and fat LTO (Cargo.toml), so codegen does not
#     depend on thread scheduling.
#
# The insecure-demo build (scripts/build-insecure-demo.sh) is never built here (CLAUDE.md rule 7);
# the demo is built without UNSAID_LAB_INSECURE_DEMO, and every output passes
# tools/check-release-wasm.mjs before it is hashed.
set -euo pipefail

# Pinned tool versions. Change them deliberately and together with CI (.github/workflows/ci.yml).
WASM_PACK_VERSION=0.15.1
NODE_MAJOR=22
PNPM_VERSION=10.32.0
# The extension's content-script match list for the published build: the demo's own origins
# (extension/build.mjs). manifest.json carries it, so it is part of the hashes.
EXTENSION_MATCHES="http://localhost/*,http://127.0.0.1/*"

phase="${1:-all}"
case "$phase" in
  wasm | demo | extension | all) ;;
  *)
    echo "usage: tools/release-build.sh [wasm|demo|extension|all]" >&2
    exit 2
    ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"

fail() {
  echo "release-build: $*" >&2
  exit 1
}

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export TZ=UTC LC_ALL=C
umask 022

# Whether this run builds the given phase.
wants() {
  [ "$phase" = all ] || [ "$phase" = "$1" ]
}

check_node_pnpm() {
  node_major="$(node -p 'process.versions.node.split(".")[0]')"
  [ "$node_major" = "$NODE_MAJOR" ] || fail "needs Node $NODE_MAJOR (found: $(node --version))"
  pnpm_have="$(pnpm --version)"
  [ "$pnpm_have" = "$PNPM_VERSION" ] || fail "needs pnpm $PNPM_VERSION (found: $pnpm_have)"
  [ -f crates/unsaid-wasm/pkg/web/unsaid_wasm_bg.wasm ] || fail "build the wasm phase first"
}

if wants wasm; then
  have="$(wasm-pack --version 2> /dev/null || true)"
  [ "$have" = "wasm-pack $WASM_PACK_VERSION" ] ||
    fail "needs wasm-pack $WASM_PACK_VERSION (found: ${have:-none}); cargo install wasm-pack --version $WASM_PACK_VERSION --locked"
  # A fresh CARGO_HOME may not exist until cargo first downloads into it.
  mkdir -p "${CARGO_HOME:-$HOME/.cargo}"
  cargo_home="$(cd "${CARGO_HOME:-$HOME/.cargo}" && pwd -P)"
  # The checkout path may contain spaces, which RUSTFLAGS cannot carry: pass the caller's RUSTFLAGS
  # (CI sets -D warnings) plus the remaps as CARGO_ENCODED_RUSTFLAGS (0x1f-separated).
  [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ] || fail "set RUSTFLAGS, not CARGO_ENCODED_RUSTFLAGS"
  read -ra rustflags <<< "${RUSTFLAGS:-}"
  rustflags+=("--remap-path-prefix=$root=/unsaid" "--remap-path-prefix=$cargo_home=/cargo")
  CARGO_ENCODED_RUSTFLAGS="$(
    IFS=$'\x1f'
    echo "${rustflags[*]}"
  )"
  export CARGO_ENCODED_RUSTFLAGS
  unset RUSTFLAGS
  rm -rf crates/unsaid-wasm/pkg/web crates/unsaid-wasm/pkg/node
  wasm-pack build crates/unsaid-wasm --release --target web --out-dir pkg/web -- --locked
  wasm-pack build crates/unsaid-wasm --release --target nodejs --out-dir pkg/node -- --locked
  node tools/check-release-wasm.mjs crates/unsaid-wasm/pkg/web crates/unsaid-wasm/pkg/node
fi

if wants demo; then
  check_node_pnpm
  unset UNSAID_LAB_INSECURE_DEMO
  rm -rf apps/demo/dist
  pnpm --filter demo build
  node tools/check-release-wasm.mjs --dist apps/demo/dist/assets
fi

if wants extension; then
  check_node_pnpm
  export UNSAID_EXTENSION_MATCHES="${UNSAID_EXTENSION_MATCHES:-$EXTENSION_MATCHES}"
  [ "$UNSAID_EXTENSION_MATCHES" = "$EXTENSION_MATCHES" ] ||
    echo "release-build: extension built for UNSAID_EXTENSION_MATCHES=$UNSAID_EXTENSION_MATCHES (not the published match list): its hashes are this deployment's own" >&2
  pnpm --filter @unsaid/extension build
  node tools/check-release-wasm.mjs --dist extension/dist
fi

if [ "$phase" = "all" ]; then
  mkdir -p target/release-hashes
  node tools/hash-bundles.mjs --out target/release-hashes \
    crates/unsaid-wasm/pkg/web crates/unsaid-wasm/pkg/node apps/demo/dist extension/dist
  cat target/release-hashes/SHA256SUMS
fi
