#!/usr/bin/env bash
# Builds the attack lab's `insecure-demo` WASM (SPEC §14 panel 4, D-072) into
# crates/unsaid-wasm/pkg/insecure-demo, the only place the demo loads it from.
#
# Every proof of this build reuses one fixed nonce, so two logins reveal the secret key. It is
# never a release artifact (CLAUDE.md rule 7): the `insecure-demo` profile keeps debug assertions
# on and the build opts in with `--cfg unsaid_insecure_demo`, both of which unsaid-core requires,
# and CI runs tools/check-release-wasm.mjs over the release builds. Extra arguments go to cargo
# (e.g. --locked).
set -euo pipefail
cd "$(dirname "$0")/../../.."
RUSTFLAGS="${RUSTFLAGS:-} --cfg unsaid_insecure_demo" \
  wasm-pack build crates/unsaid-wasm --target web --out-dir pkg/insecure-demo \
  --profile insecure-demo --no-opt -- --features insecure-demo "$@"
