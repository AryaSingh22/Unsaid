#!/usr/bin/env bash
# Compiles circuits/blocklist_hash_check (test-only, S29 cross-check, D-082) and writes
# tools/blocklist/artifacts/blocklist_hash_check.json reduced to noir_version, hash, abi and
# bytecode (debug_symbols and file_map hold absolute local paths). Linux/WSL, nargo 1.0.0.
#   bash tools/blocklist/scripts/build-artifacts.sh           # rebuild
#   bash tools/blocklist/scripts/build-artifacts.sh --check   # fail if the committed file is stale
set -euo pipefail

want_nargo="nargo version = 1.0.0"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
circuit="$repo/circuits/blocklist_hash_check"
out="$repo/tools/blocklist/artifacts/blocklist_hash_check.json"

got="$(nargo --version | head -n 1)"
if [[ "$got" != "$want_nargo" ]]; then
  echo "need '$want_nargo' (D-081), got '$got'" >&2
  exit 1
fi

(cd "$circuit" && nargo compile --silence-warnings)
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
node -e '
  const fs = require("fs");
  const a = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const o = { noir_version: a.noir_version, hash: a.hash, abi: a.abi, bytecode: a.bytecode };
  fs.writeFileSync(process.argv[2], JSON.stringify(o) + "\n");
' "$circuit/target/blocklist_hash_check.json" "$tmp"

if [[ "${1:-}" == "--check" ]]; then
  if cmp -s "$tmp" "$out"; then
    echo "artifacts up to date"
  else
    echo "artifacts/blocklist_hash_check.json is stale: run scripts/build-artifacts.sh" >&2
    exit 1
  fi
else
  cp "$tmp" "$out"
  echo "wrote $out"
fi
