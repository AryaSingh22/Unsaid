#!/usr/bin/env bash
# Rebuilds artifacts/ from circuits/policy with the pinned toolchain (DECISIONS D-081):
#   nargo 1.0.0, bb 6.0.0. Run in WSL/Linux: bash circuits/policy-js/scripts/build-artifacts.sh
# --check rebuilds into a temp dir and fails if the committed artifacts differ.
# bb reads the vendored, hash-pinned CRS (artifacts/policy.crs, D-086) through --crs_path, so it
# never downloads one from Aztec's CDN or reads ~/.bb-crs.
set -euo pipefail

NARGO_PIN="1.0.0"
BB_PIN="6.0.0"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CIRCUIT="$HERE/../policy"
OUT="$HERE/artifacts"
[[ "${1:-}" == "--check" ]] && OUT="$(mktemp -d)"

nargo_version="$(nargo --version | sed -n 's/^nargo version = //p')"
bb_version="$(bb --version)"
[[ "$nargo_version" == "$NARGO_PIN" ]] || { echo "need nargo $NARGO_PIN, have $nargo_version" >&2; exit 1; }
[[ "$bb_version" == "$BB_PIN" ]] || { echo "need bb $BB_PIN, have $bb_version" >&2; exit 1; }

(cd "$CIRCUIT" && nargo compile --force)
mkdir -p "$OUT"
# Keep only what a prover/verifier needs: debug_symbols/file_map carry absolute local paths.
node -e '
  const fs = require("fs");
  const j = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const out = { noir_version: j.noir_version, hash: j.hash, abi: j.abi, bytecode: j.bytecode };
  fs.writeFileSync(process.argv[2], JSON.stringify(out, null, 2) + "\n");
' "$CIRCUIT/target/policy.json" "$OUT/policy.json"
VK_TMP="$(mktemp -d)"
CRS_TMP="$(mktemp -d)"
CRS="$HERE/artifacts/policy.crs"
echo "df8a55e03db6b4cc8930fc57717a15221911fecf71a92ad9cd5323d97e1f2c7b  $CRS" | sha256sum -c --quiet -
head -c 128 "$CRS" > "$CRS_TMP/bn254_g2.dat"
tail -c +129 "$CRS" > "$CRS_TMP/bn254_g1.dat"
bb write_vk -t noir-recursive -b "$CIRCUIT/target/policy.json" -o "$VK_TMP" --crs_path "$CRS_TMP" >/dev/null
cp "$VK_TMP/vk" "$OUT/policy.vk"
rm -rf "$VK_TMP" "$CRS_TMP"

if [[ "${1:-}" == "--check" ]]; then
  cmp "$OUT/policy.json" "$HERE/artifacts/policy.json"
  cmp "$OUT/policy.vk" "$HERE/artifacts/policy.vk"
  rm -rf "$OUT"
  echo "artifacts up to date"
else
  sha256sum "$OUT/policy.json" "$OUT/policy.vk"
fi
