#!/usr/bin/env bash
# Runs the ProVerif models (S32) and checks every RESULT line against expected.txt.
# Uses `proverif` from PATH (opam install proverif.2.05), else the Docker image built from
# formal/Dockerfile:  docker build -t unsaid-proverif formal/
# Full logs, attack traces included, go to formal/out/.
set -euo pipefail
cd "$(dirname "$0")"

if command -v proverif >/dev/null 2>&1; then
  pv() { proverif "$@"; }
else
  host_dir=$(pwd -W 2>/dev/null || pwd)   # Git Bash on Windows needs the drive path
  pv() { MSYS_NO_PATHCONV=1 docker run --rm -v "$host_dir:/models" unsaid-proverif "$@"; }
fi

models=(login-open login-tls login-tls-leak)
mkdir -p out
: > out/results.txt
for m in "${models[@]}"; do
  start=$(date +%s)
  pv -lib schnorr.pvl "$m.pv" > "out/$m.log"
  echo "$m: $(( $(date +%s) - start )) s" >&2
  grep '^RESULT' "out/$m.log" | sed "s/^/$m: /" >> out/results.txt
done

# Negative controls: the open-network model run against a deliberately broken server.
# Each must lose the property it breaks, so the "true" results above are not vacuous.
#   no-origin-check   the server ignores client_binding -> agreement fails (cross-origin relay)
#   static-challenge  challenge_id and nonce are constants -> agreement and replay fail
mkdir -p out/controls
control() {   # control <name> <sed script>
  local name=$1 script=$2
  sed "$script" schnorr.pvl > "out/controls/$name.pvl"
  if cmp -s schnorr.pvl "out/controls/$name.pvl"; then
    echo "control $name: the substitution matched nothing" >&2; exit 1
  fi
  pv -lib "out/controls/$name.pvl" login-open.pv > "out/controls/$name.log"
  grep '^RESULT' "out/controls/$name.log" | sed "s/^/control-$name: /" >> out/results.txt
}
control no-origin-check 's/if b = bind_origin(o_srv) then (/if true then (/'
control static-challenge 's/^  new cid: bitstring;$/  let cid = no_action in/; s/^  new n: bitstring;$/  let n = no_action in/'

if diff -u expected.txt out/results.txt; then
  echo "formal: $(wc -l < out/results.txt) results, all match expected.txt"
else
  echo "formal: results differ from expected.txt (see diff above and out/*.log)" >&2
  exit 1
fi
