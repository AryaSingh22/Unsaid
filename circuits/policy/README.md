# `circuits/policy`: ZK password-policy circuit

Noir circuit for SPEC §12.3. A client proves that the password it registers is long enough and
not on the blocklist, without sending it. The JS side (witness builder, NoirJS + bb.js prover, Node verifier, compiled
artifacts) lives in [`../policy-js`](../policy-js).

**Status (S30):** complete for SPEC §12.3: length, blocklist non-membership and `reg_binding`.
`@unsaid/server` checks the proof on `POST /register` when `policy.requireProof` is on, and
`@unsaid/client` makes it inside its Web Worker when it has a `policy` option (D-083).

## What it proves, and what it does not (SPEC §12.4)

The proof shows that **the client knows *a* password that satisfies the policy**. It does
**not** prove that this is the password behind `X`: Argon2id cannot be proven in a circuit at
reasonable cost. A modified client can therefore make a proof for one strong password and
register another. The proof catches bugs in honest clients and makes the policy auditable. It
does not make the policy tamper-proof. Linking the two is listed as research in SPEC §18.

## Inputs and constraints

| Input | Visibility | Meaning |
|---|---|---|
| `pw: [u8; 256]` | private | OpaqueString-normalized password, UTF-8, zero-padded to 256 bytes |
| `len: u32` | private | password length **in bytes** |
| `low`, `high: Field` | private | the blocklist leaves just below and just above the password hash |
| `low_index: u32` | private | slot of `low`; `high` sits at `low_index + 1` |
| `low_path`, `high_path: [Field; 17]` | private | their Merkle siblings, leaf level first |
| `min_len: u32` | public (1st) | minimum length in **characters** (Unicode code points, D-083), from the server's policy |
| `blocklist_root: Field` | public (2nd) | root of the blocklist tree the server trusts (`tools/blocklist/root.json`) |
| `reg_binding: Field` | public (3rd) | ties the proof to one registration (SPEC §12.3) |

1. `len <= 256`. Every byte at index `>= len` is zero (no hidden bytes in the padding), and
   every byte at index `< len` is non-zero (D-081: OpaqueString output never contains U+0000,
   and without this a 3-byte password could claim `len = 8` by counting its own padding).
2. The password has at least `min_len` characters. The circuit counts the bytes before `len` that
   are not UTF-8 continuation bytes (`10xxxxxx`), so `pässwörd` counts as 8, not 10 (D-083).
3. `h = Poseidon2(pack(pw, len))`, from the [`blocklist_hash`](../blocklist_hash) library that the
   blocklist builder is checked against (D-082).
4. `low < h < high` (`Field::lt`, canonical integer order), `low_index < 2^17 − 1`, and both
   leaves hash up to `blocklist_root` along their paths, at `low_index` and `low_index + 1`.
   The leaves are sorted with sentinels `0` and `p − 1`, so a hash strictly between two adjacent
   leaves is not a leaf: the password is not on the list. A blocklisted password's hash *is* a
   leaf, so no adjacent pair can bracket it.
5. `reg_binding != 0`, so the compiler cannot drop it, and a proof for one registration does
   not verify for another.

`reg_binding = Field(SHA-256(JCS(registration body without policy_proof))[0..31])`
(`policy-js/src/binding.ts`). The verifier builds the public inputs from its own values: the
policy's `min_len`, its blocklist root and the `reg_binding` it computed from the body it
received. It uses the committed verification key, never one sent by the client
(`policy-js/src/verifier.ts`).

## Witness: the tree file

The prover finds `low`, `high` and their paths in `tools/blocklist/out/tree.bin` (every
non-padding node of levels 0…16, 6.4 MB, D-083). It downloads the **whole** file, so nothing it
fetches depends on the password, and checks both paths against the expected root before proving.
A wrong file only makes proving fail (`policy-js/src/tree.ts`).

## Toolchain (pinned, D-081)

| Tool | Version | Install |
|---|---|---|
| `nargo` / `noirc` | 1.0.0 (`275d3ab`) | `noirup -v 1.0.0` |
| `bb` (Barretenberg CLI) | 6.0.0 | `bbup` (resolves 6.0.0 for nargo 1.0.0) |
| `@noir-lang/noir_js` | 1.0.0 | `circuits/policy-js/package.json` |
| `@aztec-foundation/bb.js` | 6.0.0 | `circuits/policy-js/package.json` (bb.js moved to this npm scope; `@aztec/bb.js` stops at 5.x) |

Proof system: UltraHonk, `verifierTarget: 'noir-recursive'` (Poseidon2 transcript,
**zero-knowledge on**). Prover and verifier both use this value. A `-no-zk` target would leak
information about the password.

## Commands

```bash
# The tree file the tests and the prover need (needs cargo)
pnpm --filter @unsaid/blocklist build-list

# Noir tests (WSL/Linux); the blocklist vectors come from the real tree
cd circuits/policy && nargo fmt --check && nargo test
pnpm --filter @unsaid/policy-circuit vectors   # regenerate them after a blocklist change, then nargo fmt

# Rebuild the committed artifacts (policy.json without debug info/local paths, policy.vk)
bash circuits/policy-js/scripts/build-artifacts.sh
bash circuits/policy-js/scripts/build-artifacts.sh --check   # fails if they are stale

# JS: unit tests (tree, binding, Node prove + verify) and the browser test (Chromium proves, Node verifies)
pnpm --filter @unsaid/policy-circuit test
pnpm --filter @unsaid/policy-circuit e2e
```

The first proof on a machine downloads the Barretenberg CRS from `crs.aztec-cdn.foundation`.
Node caches it in `~/.bb-crs`; the browser caches it in IndexedDB. `pnpm -r test` therefore
needs network access the first time.

## Size and proving time (S30)

Circuit: 4,179 ACIR opcodes, 14,039 gates (`bb gates`; S28's length-only circuit had 5,123).
Proof: 14,656 bytes (unchanged). The ZK proof size is fixed and does not grow with the circuit.

Measured on 2026-12-09, AMD Ryzen 5 5600H (6 cores / 12 threads), 7 GB RAM, Windows 11, with
Chromium under Playwright, cross-origin isolated. Times include fetching the tree file from the local dev
server, witness generation (NoirJS) and proving:

| Threads | Cold (first proof: CRS fetch, WASM compile, tree download) | Warm |
|---|---|---|
| 1 | 23.5 s | 3.65 s |
| 4 | 12.6 s | 1.47 s |

S28's length-only circuit took 1.41–1.45 s warm. Cold time depends mostly on the network (the
CRS comes from Aztec's CDN, D-081).
