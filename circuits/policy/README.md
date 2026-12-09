# `circuits/policy`: ZK password-policy circuit

Noir circuit for SPEC §12.3. A client proves that the password it registers meets the policy,
without sending it. The JS side (witness builder, NoirJS + bb.js prover, Node verifier, compiled
artifacts) lives in [`../policy-js`](../policy-js).

**Status (S28):** length, padding and `reg_binding` only. The blocklist non-membership part
(§12.3 constraints 2–3, public input `blocklist_root`) comes in S30. The server does not ask
for this proof yet; S30 wires it into registration.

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
| `min_len: u32` | public (1st) | minimum length in bytes, from the server's policy |
| `reg_binding: Field` | public (2nd) | ties the proof to one registration (SPEC §12.3) |

1. `len <= 256` and `len >= min_len`.
2. Every byte at index `>= len` is zero (no hidden bytes in the padding).
3. Every byte at index `< len` is non-zero (D-081). OpaqueString output never contains U+0000.
   Without this check, a 3-byte password could claim `len = 8` by counting its own padding.
4. `reg_binding != 0`, so the compiler cannot drop it, and a proof for one registration does
   not verify for another.

The verifier builds the public inputs from its own values: the policy's `min_len` and the
`reg_binding` it computed. It uses the committed verification key, never one sent by the
client (`policy-js/src/verifier.ts`).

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
# Noir tests (WSL/Linux)
cd circuits/policy && nargo fmt --check && nargo test

# Rebuild the committed artifacts (policy.json without debug info/local paths, policy.vk)
bash circuits/policy-js/scripts/build-artifacts.sh
bash circuits/policy-js/scripts/build-artifacts.sh --check   # fails if they are stale

# JS: unit tests (Node prove + verify) and the browser test (Chromium proves, Node verifies)
pnpm --filter @unsaid/policy-circuit test
pnpm --filter @unsaid/policy-circuit e2e
```

The first proof on a machine downloads the Barretenberg CRS from `crs.aztec-cdn.foundation`.
Node caches it in `~/.bb-crs`; the browser caches it in IndexedDB. `pnpm -r test` therefore
needs network access the first time.

## Size and proving time (S28)

Circuit: 2,571 ACIR opcodes, 5,123 gates (`bb gates`). Proof: 14,656 bytes. VK: 3,680 bytes.

Measured on 2026-12-09, AMD Ryzen 5 5600H (6 cores / 12 threads), 7 GB RAM, Windows 11:

| Where | Threads | Cold (first proof: CRS fetch + WASM compile) | Warm |
|---|---|---|---|
| Chromium (Playwright), cross-origin isolated | 1 | 17.0 s | 1.45 s |
| Chromium (Playwright), cross-origin isolated | 4 | 10.9 s | 1.41 s |
| Node 22 (bb.js WASM, no worker) | default | 10.4 s | 1.8–2.4 s (3 runs) |
| native `bb prove` (WSL2) | 12 | — | 0.19 s |

Witness generation (NoirJS) is included in the browser numbers. Cold time depends mostly on
the network: across three e2e runs it ranged from 10.9 s to 26.6 s, while warm stayed at
1.1–1.5 s. S30's Poseidon2 and Merkle constraints will add to the gate count, so re-measure
there.
