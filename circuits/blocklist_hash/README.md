# `circuits/blocklist_hash`: password packing and Poseidon2 hashing (Noir library)

The one definition of the blocklist hash (SPEC §12.3 constraint 2, D-082). `tools/blocklist`
hashes every entry with its TypeScript twin, and `circuits/policy` imports this library (S30, D-083).

- `pack(pw, len)`: 9 big-endian 31-byte chunks of the zero-padded 256-byte password, then `len`.
- `password_hash(pw, len) = poseidon2_hash(pack(pw, len))`, the leaf value.
- `node_hash(left, right) = poseidon2_hash([left, right])`, the Merkle inner node.
- `poseidon2_hash`: Barretenberg's Poseidon2 sponge (rate 3, capacity seeded with `N · 2^64`),
  built on the compiler's `std::hash::poseidon2_permutation` black box. Noir 1.0.0's stdlib has
  no sponge, and this avoids an unpinnable git dependency (D-082).

The functions do not constrain `len`; `circuits/policy` `check_length` does.

`circuits/blocklist_hash_check` is a test-only program that returns these values, so
`tools/blocklist/test/crosscheck.test.ts` can compare them with bb.js through NoirJS.

```bash
nargo fmt --check && nargo test     # Noir 1.0.0 (D-081)
```
