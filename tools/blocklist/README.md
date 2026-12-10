# `tools/blocklist`: blocklist builder for the policy circuit

Builds the common-password blocklist that `circuits/policy` proves non-membership against
(SPEC §12.3). Decision records: D-082, D-083 (tree file).

## Pipeline

1. **Source.** `data/xato-net-10-million-passwords-100000.txt`: the SecLists top-100,000 list
   (MIT; data released to the public domain by Mark Burnett). License and provenance are in
   [`data/LICENSE.md`](data/LICENSE.md). `data/source.json` pins its SHA-256, and the builder
   refuses a file that does not match.
2. **Normalize** (Rust, [`normalize/`](normalize)). `unsaid_core::normalize_password`
   (OpaqueString, SPEC §5) is the same function the client and server use. Entries that cannot
   be passwords (empty, over 256 bytes, disallowed code points) are counted and skipped.
3. **Hash** (TypeScript, `src/hash.ts`). pack v1 + Poseidon2, identical to
   [`circuits/blocklist_hash`](../../circuits/blocklist_hash):
   - the password is zero-padded to 256 bytes and cut into 9 chunks of 31 bytes, each read as
     a big-endian integer (bytes past 255 count as zero); `len` is appended as the 10th element;
   - `h = Poseidon2(those 10 elements)`, using Barretenberg's sponge (bb.js `poseidon2Hash`,
     `@aztec-foundation/bb.js` 6.0.0, D-081).
4. **Sort.** The distinct hashes go in ascending order, with sentinels `0` first and `p − 1`
   last (`p` is the BN254 scalar field modulus).
5. **Merkle tree.** Depth 17 (131,072 slots). Unused slots hold `p − 1`, and every node is
   `Poseidon2([left, right])`. A password is off the list if and only if its hash falls strictly
   between two adjacent leaves. Padding never opens such a gap.
6. **Export.** `root.json` (committed) holds the root, counts, the SHA-256 of the leaves and
   tree files, and the source pin. `out/leaves.bin` (gitignored, 3.2 MB) holds the leaves, 32
   bytes each, big-endian and ascending, sentinels included, padding not. `out/tree.bin`
   (gitignored, 6.4 MB, D-083) is what clients download to build their witness: for levels
   0…16, leaves first, the first `ceil(leafCount / 2^level)` nodes of each level (32 bytes BE).
   The rest of each level is padding (one hash per level), and the root is not stored. Its
   first 3.2 MB equal `leaves.bin`. Serve it as a static file; clients fetch it whole.

Current build: 100,000 lines → 99,999 entries (one line is empty) → 99,999 distinct hashes →
100,001 leaves. Root `0x0ae78f30e198419334fdaf612a71287f4ea56dbb810d4f602d3bf5f7150c25e7`.

**Relevance by policy length (R7 M1, accepted for v0.1).** The list is a top-100k of common
passwords, and common passwords are short: only **72** entries have 15 or more characters, while
39,329 have 8 or more. At the default `min_len` of 15 (password as the only factor) the length
check already rejects almost everything on the list, and the proof (about 8,900 of the circuit's
14,039 gates, plus the 6.4 MB `tree.bin` download) screens out 72 further passwords. At `min_len` 8
(a deployment with a second factor) it screens out tens of thousands. SPEC §12.1's "blocklist
screening is mandatory" is met in letter at 15 and in spirit at 8. Roadmap: rebuild from a larger
corpus filtered to entries of 8 or more code points; a million-scale list still fits depth 20, at
the cost of a new root, a new VK (and CRS size, D-086) and a D-entry.

## npm package (S35b, D-097)

`@unsaid/blocklist` on npm is the library (`dist/`: field, hash, tree, build) and the built list:
`@unsaid/blocklist/root.json` and `@unsaid/blocklist/tree.bin` (the `out/tree.bin` above, which
`prepack` refuses unless its SHA-256 equals `treeSha256` in `root.json`). Serve `tree.bin` as a
static file and give its URL to `@unsaid/client`'s `policy.treeUrl`. The CLI, the source list and
the Rust normalizer stay in the repository: rebuild with the commands below.

## Commands

```bash
pnpm --filter @unsaid/blocklist build-list   # needs cargo; writes out/ (leaves.bin, tree.bin) and root.json
pnpm --filter @unsaid/blocklist check        # rebuild in a temp dir; fails unless root.json is identical
pnpm --filter @unsaid/blocklist test         # unit tests + the Noir/TS cross-check (NoirJS)
pnpm --filter @unsaid/blocklist vectors      # regenerate the nargo test vectors in circuits/blocklist_hash
cargo test -p unsaid-blocklist-normalize
# WSL/Linux with nargo 1.0.0:
cd circuits/blocklist_hash && nargo fmt --check && nargo test
bash tools/blocklist/scripts/build-artifacts.sh --check
```

The output depends only on the set of normalized entries: their order and any duplicates do
not change it, and no timestamps are recorded. Two builds give byte-identical `root.json`,
`leaves.bin` and `tree.bin` (`check`). The build takes about 17 s on a Ryzen 5 5600H (bb.js WASM). The first
run also compiles the Rust helper.

## Cross-check (Noir == TypeScript)

- `test/crosscheck.test.ts` runs the compiled `circuits/blocklist_hash_check` program
  (`artifacts/blocklist_hash_check.json`, committed and rebuilt by `scripts/build-artifacts.sh`)
  with NoirJS. It compares the library's `password_hash` and `node_hash` with bb.js for the
  samples in `src/vectors.ts` (chunk boundaries 31/32 and 248/249, 256 bytes, multi-byte UTF-8)
  and for the first entries of the real list.
- `circuits/blocklist_hash` has `nargo test` vectors whose expected values come from bb.js. A
  test checks that they are up to date.

The entries are public blocklist data. The tools still never print them, only counts and
hashes.
