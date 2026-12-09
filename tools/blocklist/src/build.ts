/** Blocklist build from normalized entries (SPEC §12.3, D-082). Pure and deterministic. */
import { createHash } from 'node:crypto';
import { BlocklistError, fieldToBytes } from './field.js';
import type { BlocklistHasher } from './hash.js';
import { DEFAULT_DEPTH, merkleLevels, sortedLeaves, storedNodeCount } from './tree.js';

/** Result of one build. */
export interface BlocklistBuild {
  /** Merkle root over the padded leaves. */
  root: bigint;
  /** Tree depth. */
  depth: number;
  /** Sorted leaves with both sentinels, before padding. */
  leaves: bigint[];
  /** Every tree level, padded leaves first and `[root]` last (see `merkleLevels`). */
  levels: bigint[][];
  /** Entries hashed (duplicates included). */
  entries: number;
  /** Distinct entry hashes (leaves without the two sentinels). */
  uniqueHashes: number;
}

/**
 * Hashes normalized entries (pack v1 + Poseidon2), deduplicates, sorts, adds the sentinels and
 * builds the tree. The output depends only on the *set* of entries, never on their order.
 */
export function buildBlocklist(
  entries: readonly Uint8Array[],
  hasher: BlocklistHasher,
  depth: number = DEFAULT_DEPTH,
): BlocklistBuild {
  const hashes = entries.map((e) => hasher.passwordHash(e));
  const leaves = sortedLeaves(hashes, depth);
  const levels = merkleLevels(leaves, depth, (l, r) => hasher.nodeHash(l, r));
  const root = (levels[depth] as bigint[])[0] as bigint;
  return { root, depth, leaves, levels, entries: entries.length, uniqueHashes: leaves.length - 2 };
}

/** The leaves file: each leaf as 32 bytes big-endian, in order, no padding slots. */
export function leavesToBytes(leaves: readonly bigint[]): Uint8Array {
  const out = new Uint8Array(leaves.length * 32);
  leaves.forEach((leaf, i) => out.set(fieldToBytes(leaf), i * 32));
  return out;
}

/**
 * The tree file (S30, D-083): for each level `0 .. depth - 1`, leaves first, the nodes whose
 * subtree holds at least one real leaf (`storedNodeCount`), 32 bytes big-endian each. The rest
 * of each level is the padding value of that level, which a reader derives with 1 hash per
 * level; the root is not stored. A client downloads the whole file, so the neighbours and paths
 * it reads reveal nothing about its password (`circuits/policy-js` `BlocklistTree`).
 */
export function treeToBytes(levels: readonly (readonly bigint[])[], leafCount: number, depth: number): Uint8Array {
  if (levels.length !== depth + 1) throw new BlocklistError('levels do not match depth');
  let total = 0;
  for (let d = 0; d < depth; d++) total += storedNodeCount(leafCount, d);
  const out = new Uint8Array(total * 32);
  let offset = 0;
  for (let d = 0; d < depth; d++) {
    const level = levels[d] as readonly bigint[];
    const n = storedNodeCount(leafCount, d);
    for (let j = 0; j < n; j++) {
      out.set(fieldToBytes(level[j] as bigint), offset);
      offset += 32;
    }
  }
  return out;
}

/** SHA-256, lowercase hex. */
export function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Parses the normalize step's output: one lowercase-hex entry per line. Strict. */
export function parseHexLines(text: string): Uint8Array[] {
  if (text === '') return [];
  if (!text.endsWith('\n')) throw new BlocklistError('normalized file must end with a newline');
  return text
    .slice(0, -1)
    .split('\n')
    .map((line, i) => {
      if (line.length === 0 || line.length % 2 !== 0 || !/^[0-9a-f]+$/.test(line)) {
        throw new BlocklistError(`normalized file: bad hex on line ${i + 1}`);
      }
      return Uint8Array.from(Buffer.from(line, 'hex'));
    });
}
