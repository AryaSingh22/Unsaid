/**
 * Sorted leaves with sentinels and the fixed-depth Merkle tree (SPEC §12.3, D-082).
 *
 * Leaves: `0`, the distinct entry hashes in ascending order, `p − 1`; the remaining slots up to
 * `2^depth` are filled with `p − 1`. A password hash `h` is off the list iff there is an index
 * `i` with `leaf[i] < h < leaf[i+1]` (S30 proves this). Padding never opens a gap: no field
 * element lies strictly between `p − 1` and `p − 1`.
 */
import { BlocklistError, BN254_FR_MODULUS, isField } from './field.js';

/** Default tree depth (SPEC §12.3): 2^17 = 131,072 leaf slots. */
export const DEFAULT_DEPTH = 17;
/** Low sentinel, leaf 0. */
export const SENTINEL_LOW = 0n;
/** High sentinel, and the padding value, `p − 1`. */
export const SENTINEL_HIGH = BN254_FR_MODULUS - 1n;

/** An inner-node hash function, `(left, right) -> parent`. */
export type NodeHash = (left: bigint, right: bigint) => bigint;

/** Deduplicates and sorts entry hashes and adds the sentinels. Throws if they do not fit. */
export function sortedLeaves(hashes: Iterable<bigint>, depth: number = DEFAULT_DEPTH): bigint[] {
  checkDepth(depth);
  const unique = new Set<bigint>();
  for (const h of hashes) {
    if (!isField(h)) throw new BlocklistError('hash is not a canonical field element');
    if (h === SENTINEL_LOW || h === SENTINEL_HIGH) {
      throw new BlocklistError('an entry hashes to a sentinel value');
    }
    unique.add(h);
  }
  const sorted = [...unique].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const leaves = [SENTINEL_LOW, ...sorted, SENTINEL_HIGH];
  if (leaves.length > 2 ** depth) {
    throw new BlocklistError(`${leaves.length} leaves do not fit a depth-${depth} tree`);
  }
  return leaves;
}

/**
 * All tree levels, leaves (padded to `2^depth` with `p − 1`) first and `[root]` last.
 * Padding-only subtrees are hashed once per level and reused.
 */
export function merkleLevels(leaves: readonly bigint[], depth: number, nodeHash: NodeHash): bigint[][] {
  checkDepth(depth);
  const size = 2 ** depth;
  if (leaves.length === 0 || leaves.length > size) {
    throw new BlocklistError(`leaf count must be 1..=${size}`);
  }
  let level = [...leaves];
  while (level.length < size) level.push(SENTINEL_HIGH);
  const levels = [level];
  let pad = SENTINEL_HIGH;
  for (let d = 0; d < depth; d++) {
    const padParent = nodeHash(pad, pad);
    const next: bigint[] = new Array<bigint>(level.length / 2);
    for (let i = 0; i < next.length; i++) {
      const l = level[2 * i] as bigint;
      const r = level[2 * i + 1] as bigint;
      next[i] = l === pad && r === pad ? padParent : nodeHash(l, r);
    }
    levels.push(next);
    level = next;
    pad = padParent;
  }
  return levels;
}

/** Merkle root of `leaves` padded to `2^depth`. */
export function merkleRoot(leaves: readonly bigint[], depth: number, nodeHash: NodeHash): bigint {
  const levels = merkleLevels(leaves, depth, nodeHash);
  return (levels[levels.length - 1] as bigint[])[0] as bigint;
}

/**
 * Nodes stored at `level` in the tree file (D-083): those whose subtree holds at least one of the
 * `leafCount` real leaves, `ceil(leafCount / 2^level)`. The rest of the level is padding.
 */
export function storedNodeCount(leafCount: number, level: number): number {
  return Math.ceil(leafCount / 2 ** level);
}

function checkDepth(depth: number): void {
  if (!Number.isInteger(depth) || depth < 1 || depth > 24) {
    throw new BlocklistError('depth must be an integer in 1..=24');
  }
}
