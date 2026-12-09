/**
 * Reads the blocklist tree file (`tools/blocklist/out/tree.bin`, D-083) and builds the
 * blocklist part of the witness: the leaves just below and above the password hash, and their
 * Merkle paths. Browser- and Node-safe.
 *
 * The client downloads the whole file and looks everything up locally, so nothing it fetches
 * depends on the password (a per-index request would reveal where its hash falls in the list).
 * The file is not trusted: both paths are checked against the root the caller expects (the
 * server's), so a wrong or tampered file only makes proving fail, it cannot make a proof pass.
 */
import { BlocklistHasher } from '@unsaid/blocklist/hash';
import { BN254_FR_MODULUS, LEAF_SLOTS, TREE_DEPTH, type BlocklistWitness } from './inputs.js';

/** The padding value of the leaf level, and the high sentinel: `p − 1`. */
const PAD_LEAF = BN254_FR_MODULUS - 1n;

/** Thrown when the tree file is malformed or does not match the expected root. */
export class BlocklistTreeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BlocklistTreeError';
  }
}

/** Nodes stored at `level` for `leafCount` real leaves: `ceil(leafCount / 2^level)`. */
function storedNodeCount(leafCount: number, level: number): number {
  return Math.ceil(leafCount / 2 ** level);
}

function totalNodes(leafCount: number): number {
  let total = 0;
  for (let d = 0; d < TREE_DEPTH; d++) total += storedNodeCount(leafCount, d);
  return total;
}

/** The leaf count whose file holds exactly `nodes` nodes (the total grows strictly with it). */
function leafCountFor(nodes: number): number {
  let lo = 2;
  let hi = LEAF_SLOTS;
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (totalNodes(mid) < nodes) lo = mid + 1;
    else hi = mid;
  }
  if (totalNodes(lo) !== nodes) throw new BlocklistTreeError('tree file has an impossible size');
  return lo;
}

/** The blocklist tree, loaded from its file. Holds a bb.js instance: call `destroy()`. */
export class BlocklistTree {
  private constructor(
    private readonly bytes: Uint8Array,
    /** Number of real leaves (sentinels included). */
    readonly leafCount: number,
    private readonly offsets: readonly number[],
    private readonly pads: readonly bigint[],
    /** The root every path is checked against. */
    readonly root: bigint,
    private readonly hasher: BlocklistHasher,
  ) {}

  /**
   * Parses `bytes` (the tree file) for the expected `root`. Throws `BlocklistTreeError` if the
   * size is impossible; a file that does not match `root` fails later, in `witnessFor`.
   */
  static async load(bytes: Uint8Array, root: bigint): Promise<BlocklistTree> {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length % 32 !== 0) {
      throw new BlocklistTreeError('tree file must be a non-empty multiple of 32 bytes');
    }
    const leafCount = leafCountFor(bytes.length / 32);
    const offsets: number[] = [];
    let offset = 0;
    for (let d = 0; d < TREE_DEPTH; d++) {
      offsets.push(offset);
      offset += storedNodeCount(leafCount, d);
    }
    const hasher = await BlocklistHasher.create();
    const pads: bigint[] = [PAD_LEAF];
    for (let d = 1; d < TREE_DEPTH; d++) {
      const below = pads[d - 1] as bigint;
      pads.push(hasher.nodeHash(below, below));
    }
    return new BlocklistTree(bytes, leafCount, offsets, pads, root, hasher);
  }

  /** The node at `level`, position `j`: stored, or the level's padding value. */
  private node(level: number, j: number): bigint {
    if (j >= storedNodeCount(this.leafCount, level)) return this.pads[level] as bigint;
    const start = ((this.offsets[level] as number) + j) * 32;
    let v = 0n;
    for (let i = start; i < start + 32; i++) v = (v << 8n) | BigInt(this.bytes[i] ?? 0);
    if (v >= BN254_FR_MODULUS) throw new BlocklistTreeError('tree file holds a non-canonical value');
    return v;
  }

  /** The siblings of slot `index`, leaf level first. */
  private path(index: number): bigint[] {
    const out: bigint[] = [];
    for (let d = 0; d < TREE_DEPTH; d++) out.push(this.node(d, Math.floor(index / 2 ** d) ^ 1));
    return out;
  }

  /** The root reached from `leaf` at `index` along `path`, as the circuit computes it. */
  private rootFrom(leaf: bigint, index: number, path: readonly bigint[]): bigint {
    let node = leaf;
    for (let d = 0; d < TREE_DEPTH; d++) {
      const sibling = path[d] as bigint;
      node = Math.floor(index / 2 ** d) % 2 === 1 ? this.hasher.nodeHash(sibling, node) : this.hasher.nodeHash(node, sibling);
    }
    return node;
  }

  /** The password hash the circuit computes: `Poseidon2(pack(pw, len))`. */
  passwordHash(password: Uint8Array): bigint {
    return this.hasher.passwordHash(password);
  }

  /**
   * The neighbours of hash `h` and their paths, or `null` if `h` is a leaf (the password is on
   * the blocklist). Throws `BlocklistTreeError` if the file does not lead to `root`: the paths
   * are checked for the neighbours and, before answering "on the list", for the matching leaf
   * (R7 M2), so a stale or hostile file cannot make the client refuse a password.
   */
  witnessForHash(h: bigint): BlocklistWitness | null {
    // First slot whose leaf is >= h. Leaf 0 is 0 and the last real leaf is p − 1.
    let lo = 0;
    let hi = this.leafCount - 1;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (this.node(0, mid) < h) lo = mid + 1;
      else hi = mid;
    }
    const at = this.node(0, lo);
    if (at === h || lo === 0) {
      if (this.rootFrom(at, lo, this.path(lo)) !== this.root) {
        throw new BlocklistTreeError('tree file does not match the expected blocklist root');
      }
      return null;
    }
    const lowIndex = lo - 1;
    const witness: BlocklistWitness = {
      low: this.node(0, lowIndex),
      high: at,
      lowIndex,
      lowPath: this.path(lowIndex),
      highPath: this.path(lo),
    };
    if (!(witness.low < h && h < witness.high)) throw new BlocklistTreeError('tree file leaves are not sorted');
    if (
      this.rootFrom(witness.low, lowIndex, witness.lowPath) !== this.root ||
      this.rootFrom(witness.high, lo, witness.highPath) !== this.root
    ) {
      throw new BlocklistTreeError('tree file does not match the expected blocklist root');
    }
    return witness;
  }

  /** `witnessForHash` of the password's hash. */
  witnessFor(password: Uint8Array): BlocklistWitness | null {
    return this.witnessForHash(this.passwordHash(password));
  }

  /**
   * The witness for slot pair (`lowIndex`, `lowIndex + 1`) whatever the password: for tests and
   * vector generation only (it lets a test hand the circuit a deliberately wrong witness).
   */
  witnessAt(lowIndex: number, highIndex: number = lowIndex + 1): BlocklistWitness {
    return {
      low: this.node(0, lowIndex),
      high: this.node(0, highIndex),
      lowIndex,
      lowPath: this.path(lowIndex),
      highPath: this.path(highIndex),
    };
  }

  /** Slot of leaf value `v`, or -1. Tests and vector generation only. */
  indexOfLeaf(v: bigint): number {
    let lo = 0;
    let hi = this.leafCount - 1;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (this.node(0, mid) < v) lo = mid + 1;
      else hi = mid;
    }
    return this.node(0, lo) === v ? lo : -1;
  }

  /** Stops the bb.js instance. */
  destroy(): void {
    this.hasher.destroy();
  }
}
