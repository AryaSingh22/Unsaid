/**
 * The committed blocklist (`tools/blocklist/root.json`, D-082): the root a verifier trusts by
 * default and the tree depth the circuit is compiled for.
 */
import rootJson from '@unsaid/blocklist/root.json' with { type: 'json' };

/** Root of the committed blocklist tree. */
export const BLOCKLIST_ROOT: bigint = BigInt(rootJson.root);

/** Depth recorded by the builder; `circuits/policy` is compiled for `TREE_DEPTH` (a test checks they agree). */
export const BLOCKLIST_DEPTH: number = rootJson.depth;

/** SHA-256 (hex) of the tree file the builder wrote (`out/tree.bin`). */
export const BLOCKLIST_TREE_SHA256: string = rootJson.treeSha256;
