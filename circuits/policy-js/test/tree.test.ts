import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { after, before, test } from 'node:test';
import {
  BLOCKLIST_DEPTH,
  BLOCKLIST_ROOT,
  BLOCKLIST_TREE_SHA256,
  BlocklistTree,
  BlocklistTreeError,
  BN254_FR_MODULUS,
  TREE_DEPTH,
} from '../src/index.js';
import { TREE_FILE } from '../scripts/vectors.js';

const enc = new TextEncoder();
let bytes: Uint8Array;
let tree: BlocklistTree;

before(async () => {
  assert.ok(existsSync(TREE_FILE), 'tools/blocklist/out/tree.bin missing: run `pnpm --filter @unsaid/blocklist build-list`');
  bytes = new Uint8Array(readFileSync(TREE_FILE));
  tree = await BlocklistTree.load(bytes, BLOCKLIST_ROOT);
});
after(() => tree.destroy());

test('the tree file is the one root.json pins, for the depth the circuit is compiled for', () => {
  assert.equal(createHash('sha256').update(bytes).digest('hex'), BLOCKLIST_TREE_SHA256);
  assert.equal(BLOCKLIST_DEPTH, TREE_DEPTH);
  assert.equal(tree.leafCount, 100001);
});

test('a password off the list gets adjacent neighbours that bracket its hash', () => {
  const pw = enc.encode('correct horse battery staple');
  const h = tree.passwordHash(pw);
  const w = tree.witnessFor(pw);
  assert.ok(w !== null);
  assert.ok(w.low < h && h < w.high);
  assert.equal(tree.indexOfLeaf(w.low), w.lowIndex);
  assert.equal(tree.indexOfLeaf(w.high), w.lowIndex + 1);
  assert.equal(w.lowPath.length, TREE_DEPTH);
});

test('every blocklisted password sampled has no witness', () => {
  const lines = ['password', '123456', 'qwerty', 'dragon', 'letmein', 'iloveyou'];
  for (const s of lines) assert.equal(tree.witnessFor(enc.encode(s)), null, s);
});

test('the sentinels: hashes 0 and p-1 are leaves, 1 and p-2 have neighbours', () => {
  assert.equal(tree.witnessForHash(0n), null);
  assert.equal(tree.witnessForHash(BN254_FR_MODULUS - 1n), null);
  assert.equal(tree.witnessForHash(1n)?.lowIndex, 0);
  assert.equal(tree.witnessForHash(BN254_FR_MODULUS - 2n)?.lowIndex, tree.leafCount - 2);
});

test('a tree file that does not lead to the expected root is refused', async () => {
  const other = await BlocklistTree.load(bytes, BLOCKLIST_ROOT + 1n);
  try {
    assert.throws(() => other.witnessFor(enc.encode('correct horse battery staple')), BlocklistTreeError);
  } finally {
    other.destroy();
  }
  const tampered = bytes.slice();
  // Flip a byte in the upper levels (every path crosses level 16).
  tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 1;
  const bad = await BlocklistTree.load(tampered, BLOCKLIST_ROOT);
  try {
    assert.throws(() => bad.witnessFor(enc.encode('correct horse battery staple')), BlocklistTreeError);
  } finally {
    bad.destroy();
  }
});

test('a file of impossible size is refused', async () => {
  await assert.rejects(BlocklistTree.load(bytes.subarray(0, bytes.length - 32), BLOCKLIST_ROOT), BlocklistTreeError);
  await assert.rejects(BlocklistTree.load(bytes.subarray(0, 31), BLOCKLIST_ROOT), BlocklistTreeError);
  await assert.rejects(BlocklistTree.load(new Uint8Array(0), BLOCKLIST_ROOT), BlocklistTreeError);
});

test('a tree file with an injected leaf equal to the hash is refused, not reported as blocklisted (R7 M2)', async () => {
  const pw = enc.encode('correct horse battery staple');
  const h = tree.passwordHash(pw);
  const w = tree.witnessFor(pw);
  assert.ok(w !== null);
  // Overwrite the `high` leaf (slot lowIndex + 1, level 0 starts the file) with h: still sorted.
  const forged = bytes.slice();
  forged.set(Buffer.from(h.toString(16).padStart(64, '0'), 'hex'), (w.lowIndex + 1) * 32);
  const bad = await BlocklistTree.load(forged, BLOCKLIST_ROOT);
  try {
    assert.throws(() => bad.witnessForHash(h), BlocklistTreeError);
  } finally {
    bad.destroy();
  }
});
