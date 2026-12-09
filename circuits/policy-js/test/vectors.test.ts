import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { BLOCKLIST_ROOT, BlocklistTree } from '../src/index.js';
import { committedBlock, TREE_FILE, vectorBlock } from '../scripts/vectors.js';

/** `nargo fmt` may re-wrap the arrays: compare without whitespace and trailing commas. */
const squash = (s: string) => s.replace(/\s+/g, '').replace(/,\]/g, ']');

test('the Noir test vectors in circuits/policy are up to date with the blocklist', async () => {
  const tree = await BlocklistTree.load(new Uint8Array(readFileSync(TREE_FILE)), BLOCKLIST_ROOT);
  try {
    assert.equal(squash(committedBlock()), squash(vectorBlock(tree)));
  } finally {
    tree.destroy();
  }
});
