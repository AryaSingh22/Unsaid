import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import {
  BlocklistError,
  BlocklistHasher,
  buildBlocklist,
  leavesToBytes,
  merkleLevels,
  merkleRoot,
  parseHexLines,
  SENTINEL_HIGH,
  SENTINEL_LOW,
  sha256Hex,
  sortedLeaves,
  storedNodeCount,
  treeToBytes,
} from '../src/index.js';

const enc = new TextEncoder();
const FIXTURE = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111',
  '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  'shadow', 'master', '696969', 'mustang', '666666', 'qwertyuiop', '123321', '1234567890',
  'pässwörd', 'ключ', '🔑🔑🔑',
].map((s) => enc.encode(s));

let hasher: BlocklistHasher;
before(async () => {
  hasher = await BlocklistHasher.create();
});
after(() => hasher.destroy());

test('deterministic: the same input gives the same root and leaves file', async () => {
  const a = buildBlocklist(FIXTURE, hasher, 8);
  const other = await BlocklistHasher.create();
  try {
    const b = buildBlocklist(FIXTURE, other, 8);
    assert.equal(a.root, b.root);
    assert.equal(sha256Hex(leavesToBytes(a.leaves)), sha256Hex(leavesToBytes(b.leaves)));
  } finally {
    other.destroy();
  }
});

test('order and duplicates do not change the root', () => {
  const base = buildBlocklist(FIXTURE, hasher, 8);
  const shuffled = [...FIXTURE].reverse();
  [shuffled[3], shuffled[11]] = [shuffled[11]!, shuffled[3]!];
  const dup = [...FIXTURE, FIXTURE[0]!, FIXTURE[5]!];
  assert.equal(buildBlocklist(shuffled, hasher, 8).root, base.root);
  const d = buildBlocklist(dup, hasher, 8);
  assert.equal(d.root, base.root);
  assert.equal(d.entries, FIXTURE.length + 2);
  assert.equal(d.uniqueHashes, FIXTURE.length);
});

test('a different set gives a different root', () => {
  const base = buildBlocklist(FIXTURE, hasher, 8);
  assert.notEqual(buildBlocklist(FIXTURE.slice(1), hasher, 8).root, base.root);
  assert.notEqual(buildBlocklist(FIXTURE, hasher, 9).root, base.root);
});

test('leaves: sentinels at both ends, strictly increasing in between', () => {
  const { leaves } = buildBlocklist(FIXTURE, hasher, 8);
  assert.equal(leaves.length, FIXTURE.length + 2);
  assert.equal(leaves[0], SENTINEL_LOW);
  assert.equal(leaves[leaves.length - 1], SENTINEL_HIGH);
  for (let i = 1; i < leaves.length; i++) assert.ok(leaves[i - 1]! < leaves[i]!);
  // Every entry's hash is a leaf.
  for (const e of FIXTURE) assert.ok(leaves.includes(hasher.passwordHash(e)));
});

test('root equals a hand-built tree (depth 2) with p-1 padding', () => {
  const n = (l: bigint, r: bigint) => hasher.nodeHash(l, r);
  const h = hasher.passwordHash(enc.encode('password'));
  const leaves = sortedLeaves([h], 2); // [0, h, p-1] + one pad slot
  const expected = n(n(SENTINEL_LOW, h), n(SENTINEL_HIGH, SENTINEL_HIGH));
  assert.equal(merkleRoot(leaves, 2, n), expected);
  const levels = merkleLevels(leaves, 2, n);
  assert.deepEqual(levels[0], [SENTINEL_LOW, h, SENTINEL_HIGH, SENTINEL_HIGH]);
  assert.equal(levels.length, 3);
});

test('padding shortcut gives the same root as hashing every pair', () => {
  let calls = 0;
  const plain = (l: bigint, r: bigint) => {
    calls++;
    return hasher.nodeHash(l, r);
  };
  const leaves = sortedLeaves(FIXTURE.map((e) => hasher.passwordHash(e)), 6);
  const fast = merkleRoot(leaves, 6, plain);
  // Reference: full binary tree without the shortcut.
  let level = [...leaves];
  while (level.length < 64) level.push(SENTINEL_HIGH);
  while (level.length > 1) {
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hasher.nodeHash(level[i]!, level[i + 1]!));
    level = next;
  }
  assert.equal(fast, level[0]);
  assert.ok(calls < 63, `shortcut should skip padding pairs (made ${calls} calls)`);
});

test('capacity: too many leaves for the depth is an error', () => {
  const hashes = FIXTURE.slice(0, 7).map((e) => hasher.passwordHash(e)); // 7 + 2 = 9 > 8
  assert.throws(() => sortedLeaves(hashes, 3), BlocklistError);
  assert.equal(sortedLeaves(hashes.slice(0, 6), 3).length, 8);
});

test('an entry hash equal to a sentinel or outside the field is refused', () => {
  assert.throws(() => sortedLeaves([0n]), BlocklistError);
  assert.throws(() => sortedLeaves([SENTINEL_HIGH]), BlocklistError);
  assert.throws(() => sortedLeaves([SENTINEL_HIGH + 1n]), BlocklistError);
});

test('leaves file: 32 bytes per leaf, big-endian', () => {
  const bytes = leavesToBytes([SENTINEL_LOW, 0x0102n, SENTINEL_HIGH]);
  assert.equal(bytes.length, 96);
  assert.deepEqual([...bytes.slice(0, 32)], new Array(32).fill(0));
  assert.equal(bytes[62], 0x01);
  assert.equal(bytes[63], 0x02);
});

test('normalized hex file parsing is strict', () => {
  assert.deepEqual(parseHexLines('6162\nff\n'), [Uint8Array.from([0x61, 0x62]), Uint8Array.from([0xff])]);
  assert.deepEqual(parseHexLines(''), []);
  for (const bad of ['6162', '616\n', '\n', 'zz\n', '6162\n\n', 'AB\n']) {
    assert.throws(() => parseHexLines(bad), BlocklistError, JSON.stringify(bad));
  }
});

test('tree file: leaves first, then each level up to depth-1, padding and root left out', () => {
  const b = buildBlocklist(FIXTURE, hasher, 8);
  const n = b.leaves.length; // 29
  const bytes = treeToBytes(b.levels, n, 8);
  const counts = Array.from({ length: 8 }, (_, d) => storedNodeCount(n, d));
  assert.deepEqual(counts, [29, 15, 8, 4, 2, 1, 1, 1]);
  assert.equal(bytes.length, 32 * counts.reduce((a, c) => a + c, 0));
  // The leaves file is a prefix of the tree file.
  assert.deepEqual(bytes.subarray(0, 32 * n), leavesToBytes(b.leaves));
  // Level 1 starts right after the leaves and holds hash(leaf 0, leaf 1) first.
  const l1 = bytes.subarray(32 * n, 32 * n + 32);
  assert.deepEqual(l1, leavesToBytes([hasher.nodeHash(b.leaves[0]!, b.leaves[1]!)]));
  // The last stored node (level 7) and the level-7 padding give the root.
  const top = BigInt('0x' + Buffer.from(bytes.subarray(bytes.length - 32)).toString('hex'));
  let pad = SENTINEL_HIGH;
  for (let d = 0; d < 7; d++) pad = hasher.nodeHash(pad, pad);
  assert.equal(hasher.nodeHash(top, pad), b.root);
  assert.throws(() => treeToBytes(b.levels, n, 9), BlocklistError);
});
