import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import {
  BlocklistError,
  BlocklistHasher,
  BN254_FR_MODULUS,
  bytesToField,
  fieldHex,
  fieldToBytes,
  packPassword,
} from '../src/index.js';

let hasher: BlocklistHasher;
before(async () => {
  hasher = await BlocklistHasher.create();
});
after(() => hasher.destroy());

test('poseidon2 matches the Noir sponge known answers', () => {
  // Same values as circuits/blocklist_hash `sponge_matches_barretenberg_*`.
  assert.equal(
    fieldHex(hasher.poseidon2([1n, 2n])),
    '0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383',
  );
  assert.equal(
    fieldHex(hasher.poseidon2([1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n, 10n])),
    '0x1cf91a7e72341f2804e3a5dd7c7e2b05cb27beb864104a26a4c6c39738b52947',
  );
});

test('pack v1 layout: 9 big-endian 31-byte chunks, then len', () => {
  const pw = new Uint8Array(256).fill(0x61);
  pw[0] = 0x01;
  pw[30] = 0x02;
  pw[31] = 0x03;
  pw[255] = 0x04;
  const p = packPassword(pw);
  assert.equal(p.length, 10);
  assert.equal(p[0]! >> 240n, 1n);
  assert.equal(p[0]! & 0xffn, 2n);
  assert.equal(p[1]! >> 240n, 3n);
  // Chunk 8 holds bytes 248..255 then 23 zero bytes.
  assert.equal(p[8]! & ((1n << 184n) - 1n), 0n);
  assert.equal((p[8]! >> 184n) & 0xffn, 4n);
  assert.equal(p[9], 256n);
  for (const e of p) assert.ok(e < 1n << 248n);
});

test('pack: short password zero-pads, len distinguishes', () => {
  const p = packPassword(new TextEncoder().encode('ab'));
  assert.equal(p[0], (0x61n << 240n) | (0x62n << 232n));
  assert.deepEqual(p.slice(1, 9), new Array(8).fill(0n));
  assert.equal(p[9], 2n);
});

test('pack rejects what the circuit rejects', () => {
  assert.throws(() => packPassword(new Uint8Array(0)), BlocklistError);
  assert.throws(() => packPassword(new Uint8Array(257).fill(1)), BlocklistError);
  assert.throws(() => packPassword(Uint8Array.from([0x61, 0, 0x62])), BlocklistError);
});

test('different passwords give different hashes; same password the same hash', () => {
  const enc = new TextEncoder();
  const a = hasher.passwordHash(enc.encode('password'));
  assert.equal(a, hasher.passwordHash(enc.encode('password')));
  assert.notEqual(a, hasher.passwordHash(enc.encode('Password')));
  assert.notEqual(a, hasher.passwordHash(enc.encode('password ')));
});

test('field encoding is strict', () => {
  assert.equal(bytesToField(fieldToBytes(BN254_FR_MODULUS - 1n)), BN254_FR_MODULUS - 1n);
  assert.throws(() => fieldToBytes(BN254_FR_MODULUS), BlocklistError);
  assert.throws(() => fieldToBytes(-1n), BlocklistError);
  assert.throws(() => bytesToField(new Uint8Array(31)), BlocklistError);
  assert.throws(() => bytesToField(new Uint8Array(32).fill(0xff)), BlocklistError);
});
