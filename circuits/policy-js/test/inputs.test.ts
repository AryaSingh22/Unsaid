import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  BN254_FR_MODULUS,
  buildPolicyInputs,
  LEAF_SLOTS,
  MAX_PW_LEN,
  PolicyInputError,
  publicInputsFor,
  TREE_DEPTH,
  type BlocklistWitness,
} from '../src/inputs.js';

const pub = { minLen: 8, blocklistRoot: 7n, regBinding: 42n };
const witness: BlocklistWitness = {
  low: 1n,
  high: 3n,
  lowIndex: 5,
  lowPath: Array.from({ length: TREE_DEPTH }, (_, i) => BigInt(i)),
  highPath: Array.from({ length: TREE_DEPTH }, (_, i) => BigInt(100 + i)),
};
const bytes = (s: string) => new TextEncoder().encode(s);
const hex = (v: bigint) => '0x' + v.toString(16).padStart(64, '0');

test('pads the password to 256 bytes, sets len in bytes and encodes the witness', () => {
  const i = buildPolicyInputs(bytes('pässwörd'), witness, pub);
  assert.equal(i.pw.length, MAX_PW_LEN);
  assert.equal(i.len, 10);
  assert.deepEqual(i.pw.slice(0, 10), [...bytes('pässwörd')]);
  assert.ok(i.pw.slice(10).every((b) => b === 0));
  assert.equal(i.min_len, 8);
  assert.equal(i.blocklist_root, hex(7n));
  assert.equal(i.reg_binding, hex(42n));
  assert.equal(i.low, hex(1n));
  assert.equal(i.high, hex(3n));
  assert.equal(i.low_index, 5);
  assert.deepEqual(i.low_path, witness.lowPath.map(hex));
  assert.deepEqual(i.high_path, witness.highPath.map(hex));
});

test('accepts exactly 256 bytes, rejects 0 and 257', () => {
  assert.equal(buildPolicyInputs(new Uint8Array(256).fill(0x61), witness, pub).len, 256);
  assert.throws(() => buildPolicyInputs(new Uint8Array(0), witness, pub), PolicyInputError);
  assert.throws(() => buildPolicyInputs(new Uint8Array(257).fill(0x61), witness, pub), PolicyInputError);
});

test('rejects a zero byte inside the password', () => {
  assert.throws(() => buildPolicyInputs(bytes('abc\0defgh'), witness, pub), /zero byte/);
});

test('rejects invalid public inputs', () => {
  const pw = bytes('correct horse');
  for (const bad of [
    { ...pub, minLen: -1 },
    { ...pub, minLen: 257 },
    { ...pub, minLen: 1.5 },
    { ...pub, regBinding: 0n },
    { ...pub, regBinding: -1n },
    { ...pub, regBinding: BN254_FR_MODULUS },
    { ...pub, blocklistRoot: -1n },
    { ...pub, blocklistRoot: BN254_FR_MODULUS },
  ]) {
    assert.throws(() => buildPolicyInputs(pw, witness, bad), PolicyInputError);
    assert.throws(() => publicInputsFor(bad), PolicyInputError);
  }
});

test('rejects a malformed witness', () => {
  const pw = bytes('correct horse');
  for (const bad of [
    { ...witness, lowIndex: -1 },
    { ...witness, lowIndex: LEAF_SLOTS - 1 },
    { ...witness, lowIndex: 1.5 },
    { ...witness, low: BN254_FR_MODULUS },
    { ...witness, lowPath: witness.lowPath.slice(1) },
    { ...witness, highPath: [...witness.highPath.slice(1), BN254_FR_MODULUS] },
  ]) {
    assert.throws(() => buildPolicyInputs(pw, bad, pub), PolicyInputError);
  }
});

test('public inputs are 32-byte hex in ABI order: min_len, blocklist_root, reg_binding', () => {
  assert.deepEqual(publicInputsFor({ minLen: 12, blocklistRoot: 9n, regBinding: BN254_FR_MODULUS - 1n }), [
    hex(12n),
    hex(9n),
    hex(BN254_FR_MODULUS - 1n),
  ]);
});
