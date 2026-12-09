import assert from 'node:assert/strict';
import { test } from 'node:test';
import { BN254_FR_MODULUS, buildPolicyInputs, MAX_PW_LEN, PolicyInputError, publicInputsFor } from '../src/inputs.js';

const pub = { minLen: 8, regBinding: 42n };
const bytes = (s: string) => new TextEncoder().encode(s);

test('pads the password to 256 bytes and sets len in bytes', () => {
  const i = buildPolicyInputs(bytes('pässwörd'), pub);
  assert.equal(i.pw.length, MAX_PW_LEN);
  assert.equal(i.len, 10);
  assert.deepEqual(i.pw.slice(0, 10), [...bytes('pässwörd')]);
  assert.ok(i.pw.slice(10).every((b) => b === 0));
  assert.equal(i.min_len, 8);
  assert.equal(i.reg_binding, '0x' + '2a'.padStart(64, '0'));
});

test('accepts exactly 256 bytes, rejects 0 and 257', () => {
  assert.equal(buildPolicyInputs(new Uint8Array(256).fill(0x61), pub).len, 256);
  assert.throws(() => buildPolicyInputs(new Uint8Array(0), pub), PolicyInputError);
  assert.throws(() => buildPolicyInputs(new Uint8Array(257).fill(0x61), pub), PolicyInputError);
});

test('rejects a zero byte inside the password', () => {
  assert.throws(() => buildPolicyInputs(bytes('abc\0defgh'), pub), /zero byte/);
});

test('rejects invalid public inputs', () => {
  const pw = bytes('correct horse');
  for (const bad of [
    { minLen: -1, regBinding: 1n },
    { minLen: 257, regBinding: 1n },
    { minLen: 1.5, regBinding: 1n },
    { minLen: 8, regBinding: 0n },
    { minLen: 8, regBinding: -1n },
    { minLen: 8, regBinding: BN254_FR_MODULUS },
  ]) {
    assert.throws(() => buildPolicyInputs(pw, bad), PolicyInputError);
    assert.throws(() => publicInputsFor(bad), PolicyInputError);
  }
});

test('public inputs are 32-byte hex in ABI order', () => {
  assert.deepEqual(publicInputsFor({ minLen: 12, regBinding: BN254_FR_MODULUS - 1n }), [
    '0x' + 'c'.padStart(64, '0'),
    '0x' + (BN254_FR_MODULUS - 1n).toString(16).padStart(64, '0'),
  ]);
});
