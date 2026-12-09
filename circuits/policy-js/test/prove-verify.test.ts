import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { Barretenberg, UltraHonkBackend } from '@aztec-foundation/bb.js';
import {
  loadPolicyCircuit,
  loadPolicyVk,
  POLICY_PROOF_BYTES,
  PolicyProofError,
  PolicyVerifier,
  proveLength,
  publicInputsFor,
  VERIFIER_TARGET,
  type CompiledCircuit,
  type LengthProof,
} from '../src/node.js';

const bytes = (s: string) => new TextEncoder().encode(s);
const pub = { minLen: 8, regBinding: 0x0123456789abcdefn };

let circuit: CompiledCircuit;
let verifier: PolicyVerifier;
let good: LengthProof;

before(async () => {
  circuit = await loadPolicyCircuit();
  verifier = await PolicyVerifier.create();
  good = await proveLength(circuit, bytes('correct horse battery staple'), pub);
});
after(async () => {
  await verifier.destroy();
});

test('artifact ABI: pw, len private; min_len, reg_binding public, in that order', () => {
  const params = circuit.abi.parameters.map((p) => [p.name, p.visibility]);
  assert.deepEqual(params, [
    ['pw', 'private'],
    ['len', 'private'],
    ['min_len', 'public'],
    ['reg_binding', 'public'],
  ]);
});

test('committed vk equals the vk bb.js derives from the committed bytecode', async () => {
  const api = await Barretenberg.new({ threads: 1 });
  try {
    const vk = await new UltraHonkBackend(circuit.bytecode, api).getVerificationKey({ verifierTarget: VERIFIER_TARGET });
    assert.deepEqual(vk, await loadPolicyVk());
  } finally {
    await api.destroy();
  }
});

test('valid proof verifies for the expected public inputs', async () => {
  assert.equal(good.proof.length, POLICY_PROOF_BYTES);
  assert.deepEqual(good.publicInputs, publicInputsFor(pub));
  assert.equal(await verifier.verify(good.proof, pub), true);
});

test('proof does not verify for another reg_binding (no replay across registrations)', async () => {
  assert.equal(await verifier.verify(good.proof, { ...pub, regBinding: pub.regBinding + 1n }), false);
});

test('proof does not verify for a stricter min_len', async () => {
  assert.equal(await verifier.verify(good.proof, { ...pub, minLen: 12 }), false);
});

test('tampered, truncated or non-bytes proofs are rejected without throwing', async () => {
  const flipped = good.proof.slice();
  flipped[100] = (flipped[100] ?? 0) ^ 1;
  assert.equal(await verifier.verify(flipped, pub), false);
  assert.equal(await verifier.verify(good.proof.slice(0, -32), pub), false);
  assert.equal(await verifier.verify(new Uint8Array(POLICY_PROOF_BYTES), pub), false);
  assert.equal(await verifier.verify(Array.from(good.proof), pub), false);
  assert.equal(await verifier.verify(null, pub), false);
});

test('a short password cannot produce a proof', async () => {
  await assert.rejects(
    proveLength(circuit, bytes('abcdefg'), pub),
    (e: unknown) => e instanceof PolicyProofError && e.reason === 'password is shorter than min_len',
  );
});
