import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { Barretenberg, UltraHonkBackend } from '@aztec-foundation/bb.js';
import {
  BLOCKLIST_ROOT,
  BlocklistTree,
  loadPolicyCircuit,
  loadPolicyVk,
  POLICY_PROOF_BYTES,
  PolicyProofError,
  PolicyVerifier,
  provePolicy,
  proveWithWitness,
  publicInputsFor,
  VERIFIER_TARGET,
  type CompiledCircuit,
  type PolicyProof,
} from '../src/node.js';
import { TREE_FILE } from '../scripts/vectors.js';

const bytes = (s: string) => new TextEncoder().encode(s);
const pub = { minLen: 15, blocklistRoot: BLOCKLIST_ROOT, regBinding: 0x0123456789abcdefn };
const VALID = 'correct horse battery staple';

let circuit: CompiledCircuit;
let tree: BlocklistTree;
let verifier: PolicyVerifier;
let good: PolicyProof;

before(async () => {
  circuit = await loadPolicyCircuit();
  tree = await BlocklistTree.load(new Uint8Array(readFileSync(TREE_FILE)), BLOCKLIST_ROOT);
  verifier = await PolicyVerifier.create();
  good = await provePolicy(circuit, tree, bytes(VALID), pub);
});
after(async () => {
  tree.destroy();
  await verifier.destroy();
});

test('artifact ABI: password and blocklist witness private; min_len, blocklist_root, reg_binding public, in order', () => {
  const params = circuit.abi.parameters.map((p) => [p.name, p.visibility]);
  assert.deepEqual(params, [
    ['pw', 'private'],
    ['len', 'private'],
    ['low', 'private'],
    ['high', 'private'],
    ['low_index', 'private'],
    ['low_path', 'private'],
    ['high_path', 'private'],
    ['min_len', 'public'],
    ['blocklist_root', 'public'],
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

test('valid password: the proof verifies for the expected public inputs', async () => {
  assert.equal(good.proof.length, POLICY_PROOF_BYTES);
  assert.deepEqual(good.publicInputs, publicInputsFor(pub));
  assert.equal(await verifier.verify(good.proof, pub), true);
});

test('proof does not verify for another reg_binding (no replay across registrations)', async () => {
  assert.equal(await verifier.verify(good.proof, { ...pub, regBinding: pub.regBinding + 1n }), false);
});

test('proof does not verify for a stricter min_len or another blocklist root', async () => {
  assert.equal(await verifier.verify(good.proof, { ...pub, minLen: 16 }), false);
  assert.equal(await verifier.verify(good.proof, { ...pub, blocklistRoot: BLOCKLIST_ROOT + 1n }), false);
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
    provePolicy(circuit, tree, bytes('Xq9!vRt~zK4'), pub),
    (e: unknown) => e instanceof PolicyProofError && e.reason === 'password is shorter than min_len',
  );
});

test('a blocklisted password cannot produce a proof, whatever witness it is given', async () => {
  const pw = bytes('password');
  const p8 = { ...pub, minLen: 8 };
  await assert.rejects(
    provePolicy(circuit, tree, pw, p8),
    (e: unknown) => e instanceof PolicyProofError && e.reason === 'password is on the blocklist',
  );
  const k = tree.indexOfLeaf(tree.passwordHash(pw));
  assert.ok(k > 0);
  const attempts = [
    { w: tree.witnessAt(k - 1), reason: 'password hash is not below high' },
    { w: tree.witnessAt(k), reason: 'password hash is not above low' },
    { w: tree.witnessAt(k - 1, k + 1), reason: 'high is not the leaf after low' },
  ] as const;
  for (const { w, reason } of attempts) {
    await assert.rejects(
      proveWithWitness(circuit, pw, w, p8),
      (e: unknown) => e instanceof PolicyProofError && e.reason === reason,
      reason,
    );
  }
});

test('non-adjacent leaves around a valid password are rejected', async () => {
  const w = tree.witnessFor(bytes(VALID));
  assert.ok(w !== null);
  await assert.rejects(
    proveWithWitness(circuit, bytes(VALID), tree.witnessAt(w.lowIndex - 1, w.lowIndex + 2), pub),
    (e: unknown) => e instanceof PolicyProofError && e.reason === 'high is not the leaf after low',
  );
});
