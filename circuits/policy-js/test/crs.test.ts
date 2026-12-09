// The vendored, hash-pinned CRS (R7 I4, D-086): the verifier and the prover never download or
// read a cached CRS, and refuse a file that is not the pinned one.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { UltraHonkBackend } from '@aztec-foundation/bb.js';
import {
  BLOCKLIST_ROOT,
  BlocklistTree,
  BN254_G2_X_HEX,
  loadPolicyCircuit,
  loadPolicyCrs,
  loadPolicyCrsBytes,
  newPolicyBarretenberg,
  POLICY_CRS_BYTES,
  POLICY_CRS_SHA256,
  PolicyCrs,
  PolicyCrsError,
  PolicyVerifier,
  provePolicy,
  type CompiledCircuit,
} from '../src/node.js';
import { TREE_FILE } from '../scripts/vectors.js';

const pub = { minLen: 15, blocklistRoot: BLOCKLIST_ROOT, regBinding: 0x5eedn };
const VALID = new TextEncoder().encode('correct horse battery staple');

let circuit: CompiledCircuit;
let bytes: Uint8Array;

/** Every `fetch` made while a test runs; any call fails, as on a host without egress. */
const fetched: string[] = [];
const realFetch = globalThis.fetch;
const realCrsPath = process.env['CRS_PATH'];
let emptyCrsDir: string;

before(async () => {
  circuit = await loadPolicyCircuit();
  bytes = await loadPolicyCrsBytes();
  emptyCrsDir = join(mkdtempSync(join(tmpdir(), 'unsaid-crs-')), 'cache');
  process.env['CRS_PATH'] = emptyCrsDir;
  globalThis.fetch = (input: string | URL | Request) => {
    fetched.push(String(input instanceof Request ? input.url : input));
    return Promise.reject(new Error('network disabled in this test'));
  };
});
after(() => {
  globalThis.fetch = realFetch;
  if (realCrsPath === undefined) delete process.env['CRS_PATH'];
  else process.env['CRS_PATH'] = realCrsPath;
  rmSync(join(emptyCrsDir, '..'), { recursive: true, force: true });
});

test('the committed policy.crs matches its pin: size, SHA-256, G2, generator first', async () => {
  assert.equal(bytes.length, POLICY_CRS_BYTES);
  assert.equal(POLICY_CRS_BYTES, 128 + 2 ** 14 * 64);
  const digest = createHash('sha256').update(bytes).digest('hex');
  assert.equal(digest, POLICY_CRS_SHA256);
  const crs = await PolicyCrs.load(bytes);
  assert.equal(Buffer.from(crs.g2()).toString('hex'), BN254_G2_X_HEX);
});

test("the pinned G2 is the [x]2 compiled into Barretenberg's Solidity verifier template", async () => {
  const api = await newPolicyBarretenberg(await loadPolicyCrs(), { threads: 1 });
  try {
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const evmVk = await backend.getVerificationKey({ verifierTarget: 'evm' });
    const sol = await backend.getSolidityVerifier(evmVk, { verifierTarget: 'evm' });
    const g2 = BN254_G2_X_HEX.match(/.{64}/g) ?? [];
    assert.equal(g2.length, 4);
    // EIP-197 order: x.c1, x.c0, y.c1, y.c0; the file holds x.c0, x.c1, y.c0, y.c1.
    const [xc0, xc1, yc0, yc1] = g2;
    const evm = new RegExp(`0x${xc1}\\),\\s*uint256\\(0x${xc0}\\),\\s*uint256\\(0x${yc1}\\),\\s*uint256\\(0x${yc0}`, 'i');
    assert.match(sol, evm);
  } finally {
    await api.destroy();
  }
});

test('the verifier refuses to start on a tampered G2 or G1 point, or a wrong-size file', async () => {
  const flip = (at: number) => {
    const b = bytes.slice();
    b[at] = (b[at] ?? 0) ^ 1;
    return b;
  };
  for (const [name, crs] of [
    ['G2', flip(5)],
    ['G1 generator', flip(128 + 63)],
    ['a later G1 point', flip(128 + 64 * 1000 + 7)],
    ['truncated', bytes.slice(0, -64)],
    ['empty', new Uint8Array()],
  ] as const) {
    await assert.rejects(PolicyVerifier.create({ crs }), PolicyCrsError, name);
  }
});

test('prove and verify with no network and an empty CRS_PATH: nothing fetched, no cache written', async () => {
  const tree = await BlocklistTree.load(new Uint8Array(readFileSync(TREE_FILE)), BLOCKLIST_ROOT);
  const verifier = await PolicyVerifier.create();
  try {
    const { proof } = await provePolicy(circuit, tree, VALID, pub, { crs: await loadPolicyCrs(), threads: 1 });
    assert.equal(await verifier.verify(proof, pub), true);
    assert.equal(await verifier.verify(proof, { ...pub, regBinding: pub.regBinding + 1n }), false);
  } finally {
    tree.destroy();
    await verifier.destroy();
  }
  assert.deepEqual(fetched, []);
  assert.equal(existsSync(emptyCrsDir), false);
});
