/**
 * S29 "Done when": the builder's hashing (TypeScript, bb.js) equals the Noir hashing
 * (`circuits/blocklist_hash`) for sample passwords. NoirJS executes the compiled
 * `circuits/blocklist_hash_check` program, whose return value is the library's output.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import { Noir } from '@noir-lang/noir_js';
import { BlocklistHasher, fieldHex, MAX_PW_LEN } from '../src/index.js';
import {
  noirVectorBlock,
  SAMPLE_NODES,
  SAMPLE_PASSWORDS,
  sampleBytes,
  VECTORS_BEGIN,
  VECTORS_END,
} from '../src/vectors.js';

type CompiledCircuit = ConstructorParameters<typeof Noir>[0];
const circuit = JSON.parse(
  readFileSync(new URL('../artifacts/blocklist_hash_check.json', import.meta.url), 'utf8'),
) as CompiledCircuit;

let hasher: BlocklistHasher;
before(async () => {
  hasher = await BlocklistHasher.create();
});
after(() => hasher.destroy());

async function noirHashes(pw: Uint8Array, left: bigint, right: bigint): Promise<[string, string]> {
  const padded = new Array<number>(MAX_PW_LEN).fill(0);
  pw.forEach((b, i) => (padded[i] = b));
  const { returnValue } = await new Noir(circuit).execute({
    pw: padded,
    len: pw.length,
    left: fieldHex(left),
    right: fieldHex(right),
  });
  assert.ok(Array.isArray(returnValue) && returnValue.length === 2);
  return [BigInt(returnValue[0] as string), BigInt(returnValue[1] as string)].map(fieldHex) as [string, string];
}

test('password hashes: TypeScript (bb.js) == Noir for every sample', async () => {
  for (const s of SAMPLE_PASSWORDS) {
    const pw = sampleBytes(s);
    const [noirPw] = await noirHashes(pw, 1n, 2n);
    assert.equal(fieldHex(hasher.passwordHash(pw)), noirPw, `sample of ${pw.length} bytes`);
  }
});

test('password hashes: TypeScript == Noir for the first entries of the real list', async () => {
  const list = readFileSync(
    new URL('../data/xato-net-10-million-passwords-100000.txt', import.meta.url),
    'utf8',
  );
  // ASCII printable entries are their own OpaqueString normalization.
  const entries = list.split('\n').slice(0, 25).filter((e) => /^[\x20-\x7e]{1,256}$/.test(e));
  assert.ok(entries.length >= 20);
  for (const e of entries) {
    const pw = sampleBytes(e);
    const [noirPw] = await noirHashes(pw, 1n, 2n);
    assert.equal(fieldHex(hasher.passwordHash(pw)), noirPw);
  }
});

test('node hashes: TypeScript (bb.js) == Noir for every sample pair', async () => {
  for (const [l, r] of SAMPLE_NODES) {
    const [, noirNode] = await noirHashes(sampleBytes('x'), l, r);
    assert.equal(fieldHex(hasher.nodeHash(l, r)), noirNode);
  }
});

test('the nargo test vectors in circuits/blocklist_hash are up to date', () => {
  const lib = readFileSync(new URL('../../../circuits/blocklist_hash/src/lib.nr', import.meta.url), 'utf8');
  const block = lib.slice(lib.indexOf(VECTORS_BEGIN), lib.indexOf(VECTORS_END));
  const hexes = (text: string) => text.match(/0x[0-9a-f]{64}/g) ?? [];
  const expected = hexes(noirVectorBlock(hasher));
  assert.ok(expected.length > 0);
  assert.deepEqual(hexes(block), expected, 'run `pnpm --filter @unsaid/blocklist vectors` and `nargo fmt`');
});
