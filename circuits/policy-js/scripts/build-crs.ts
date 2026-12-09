// Rebuilds artifacts/policy.crs (R7 I4, D-086) from Aztec's CRS hosts, as bb.js 6.0.0 would fetch it:
//   G2 from g2.dat, the first 2^17 compressed G1 points from g1_compressed.dat (bb.js decompresses
//   in chunks of 2^17), decompressed by bb.js's WASM, cut to POLICY_CRS_POINTS.
// Usage: pnpm --filter @unsaid/policy-circuit crs [--check] [--from <dir with bn254_g1_compressed.dat, bn254_g2.dat>]
// --check fails unless the result equals the committed file. Needs the network unless --from is given.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BackendType, Barretenberg } from '@aztec-foundation/bb.js';
import { BN254_G2_X_HEX, POLICY_CRS_POINTS } from '../src/crs.js';

const CHUNK_POINTS = 2 ** 17;
const HOST = 'https://crs.aztec-cdn.foundation';
const OUT = new URL('../artifacts/policy.crs', import.meta.url);

async function fetchBytes(url: string, range?: string): Promise<Uint8Array> {
  const res = await fetch(url, range === undefined ? {} : { headers: { Range: range } });
  if (res.status !== 200 && res.status !== 206) throw new Error(`HTTP ${res.status} from ${url}`);
  return new Uint8Array(await res.arrayBuffer());
}

const args = process.argv.slice(2);
const check = args.includes('--check');
const fromIdx = args.indexOf('--from');
const from = fromIdx >= 0 ? args[fromIdx + 1] : undefined;

const g2 = from === undefined ? await fetchBytes(`${HOST}/g2.dat`) : new Uint8Array(readFileSync(join(from, 'bn254_g2.dat')));
const g1c =
  from === undefined
    ? await fetchBytes(`${HOST}/g1_compressed.dat`, `bytes=0-${CHUNK_POINTS * 32 - 1}`)
    : new Uint8Array(readFileSync(join(from, 'bn254_g1_compressed.dat')).subarray(0, CHUNK_POINTS * 32));
if (Buffer.from(g2).toString('hex') !== BN254_G2_X_HEX) throw new Error('downloaded G2 is not the pinned [x]2');
if (g1c.length !== CHUNK_POINTS * 32) throw new Error(`expected ${CHUNK_POINTS * 32} bytes of compressed G1`);

const api = await Barretenberg.new({ threads: 1, backend: BackendType.Wasm, skipSrsInit: true });
let g1: Uint8Array;
try {
  const { pointsBuf } = await api.srsInitSrs({ pointsBuf: g1c, numPoints: CHUNK_POINTS, g2Point: g2 });
  g1 = pointsBuf.subarray(0, POLICY_CRS_POINTS * 64);
} finally {
  await api.destroy();
}
if (g1.length !== POLICY_CRS_POINTS * 64) throw new Error('decompression returned too few points');

const crs = Buffer.concat([g2, g1]);
const sha = createHash('sha256').update(crs).digest('hex');
if (check) {
  if (!crs.equals(readFileSync(OUT))) throw new Error(`artifacts/policy.crs differs from the rebuilt CRS (${sha})`);
  console.log(`policy.crs up to date (${sha})`);
} else {
  writeFileSync(OUT, crs);
  console.log(`wrote artifacts/policy.crs: ${crs.length} bytes, sha256 ${sha}`);
}
