/**
 * The pinned structured reference string (CRS) of the policy proof (R7 I4, D-086).
 *
 * UltraHonk proofs end in a KZG pairing check against the CRS's G2 point `[x]₂`, so whoever chose
 * that point could make forged proofs verify. bb.js would download the CRS from Aztec's CDN (or
 * read `~/.bb-crs` / `$CRS_PATH`) and check only its length. Here the prover and the verifier start
 * Barretenberg with `skipSrsInit` and load the vendored `artifacts/policy.crs` instead, after
 * checking it against the constants below. Nothing is downloaded and no cache is read.
 *
 * File layout: G2 point (128 bytes, as bb.js's `bn254_g2.dat`) ‖ the first 2^14 G1 points of the
 * Aztec Ignition transcript, uncompressed (64 bytes each: x ‖ y, big-endian), 1,048,704 bytes in
 * all. 2^14 is the circuit's dyadic size: proving needs that many points, verifying only the
 * first (the generator) and G2. `scripts/build-crs.ts` rebuilds the file from the CDN.
 *
 * Browser- and Node-safe (WebCrypto only).
 */
import { BackendType, Barretenberg } from '@aztec-foundation/bb.js';

/** G1 points in the vendored CRS: the circuit's dyadic size, 2^14. */
export const POLICY_CRS_POINTS = 2 ** 14;

const G2_BYTES = 128;
const G1_POINT_BYTES = 64;

/** Size of `artifacts/policy.crs` in bytes: G2 plus {@link POLICY_CRS_POINTS} uncompressed G1 points. */
export const POLICY_CRS_BYTES = G2_BYTES + POLICY_CRS_POINTS * G1_POINT_BYTES;

/** SHA-256 of `artifacts/policy.crs`, lowercase hex (D-086). */
export const POLICY_CRS_SHA256 = 'df8a55e03db6b4cc8930fc57717a15221911fecf71a92ad9cd5323d97e1f2c7b';

/**
 * The Ignition ceremony's `[x]₂`, in bb.js's `bn254_g2.dat` layout (x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1,
 * big-endian). The same point is compiled into Barretenberg's Solidity verifier template (EIP-197
 * order x.c1, x.c0, y.c1, y.c0); `test/crs.test.ts` checks the two agree.
 */
export const BN254_G2_X_HEX =
  '0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0' +
  '260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1' +
  '22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55' +
  '04fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4';

/** The BN254 G1 generator (1, 2), uncompressed: the CRS's first point, `τ⁰·G`. */
const G1_GENERATOR_HEX = '1'.padStart(64, '0') + '2'.padStart(64, '0');

/** The CRS file is not the pinned one. Carries no file contents. */
export class PolicyCrsError extends Error {
  constructor(message: string) {
    super(`policy CRS rejected: ${message}`);
    this.name = 'PolicyCrsError';
  }
}

function toHex(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/** A CRS file that matched the pin. Holds its own copy of the bytes. */
export class PolicyCrs {
  private constructor(private readonly bytes: Uint8Array) {}

  /**
   * Checks `bytes` against the pin (size, G2 = {@link BN254_G2_X_HEX}, first G1 point = generator,
   * SHA-256 = {@link POLICY_CRS_SHA256}) and keeps a copy. Throws {@link PolicyCrsError} otherwise.
   */
  static async load(bytes: Uint8Array): Promise<PolicyCrs> {
    if (!(bytes instanceof Uint8Array) || bytes.length !== POLICY_CRS_BYTES) {
      throw new PolicyCrsError(`expected ${POLICY_CRS_BYTES} bytes`);
    }
    const copy = bytes.slice();
    if (toHex(copy.subarray(0, G2_BYTES)) !== BN254_G2_X_HEX) throw new PolicyCrsError('G2 point is not [x]2 of the ceremony');
    if (toHex(copy.subarray(G2_BYTES, G2_BYTES + G1_POINT_BYTES)) !== G1_GENERATOR_HEX) {
      throw new PolicyCrsError('first G1 point is not the generator');
    }
    const digest = toHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', copy)));
    if (digest !== POLICY_CRS_SHA256) throw new PolicyCrsError('SHA-256 does not match the pin');
    return new PolicyCrs(copy);
  }

  /** The G2 point (128 bytes). */
  g2(): Uint8Array {
    return this.bytes.slice(0, G2_BYTES);
  }

  /** The G1 points, uncompressed. */
  g1(): Uint8Array {
    return this.bytes.slice(G2_BYTES);
  }
}

/** True on a page's main thread (bb.js's own test: a `window` exists). Not in a worker or Node. */
function onPageMainThread(): boolean {
  return typeof (globalThis as { window?: unknown }).window !== 'undefined';
}

/** Options of {@link newPolicyBarretenberg}. */
export interface PolicyBarretenbergOptions {
  /** bb.js threads. */
  threads?: number;
  /**
   * bb.js backend. Default: `WasmWorker` on a page's main thread (threads need a worker there),
   * `Wasm` elsewhere (a Web Worker, such as the client's, or Node), as bb.js itself picks after
   * its native attempt. The server verifier passes `WasmWorker`.
   */
  backend?: BackendType;
}

/**
 * Starts Barretenberg on an explicit WASM backend with the pinned CRS: `skipSrsInit`, then
 * `srsInitSrs` with `crs`. Never the native `bb` (whose binary bb.js may take from
 * `BB_BINARY_PATH` and which loads its own CRS), never a download.
 */
export async function newPolicyBarretenberg(crs: PolicyCrs, options: PolicyBarretenbergOptions = {}): Promise<Barretenberg> {
  const api = await Barretenberg.new({
    ...(options.threads === undefined ? {} : { threads: options.threads }),
    backend: options.backend ?? (onPageMainThread() ? BackendType.WasmWorker : BackendType.Wasm),
    skipSrsInit: true,
  });
  try {
    await api.srsInitSrs({ pointsBuf: crs.g1(), numPoints: POLICY_CRS_POINTS, g2Point: crs.g2() });
  } catch (err) {
    await api.destroy();
    throw err;
  }
  return api;
}
