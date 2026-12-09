/**
 * pack v1 + Poseidon2, the TypeScript twin of `circuits/blocklist_hash` (SPEC §12.3
 * constraint 2, D-082). The cross-check test runs both on the same samples.
 *
 * pack v1: the normalized password, zero-padded to 256 bytes, cut into 9 chunks of 31 bytes
 * (bytes past 255 count as zero), each read as a big-endian integer; then `len`.
 * Hash: Barretenberg's Poseidon2 sponge (`poseidon2Hash`), from bb.js 6.0.0 (pinned, D-081).
 */
import { BarretenbergSync } from '@aztec-foundation/bb.js';
import { BlocklistError, bytesToField, fieldToBytes } from './field.js';

/** Size of the padded password input, in bytes (SPEC §12.3). */
export const MAX_PW_LEN = 256;
/** Bytes per chunk: 31 bytes always fit below the BN254 modulus. */
export const CHUNK_BYTES = 31;
/** Number of chunks: ceil(256 / 31). */
export const CHUNKS = 9;
/** Field elements in `pack`: the chunks, then `len`. */
export const PACKED_LEN = CHUNKS + 1;

/**
 * pack v1 of normalized password bytes. Accepts exactly what the policy circuit accepts:
 * 1..=256 bytes, no zero byte (D-081).
 */
export function packPassword(pw: Uint8Array): bigint[] {
  if (!(pw instanceof Uint8Array) || pw.length === 0 || pw.length > MAX_PW_LEN) {
    throw new BlocklistError('password must be 1..=256 bytes');
  }
  if (pw.includes(0)) throw new BlocklistError('password contains a zero byte');
  const out: bigint[] = [];
  for (let k = 0; k < CHUNKS; k++) {
    let acc = 0n;
    for (let j = 0; j < CHUNK_BYTES; j++) {
      const idx = k * CHUNK_BYTES + j;
      acc = (acc << 8n) | BigInt(idx < pw.length ? (pw[idx] ?? 0) : 0);
    }
    out.push(acc);
  }
  out.push(BigInt(pw.length));
  return out;
}

/** Poseidon2 hashing through one bb.js instance. Call `destroy()` when done. */
export class BlocklistHasher {
  private constructor(private readonly api: BarretenbergSync) {}

  /** Starts a synchronous Barretenberg instance. */
  static async create(): Promise<BlocklistHasher> {
    return new BlocklistHasher(await BarretenbergSync.new());
  }

  /** Barretenberg `poseidon2Hash` of canonical field elements. */
  poseidon2(inputs: readonly bigint[]): bigint {
    const { hash } = this.api.poseidon2Hash({ inputs: inputs.map(fieldToBytes) });
    return bytesToField(hash);
  }

  /** Leaf value of a normalized password: `Poseidon2(pack(pw))`. */
  passwordHash(pw: Uint8Array): bigint {
    return this.poseidon2(packPassword(pw));
  }

  /** Merkle inner node: `Poseidon2([left, right])`. */
  nodeHash(left: bigint, right: bigint): bigint {
    return this.poseidon2([left, right]);
  }

  /** Stops the Barretenberg instance. */
  destroy(): void {
    this.api.destroy();
  }
}
