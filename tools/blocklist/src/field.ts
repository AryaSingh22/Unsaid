/** BN254 scalar field helpers shared by the blocklist builder. */

/** BN254 scalar field modulus `p`: Noir's `Field` and Poseidon2's field. */
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

/** Thrown for malformed builder input. Never carries a password or an entry. */
export class BlocklistError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BlocklistError';
  }
}

/** True if `v` is a canonical field element (`0 <= v < p`). */
export function isField(v: bigint): boolean {
  return v >= 0n && v < BN254_FR_MODULUS;
}

/** 32-byte big-endian encoding of a canonical field element. */
export function fieldToBytes(v: bigint): Uint8Array {
  if (!isField(v)) throw new BlocklistError('value is not a canonical BN254 field element');
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Reads a 32-byte big-endian canonical field element. */
export function bytesToField(b: Uint8Array): bigint {
  if (b.length !== 32) throw new BlocklistError('field element must be 32 bytes');
  let v = 0n;
  for (const byte of b) v = (v << 8n) | BigInt(byte);
  if (!isField(v)) throw new BlocklistError('value is not a canonical BN254 field element');
  return v;
}

/** `0x` + 64 lowercase hex digits, the form NoirJS, bb.js and root.json use. */
export function fieldHex(v: bigint): string {
  if (!isField(v)) throw new BlocklistError('value is not a canonical BN254 field element');
  return '0x' + v.toString(16).padStart(64, '0');
}
