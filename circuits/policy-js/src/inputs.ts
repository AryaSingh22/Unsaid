/**
 * Witness and public-input encoding for `circuits/policy` (SPEC §12.3, S28 part).
 * Browser- and Node-safe: no I/O here.
 */

/** Size of the padded password input, in bytes (SPEC §12.3). */
export const MAX_PW_LEN = 256;

/**
 * bb.js proof settings: Poseidon2 transcript, zero-knowledge on (D-081). Prover and verifier
 * must use the same value; a `-no-zk` target would leak information about the witness.
 */
export const VERIFIER_TARGET = 'noir-recursive' as const;

/** BN254 scalar field modulus; `reg_binding` must be a canonical, non-zero element. */
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

/** The circuit's public inputs, in ABI order: `min_len`, then `reg_binding`. */
export interface PolicyPublicInputs {
  /** Minimum password length in bytes of the normalized UTF-8 password, 0..=256. */
  minLen: number;
  /** `reg_binding` (SPEC §12.3): non-zero field element tying the proof to one registration. */
  regBinding: bigint;
}

/** Input map handed to NoirJS `execute`. Holds the password: never log it. */
export interface PolicyWitnessInputs {
  [name: string]: string | number | number[];
  pw: number[];
  len: number;
  min_len: number;
  reg_binding: string;
}

/** Thrown for malformed inputs (never carries the password). */
export class PolicyInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyInputError';
  }
}

function checkPublic(pub: PolicyPublicInputs): void {
  if (!Number.isInteger(pub.minLen) || pub.minLen < 0 || pub.minLen > MAX_PW_LEN) {
    throw new PolicyInputError('minLen must be an integer in 0..=256');
  }
  if (typeof pub.regBinding !== 'bigint' || pub.regBinding <= 0n || pub.regBinding >= BN254_FR_MODULUS) {
    throw new PolicyInputError('regBinding must be a non-zero BN254 field element');
  }
}

/** 32-byte big-endian `0x` hex, the form bb.js uses for public inputs. */
function fieldHex(value: bigint): string {
  return '0x' + value.toString(16).padStart(64, '0');
}

/**
 * Builds the NoirJS input map from the OpaqueString-normalized password bytes.
 *
 * Checks the encoding only (1..=256 bytes, no zero byte, valid public inputs). The policy
 * itself (`len >= min_len`) is left to the circuit, so a weak password fails in `execute`.
 * The caller should zero `pw` after use (`proveLength` does).
 */
export function buildPolicyInputs(password: Uint8Array, pub: PolicyPublicInputs): PolicyWitnessInputs {
  checkPublic(pub);
  if (!(password instanceof Uint8Array) || password.length === 0 || password.length > MAX_PW_LEN) {
    throw new PolicyInputError('password must be 1..=256 bytes');
  }
  const pw = new Array<number>(MAX_PW_LEN).fill(0);
  let hasZero = 0;
  for (let i = 0; i < password.length; i++) {
    const b = password[i] ?? 0;
    hasZero |= b === 0 ? 1 : 0;
    pw[i] = b;
  }
  if (hasZero !== 0) {
    pw.fill(0);
    throw new PolicyInputError('password contains a zero byte');
  }
  return { pw, len: password.length, min_len: pub.minLen, reg_binding: fieldHex(pub.regBinding) };
}

/**
 * The public inputs a verifier expects, built from its *own* values (server policy and the
 * binding it computed), never from what the client sent.
 */
export function publicInputsFor(pub: PolicyPublicInputs): string[] {
  checkPublic(pub);
  return [fieldHex(BigInt(pub.minLen)), fieldHex(pub.regBinding)];
}
