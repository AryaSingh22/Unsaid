/**
 * Witness and public-input encoding for `circuits/policy` (SPEC §12.3).
 * Browser- and Node-safe: no I/O here.
 */

/** Size of the padded password input, in bytes (SPEC §12.3). */
export const MAX_PW_LEN = 256;

/** Depth of the blocklist Merkle tree (SPEC §12.3, `tools/blocklist/root.json`). */
export const TREE_DEPTH = 17;

/** Leaf slots in the tree, `2^TREE_DEPTH`. */
export const LEAF_SLOTS = 2 ** TREE_DEPTH;

/**
 * bb.js proof settings: Poseidon2 transcript, zero-knowledge on (D-081). Prover and verifier
 * must use the same value; a `-no-zk` target would leak information about the witness.
 */
export const VERIFIER_TARGET = 'noir-recursive' as const;

/** BN254 scalar field modulus; field inputs must be canonical (`0 <= v < p`). */
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

/** The circuit's public inputs, in ABI order: `min_len`, `blocklist_root`, `reg_binding`. */
export interface PolicyPublicInputs {
  /** Minimum password length in characters (Unicode code points, D-083), 0..=256. */
  minLen: number;
  /** Root of the blocklist tree the server trusts (`tools/blocklist/root.json`). */
  blocklistRoot: bigint;
  /** `reg_binding` (SPEC §12.3): non-zero field element tying the proof to one registration. */
  regBinding: bigint;
}

/** The blocklist part of the witness: the neighbour leaves of the password hash and their paths. */
export interface BlocklistWitness {
  /** The leaf just below the password hash. */
  low: bigint;
  /** The leaf just above it, at `lowIndex + 1`. */
  high: bigint;
  /** Slot of `low`, `0 .. LEAF_SLOTS - 2`. */
  lowIndex: number;
  /** Siblings of `low`, leaf level first (`TREE_DEPTH` of them). */
  lowPath: readonly bigint[];
  /** Siblings of `high`, leaf level first. */
  highPath: readonly bigint[];
}

/** Input map handed to NoirJS `execute`. Holds the password: never log it. */
export interface PolicyWitnessInputs {
  [name: string]: string | number | number[] | string[];
  pw: number[];
  len: number;
  low: string;
  high: string;
  low_index: number;
  low_path: string[];
  high_path: string[];
  min_len: number;
  blocklist_root: string;
  reg_binding: string;
}

/** Thrown for malformed inputs (never carries the password). */
export class PolicyInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyInputError';
  }
}

function isField(v: unknown): v is bigint {
  return typeof v === 'bigint' && v >= 0n && v < BN254_FR_MODULUS;
}

function checkPublic(pub: PolicyPublicInputs): void {
  if (!Number.isInteger(pub.minLen) || pub.minLen < 0 || pub.minLen > MAX_PW_LEN) {
    throw new PolicyInputError('minLen must be an integer in 0..=256');
  }
  if (!isField(pub.blocklistRoot)) {
    throw new PolicyInputError('blocklistRoot must be a BN254 field element');
  }
  if (!isField(pub.regBinding) || pub.regBinding === 0n) {
    throw new PolicyInputError('regBinding must be a non-zero BN254 field element');
  }
}

function checkWitness(w: BlocklistWitness): void {
  if (!isField(w.low) || !isField(w.high)) throw new PolicyInputError('neighbour leaves must be field elements');
  if (!Number.isInteger(w.lowIndex) || w.lowIndex < 0 || w.lowIndex > LEAF_SLOTS - 2) {
    throw new PolicyInputError('lowIndex is out of range');
  }
  for (const path of [w.lowPath, w.highPath]) {
    if (!Array.isArray(path) || path.length !== TREE_DEPTH || !path.every(isField)) {
      throw new PolicyInputError(`paths must hold ${TREE_DEPTH} field elements`);
    }
  }
}

/**
 * Checks the password encoding the circuit accepts: 1..=256 bytes, no zero byte (D-081).
 * Throws `PolicyInputError`; the message never carries the password.
 */
export function checkPasswordBytes(password: Uint8Array): void {
  if (!(password instanceof Uint8Array) || password.length === 0 || password.length > MAX_PW_LEN) {
    throw new PolicyInputError('password must be 1..=256 bytes');
  }
  if (password.includes(0)) throw new PolicyInputError('password contains a zero byte');
}

/** 32-byte big-endian `0x` hex, the form NoirJS and bb.js use for field values. */
export function fieldHex(value: bigint): string {
  return '0x' + value.toString(16).padStart(64, '0');
}

/**
 * Builds the NoirJS input map from the OpaqueString-normalized password bytes and its
 * blocklist witness.
 *
 * Checks the encoding only (1..=256 bytes, no zero byte, valid field values). The policy itself
 * (length, non-membership) is left to the circuit, so a weak password fails in `execute`.
 * The caller should zero `pw` after use (`provePolicy` does).
 */
export function buildPolicyInputs(
  password: Uint8Array,
  witness: BlocklistWitness,
  pub: PolicyPublicInputs,
): PolicyWitnessInputs {
  checkPublic(pub);
  checkWitness(witness);
  checkPasswordBytes(password);
  const pw = new Array<number>(MAX_PW_LEN).fill(0);
  for (let i = 0; i < password.length; i++) pw[i] = password[i] ?? 0;
  return {
    pw,
    len: password.length,
    low: fieldHex(witness.low),
    high: fieldHex(witness.high),
    low_index: witness.lowIndex,
    low_path: witness.lowPath.map(fieldHex),
    high_path: witness.highPath.map(fieldHex),
    min_len: pub.minLen,
    blocklist_root: fieldHex(pub.blocklistRoot),
    reg_binding: fieldHex(pub.regBinding),
  };
}

/**
 * The public inputs a verifier expects, built from its *own* values (server policy, its
 * blocklist root and the binding it computed), never from what the client sent.
 */
export function publicInputsFor(pub: PolicyPublicInputs): string[] {
  checkPublic(pub);
  return [fieldHex(BigInt(pub.minLen)), fieldHex(pub.blocklistRoot), fieldHex(pub.regBinding)];
}
