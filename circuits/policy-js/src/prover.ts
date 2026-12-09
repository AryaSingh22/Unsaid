/**
 * Client-side prover for `circuits/policy`: blocklist witness, NoirJS witness generation and the
 * bb.js UltraHonk proof. Runs in the browser (bb.js browser build; `@unsaid/client` runs it in
 * its Web Worker) and in Node.
 */
import { UltraHonkBackend } from '@aztec-foundation/bb.js';
import { Noir } from '@noir-lang/noir_js';
import { newPolicyBarretenberg, type PolicyCrs } from './crs.js';
import { buildPolicyInputs, checkPasswordBytes, VERIFIER_TARGET, type BlocklistWitness, type PolicyPublicInputs } from './inputs.js';
import type { BlocklistTree } from './tree.js';

/** A compiled Noir program as `nargo compile` writes it (see artifacts/policy.json). */
export type CompiledCircuit = ConstructorParameters<typeof Noir>[0];

/** A policy proof: the proof bytes and the public inputs it was made for. */
export interface PolicyProof {
  /** UltraHonk proof bytes, without public inputs. */
  proof: Uint8Array;
  /** Public inputs as 32-byte `0x` hex, ABI order (`min_len`, `blocklist_root`, `reg_binding`). */
  publicInputs: string[];
}

/** The circuit's assertion messages, plus the blocklist hit found before proving. */
export const CIRCUIT_FAILURES = [
  'password is on the blocklist',
  'len is greater than 256',
  'password is shorter than min_len',
  'padding byte after len is not zero',
  'zero byte inside the password',
  'password hash is not above low',
  'password hash is not below high',
  'low_index is out of range',
  'low is not a leaf under blocklist_root',
  'high is not the leaf after low',
  'reg_binding is zero',
] as const;

/** Which check a failed proof attempt hit (`unknown` if none matched). */
export type CircuitFailure = (typeof CIRCUIT_FAILURES)[number] | 'unknown';

/** The password does not satisfy the policy. Carries the check's name only, never inputs. */
export class PolicyProofError extends Error {
  /** The check that failed. */
  readonly reason: CircuitFailure;
  constructor(reason: CircuitFailure) {
    super(`password policy proof failed: ${reason}`);
    this.name = 'PolicyProofError';
    this.reason = reason;
  }
}

function failureOf(err: unknown): CircuitFailure {
  const msg = err instanceof Error ? err.message : '';
  return CIRCUIT_FAILURES.find((f) => msg.includes(f)) ?? 'unknown';
}

/** Options for `provePolicy`. */
export interface ProveOptions {
  /** The pinned CRS (`artifacts/policy.crs`, loaded with `PolicyCrs.load`, D-086). Required: nothing is downloaded. */
  crs: PolicyCrs;
  /** bb.js threads (browser needs cross-origin isolation for more than 1). */
  threads?: number;
}

/**
 * Proves with an explicit blocklist witness. `provePolicy` is the normal entry; tests use this
 * to hand the circuit a deliberately wrong witness.
 */
export async function proveWithWitness(
  circuit: CompiledCircuit,
  password: Uint8Array,
  witness: BlocklistWitness,
  pub: PolicyPublicInputs,
  options: ProveOptions,
): Promise<PolicyProof> {
  const inputs = buildPolicyInputs(password, witness, pub);
  let witnessBytes: Uint8Array;
  try {
    ({ witness: witnessBytes } = await new Noir(circuit).execute(inputs));
  } catch (err) {
    throw new PolicyProofError(failureOf(err));
  } finally {
    inputs.pw.fill(0);
  }
  let api: Awaited<ReturnType<typeof newPolicyBarretenberg>>;
  try {
    api = await newPolicyBarretenberg(options.crs, options.threads === undefined ? {} : { threads: options.threads });
  } catch (err) {
    witnessBytes.fill(0);
    throw err;
  }
  try {
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const { proof, publicInputs } = await backend.generateProof(witnessBytes, { verifierTarget: VERIFIER_TARGET });
    return { proof, publicInputs };
  } finally {
    witnessBytes.fill(0);
    await api.destroy();
  }
}

/**
 * Proves that `password` (OpaqueString-normalized UTF-8 bytes) satisfies the policy for `pub`:
 * at least `minLen` characters and not on the blocklist `tree` (whose root must be
 * `pub.blocklistRoot`), with the pinned CRS in `options.crs`. Throws `PolicyInputError` for malformed input, `PolicyProofError` if the
 * password fails the policy (`reason` says which check), `BlocklistTreeError` if the tree file
 * does not match the root. Best effort only: the JS copies of the password are overwritten after
 * use, but JS cannot guarantee that no other copy exists.
 */
export async function provePolicy(
  circuit: CompiledCircuit,
  tree: BlocklistTree,
  password: Uint8Array,
  pub: PolicyPublicInputs,
  options: ProveOptions,
): Promise<PolicyProof> {
  checkPasswordBytes(password);
  if (tree.root !== pub.blocklistRoot) throw new PolicyProofError('low is not a leaf under blocklist_root');
  const witness = tree.witnessFor(password);
  if (witness === null) throw new PolicyProofError('password is on the blocklist');
  return proveWithWitness(circuit, password, witness, pub, options);
}
