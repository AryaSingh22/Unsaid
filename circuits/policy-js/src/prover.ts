/**
 * Client-side prover for `circuits/policy`: NoirJS witness generation + bb.js UltraHonk proof.
 * Runs in the browser (bb.js browser build, WASM worker) and in Node.
 */
import { Barretenberg, UltraHonkBackend } from '@aztec-foundation/bb.js';
import { Noir } from '@noir-lang/noir_js';
import { buildPolicyInputs, VERIFIER_TARGET, type PolicyPublicInputs } from './inputs.js';

/** A compiled Noir program as `nargo compile` writes it (see artifacts/policy.json). */
export type CompiledCircuit = ConstructorParameters<typeof Noir>[0];

/** A policy proof: the proof bytes and the public inputs it was made for. */
export interface LengthProof {
  /** UltraHonk proof bytes, without public inputs. */
  proof: Uint8Array;
  /** Public inputs as 32-byte `0x` hex, ABI order (`min_len`, `reg_binding`). */
  publicInputs: string[];
}

/** The circuit's assertion messages; the only text a failed `execute` may surface. */
export const CIRCUIT_FAILURES = [
  'len is greater than 256',
  'password is shorter than min_len',
  'padding byte after len is not zero',
  'zero byte inside the password',
  'reg_binding is zero',
] as const;

/** Which circuit assertion a failed proof attempt hit (`unknown` if none matched). */
export type CircuitFailure = (typeof CIRCUIT_FAILURES)[number] | 'unknown';

/** The witness does not satisfy the circuit. Carries the assertion name only, never inputs. */
export class PolicyProofError extends Error {
  /** The circuit assertion that failed. */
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

/** Options for `proveLength`. */
export interface ProveOptions {
  /** bb.js worker threads (browser needs cross-origin isolation for more than 1). */
  threads?: number;
}

/**
 * Proves that `password` (OpaqueString-normalized UTF-8 bytes) satisfies the length policy for
 * `pub`. Throws `PolicyInputError` for malformed input, `PolicyProofError` if the circuit
 * rejects the witness. Best effort only: the JS copies of the password are overwritten after
 * use, but JS cannot guarantee that no other copy exists.
 */
export async function proveLength(
  circuit: CompiledCircuit,
  password: Uint8Array,
  pub: PolicyPublicInputs,
  options: ProveOptions = {},
): Promise<LengthProof> {
  const inputs = buildPolicyInputs(password, pub);
  let witness: Uint8Array;
  try {
    ({ witness } = await new Noir(circuit).execute(inputs));
  } catch (err) {
    throw new PolicyProofError(failureOf(err));
  } finally {
    inputs.pw.fill(0);
  }
  const api = await Barretenberg.new(options.threads === undefined ? {} : { threads: options.threads });
  try {
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const { proof, publicInputs } = await backend.generateProof(witness, { verifierTarget: VERIFIER_TARGET });
    return { proof, publicInputs };
  } finally {
    witness.fill(0);
    await api.destroy();
  }
}
