/**
 * Server-side (Node) verifier for `circuits/policy` proofs.
 *
 * The verifier never takes a verification key or public inputs from the client: the key is the
 * committed `artifacts/policy.vk`, the public inputs are rebuilt from the server's own policy,
 * its blocklist root and the `reg_binding` it computed for this registration.
 */
import { readFile } from 'node:fs/promises';
import { Barretenberg, UltraHonkVerifierBackend } from '@aztec-foundation/bb.js';
import { publicInputsFor, VERIFIER_TARGET, type PolicyPublicInputs } from './inputs.js';
import type { CompiledCircuit } from './prover.js';

/** Exact size of a policy proof (UltraHonk, ZK, Poseidon2, this circuit), in bytes. */
export const POLICY_PROOF_BYTES = 14656;

const ARTIFACTS = new URL('../artifacts/', import.meta.url);

/** Loads the committed compiled circuit (artifacts/policy.json). */
export async function loadPolicyCircuit(): Promise<CompiledCircuit> {
  return JSON.parse(await readFile(new URL('policy.json', ARTIFACTS), 'utf8')) as CompiledCircuit;
}

/** Loads the committed verification key (artifacts/policy.vk). */
export async function loadPolicyVk(): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL('policy.vk', ARTIFACTS)));
}

/** A reusable verifier holding one Barretenberg instance and the pinned verification key. */
export class PolicyVerifier {
  private constructor(
    private readonly api: Barretenberg,
    private readonly vk: Uint8Array,
  ) {}

  /** Starts Barretenberg and loads the pinned verification key. */
  static async create(): Promise<PolicyVerifier> {
    const vk = await loadPolicyVk();
    const api = await Barretenberg.new({ threads: 1 });
    return new PolicyVerifier(api, vk);
  }

  /**
   * Returns true only if `proof` is a valid policy proof for exactly `expected`.
   * Untrusted `proof`: any malformed value returns false, never throws. Throws
   * `PolicyInputError` only if `expected` (server-side values) is invalid.
   */
  async verify(proof: unknown, expected: PolicyPublicInputs): Promise<boolean> {
    const publicInputs = publicInputsFor(expected);
    if (!(proof instanceof Uint8Array) || proof.length !== POLICY_PROOF_BYTES) return false;
    try {
      const backend = new UltraHonkVerifierBackend(this.api);
      return await backend.verifyProof(
        { proof, publicInputs, verificationKey: this.vk },
        { verifierTarget: VERIFIER_TARGET },
      );
    } catch {
      return false;
    }
  }

  /** Stops the Barretenberg instance. */
  async destroy(): Promise<void> {
    await this.api.destroy();
  }
}
