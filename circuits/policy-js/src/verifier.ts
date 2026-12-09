/**
 * Server-side (Node) verifier for `circuits/policy` proofs.
 *
 * The verifier never takes a verification key or public inputs from the client: the key is the
 * committed `artifacts/policy.vk`, the public inputs are rebuilt from the server's own policy,
 * its blocklist root and the `reg_binding` it computed for this registration. The CRS, whose G2
 * point the final pairing check uses, is the vendored, hash-pinned `artifacts/policy.crs` (D-086):
 * nothing is downloaded and no `~/.bb-crs` / `$CRS_PATH` cache is read.
 */
import { readFile } from 'node:fs/promises';
import { BackendType, type Barretenberg, UltraHonkVerifierBackend } from '@aztec-foundation/bb.js';
import { newPolicyBarretenberg, PolicyCrs } from './crs.js';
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

/** Reads the vendored CRS file (artifacts/policy.crs). Check it with `PolicyCrs.load`. */
export async function loadPolicyCrsBytes(): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL('policy.crs', ARTIFACTS)));
}

/** Loads and checks the vendored CRS (throws `PolicyCrsError` if it is not the pinned file). */
export async function loadPolicyCrs(): Promise<PolicyCrs> {
  return PolicyCrs.load(await loadPolicyCrsBytes());
}

/** Options of {@link PolicyVerifier.create}. */
export interface PolicyVerifierOptions {
  /** CRS file bytes to use instead of the vendored file (tests). Checked against the same pin. */
  crs?: Uint8Array;
}

/** A reusable verifier holding one Barretenberg instance and the pinned verification key. */
export class PolicyVerifier {
  private constructor(
    private readonly api: Barretenberg,
    private readonly vk: Uint8Array,
  ) {}

  /**
   * Loads the pinned verification key and CRS, and starts Barretenberg on WASM in a worker thread
   * (explicit backend, so verification never blocks the event loop and never runs a native `bb`
   * from the environment, R7 M3). Throws `PolicyCrsError` if the CRS is not the pinned file.
   */
  static async create(options: PolicyVerifierOptions = {}): Promise<PolicyVerifier> {
    const vk = await loadPolicyVk();
    const crs = await PolicyCrs.load(options.crs ?? (await loadPolicyCrsBytes()));
    const api = await newPolicyBarretenberg(crs, { threads: 1, backend: BackendType.WasmWorker });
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
