/**
 * The Web Worker entry (SPEC §6: the KDF never runs on the UI thread). Loads the web build of
 * `unsaid-wasm` and serves the engine to the main thread over `postMessage`. The password-policy
 * prover (SPEC §12.3, D-083) also runs here, loaded on demand.
 */

import init, {
  deriveKeypair,
  deriveWrappedKeypair,
  normalizeEmail,
  normalizePassword,
  normalizeUsername,
  opaqueLoginFinish,
  opaqueLoginStart,
  opaqueRegisterFinish,
  opaqueRegisterStart,
  prove,
} from "unsaid-wasm";
import { createEngine, EngineError, type PolicyProver } from "./engine";
import { serveEngine, type EngineEndpoint } from "./rpc";

/** The policy prover (D-083), imported on the first proof only (NoirJS and bb.js are large). */
let prover: Promise<PolicyProver> | undefined;
const policyProver: PolicyProver = async (password, request) => {
  prover ??= import("./policy-prover").then((m) => m.createPolicyProver());
  let prove: PolicyProver;
  try {
    prove = await prover;
  } catch {
    prover = undefined;
    throw new EngineError({ code: "policy_unavailable" });
  }
  return prove(password, request);
};

const engine = init().then(() =>
  createEngine({
    normalizeUsername,
    normalizeEmail,
    normalizePassword,
    deriveKeypair,
    deriveWrappedKeypair,
    prove,
    opaqueRegisterStart,
    opaqueRegisterFinish,
    opaqueLoginStart,
    opaqueLoginFinish,
  }, { policyProver }),
);
serveEngine(engine, self as unknown as EngineEndpoint);
