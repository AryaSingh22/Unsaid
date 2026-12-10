/**
 * The Web Worker entry (SPEC §6: the KDF never runs on the UI thread). Loads the web build of
 * `unsaid-wasm` and serves the engine to the main thread over `postMessage`. The password-policy
 * prover (SPEC §12.3, D-083) also runs here, loaded on demand.
 *
 * The client's first message says how to load the `.wasm` (S33b, D-091): with the `wasm` option
 * it is fetched with `fetch(url, { integrity })` and any other bytes are refused, so the engine
 * never loads and every request answers `worker_error`.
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
} from "@unsaid/wasm/web";
import { createEngine, EngineError, type PolicyProver } from "./engine.js";
import { fetchWasm, serveEngine, wasmSourceFrom, type EngineEndpoint } from "./rpc.js";

/** The policy prover (D-083), imported on the first proof only (NoirJS and bb.js are large). */
let prover: Promise<PolicyProver> | undefined;
const policyProver: PolicyProver = async (password, request) => {
  prover ??= import("./policy-prover.js").then((m) => m.createPolicyProver());
  let prove: PolicyProver;
  try {
    prove = await prover;
  } catch {
    prover = undefined;
    throw new EngineError({ code: "policy_unavailable" });
  }
  return prove(password, request);
};

const endpoint = self as unknown as EngineEndpoint;
// Registered before `serveEngine`'s listener, so it sees the first message first.
const engine = wasmSourceFrom(endpoint)
  .then((source) => init(source === null ? undefined : { module_or_path: fetchWasm(source) }))
  .then(() =>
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
serveEngine(engine, endpoint);
