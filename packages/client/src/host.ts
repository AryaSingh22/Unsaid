/**
 * For engine hosts other than this package's own Web Worker (`worker.ts`): the Unsaid browser
 * extension's service worker (SPEC §13.3, S27, D-078). Not needed by pages.
 *
 * A host builds the engine with {@link createEngine} (its `clientBinding` option fixes the binding
 * of every proof) and answers the client's requests with {@link serveEngine}.
 */

export { createEngine, EngineError, type Engine, type EngineFailure, type EngineOptions, type WasmClientApi } from "./engine.js";
export {
  answerRequest,
  serveEngine,
  type EngineEndpoint,
  type EngineOp,
  type EngineOps,
  type EngineRequest,
  type EngineResponse,
} from "./rpc.js";
