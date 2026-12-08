/**
 * The Web Worker entry (SPEC §6: the KDF never runs on the UI thread). Loads the web build of
 * `unsaid-wasm` and serves the engine to the main thread over `postMessage`.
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
import { createEngine } from "./engine";
import { serveEngine, type EngineEndpoint } from "./rpc";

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
  }),
);
serveEngine(engine, self as unknown as EngineEndpoint);
