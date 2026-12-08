/**
 * The Web Worker entry (SPEC §6: the KDF never runs on the UI thread). Loads the web build of
 * `unsaid-wasm` and serves the engine to the main thread over `postMessage`.
 */

import init, { deriveKeypair, normalizeEmail, normalizePassword, normalizeUsername, prove } from "unsaid-wasm";
import { createEngine } from "./engine";
import { serveEngine, type EngineEndpoint } from "./rpc";

const engine = init().then(() => createEngine({ normalizeUsername, normalizeEmail, normalizePassword, deriveKeypair, prove }));
serveEngine(engine, self as unknown as EngineEndpoint);
