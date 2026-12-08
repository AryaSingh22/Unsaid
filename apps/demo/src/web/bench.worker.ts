/**
 * Web Worker for `/bench`: loads the WASM, does one untimed warm-up run, then `runs` timed runs
 * of `mode` (bench-core). Messages out: `{ kind: "loaded", wasmLoadMs }`, `{ kind: "sample",
 * sample }` per run, `{ kind: "done" }`, or `{ kind: "error", message }`.
 */

import { benchMode, loadWasm, runOnce } from "./bench-core";

interface WorkerScope {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
}

const scope = self as unknown as WorkerScope;

scope.addEventListener("message", (event) => {
  const data: unknown = event.data;
  const runs =
    typeof data === "object" && data !== null && "runs" in data && typeof data.runs === "number" ? data.runs : 0;
  const mode = benchMode(typeof data === "object" && data !== null && "mode" in data ? data.mode : undefined);
  void (async () => {
    try {
      const wasmLoadMs = await loadWasm();
      scope.postMessage({ kind: "loaded", wasmLoadMs });
      runOnce(mode);
      for (let i = 0; i < runs; i++) {
        scope.postMessage({ kind: "sample", sample: runOnce(mode) });
      }
      scope.postMessage({ kind: "done" });
    } catch (e) {
      scope.postMessage({ kind: "error", message: e instanceof Error ? e.name : "error" });
    }
  })();
});
