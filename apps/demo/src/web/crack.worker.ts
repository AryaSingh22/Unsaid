/**
 * Web Worker for the attack lab's cracker (S23, `crack-core.ts`). Message in: `{ dump }`, a
 * database dump as `POST /lab/breach/dump` returned it. Messages out: every `CrackEvent`, then
 * `{ kind: "done" }`, or `{ kind: "error", message }`. The page stops a run by terminating the
 * worker.
 */

import { parseDump } from "../shared/dump";
import { WORDLIST, crackAll, targetsOf } from "./crack-core";

interface WorkerScope {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
}

const scope = self as unknown as WorkerScope;

scope.addEventListener("message", (event) => {
  const data: unknown = event.data;
  const dump = parseDump(typeof data === "object" && data !== null && "dump" in data ? data.dump : undefined);
  void (async () => {
    try {
      await crackAll(targetsOf(dump), WORDLIST, (e) => scope.postMessage(e));
      scope.postMessage({ kind: "done" });
    } catch (e) {
      scope.postMessage({ kind: "error", message: e instanceof Error ? e.name : "error" });
    }
  })();
});
