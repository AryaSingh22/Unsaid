/**
 * The extension's service worker (SPEC §13.3, D-078): hosts one engine per content-script port.
 *
 * The binding of every proof is `origin:` + the origin **the browser** reports for the port's
 * frame (`port.sender.origin`, checked against `port.sender.url`), fixed when the port opens. No
 * message from the page can name, change or remove it. Ports that do not come from this
 * extension's own content script in a web page are dropped. Pages cannot reach the service worker
 * directly (`externally_connectable` admits nobody).
 *
 * Nothing secret is logged here (CLAUDE.md rule 3); in fact nothing is logged at all.
 */

import { createEngine, type WasmClientApi } from "@unsaid/client/host";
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

import { bindingFor, senderOrigin } from "./binding";
import { PORT_NAME, type WorkerToContent } from "./ports";
import { chromePinStore, EngineSession } from "./session";

const api: WasmClientApi = {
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
};

/** The packaged release WASM (the build refuses an insecure-demo one, CLAUDE.md rule 7). */
const wasmReady: Promise<boolean> = init({ module_or_path: chrome.runtime.getURL("unsaid_wasm_bg.wasm") }).then(
  () => true,
  () => false,
);

const pins = chromePinStore();

// Registered synchronously at the top level, so a port wakes the worker (MV3).
chrome.runtime.onConnect.addListener((port) => {
  const origin = port.name === PORT_NAME ? senderOrigin(port.sender ?? {}, chrome.runtime.id) : null;
  if (origin === null) {
    port.disconnect();
    return;
  }
  const binding = bindingFor(origin);
  let session: EngineSession | undefined;
  let closed = false;
  const send = (message: WorkerToContent): void => {
    if (!closed) port.postMessage(message);
  };
  // One request at a time per port, in arrival order, after the WASM has loaded.
  let queue: Promise<void> = wasmReady.then((ok) => {
    if (closed) return;
    if (!ok) {
      closed = true;
      port.disconnect();
      return;
    }
    session = new EngineSession(createEngine(api, { clientBinding: binding }), origin, pins);
    send({ kind: "ready", binding });
  });

  port.onMessage.addListener((message) => {
    queue = queue.then(async () => {
      if (closed || session === undefined) return;
      if (typeof message !== "object" || message === null || (message as { kind?: unknown }).kind !== "request") return;
      const response = await session.handle((message as { request?: unknown }).request);
      if (response !== null) send({ kind: "response", response });
    });
  });

  port.onDisconnect.addListener(() => {
    closed = true;
    // Frees (and zeroizes) every WASM handle the page's flows still hold. JS string copies of the
    // password are not reachable from here; they are left to the garbage collector.
    void queue.then(() => session?.close());
  });
});
