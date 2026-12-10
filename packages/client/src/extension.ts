/**
 * Extension mode, page side (SPEC §13.3, S27, D-078): run the engine inside the Unsaid browser
 * extension instead of a Web Worker, so that the extension, not the page, chooses the proof's
 * `client-binding` (`origin:<the page's origin>`, as the browser reports it to the extension).
 *
 * ```ts
 * const binding = await detectUnsaidExtension();       // "origin:https://example.com" or null
 * const unsaid = createUnsaidClient({ realm, worker: binding === null ? undefined : extensionWorker });
 * ```
 *
 * The page keeps doing the network requests (same origin, same cookies, same CSRF check); the
 * extension only runs the engine's operations and puts its own binding into every Schnorr proof.
 * The page cannot choose or change that binding: no message carries one.
 *
 * What this does **not** change: the password is still typed into the page and passed to the
 * extension, so a phishing page still learns it (SPEC §2.2, "✅ proof unusable at the real site;
 * password still exposed to the phishing page"). OPAQUE logins carry no client binding at all
 * (D-063), so they are not origin-bound in extension mode either (D-078).
 *
 * Messages (R6 M1, S33b, D-091):
 * - Handshake, on `window` (same window only, `targetOrigin` = the page's own origin), page →
 *   extension: `{channel, to: "extension", kind: "open"}` with one transferred `MessagePort`.
 *   It carries no password or key.
 * - Everything else goes over that port, never as a `window` event:
 *   page → extension `{kind: "request", request} | {kind: "close"}`,
 *   extension → page `{kind: "ready", binding} | {kind: "response", response} | {kind: "closed"}`.
 *
 * Each `open` (one per client worker) gets its own port and its own engine in the extension.
 *
 * Moving the traffic onto a port keeps passwords out of `window` `message` events, which every
 * script in the page and every extension's content script can listen to without targeting
 * Unsaid. It does not protect against code that runs in the page and targets Unsaid: such code
 * can take the port from the `open` event, or call the client itself (XSS is out of scope, D-078).
 */

import type { WorkerLike } from "./rpc.js";

/**
 * The handshake's channel name; a new protocol version gets a new name. `v2` (S33b): the
 * traffic after `open` goes over a transferred `MessagePort`. A `v1` extension never answers a
 * `v2` page (and the other way round), so a version mismatch looks like "no extension".
 */
export const EXTENSION_CHANNEL = "unsaid-extension/v2";

/** How long {@link extensionWorker} waits for the extension to answer before failing. */
const DEFAULT_TIMEOUT_MS = 3_000;

/** The handshake message from the page to the extension's content script (on `window`). */
export interface ExtensionOpen {
  readonly channel: typeof EXTENSION_CHANNEL;
  readonly to: "extension";
  readonly kind: "open";
}

/** A message from the page to the extension's content script, on the session's port. */
export type PageToExtension =
  | {
      readonly kind: "request";
      /** An engine request `{id, op, args}` (`rpc.ts`). */
      readonly request: unknown;
    }
  | { readonly kind: "close" };

/** A message from the extension's content script to the page, on the session's port. */
export type ExtensionToPage =
  | {
      readonly kind: "ready";
      /** The binding the extension puts into this session's proofs. */
      readonly binding: string;
    }
  | {
      readonly kind: "response";
      /** An engine answer `{id, ok, value | error}`. */
      readonly response: unknown;
    }
  | { readonly kind: "closed" };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasExactKeys(v: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(v);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(v, k));
}

/** Whether `data` is a well-formed {@link ExtensionOpen} (used by the content script). */
export function isExtensionOpen(data: unknown): data is ExtensionOpen {
  return (
    isRecord(data) &&
    hasExactKeys(data, ["channel", "to", "kind"]) &&
    data["channel"] === EXTENSION_CHANNEL &&
    data["to"] === "extension" &&
    data["kind"] === "open"
  );
}

/** Whether `data` is a well-formed {@link PageToExtension} (used by the content script). */
export function isPageToExtension(data: unknown): data is PageToExtension {
  if (!isRecord(data)) return false;
  if (data["kind"] === "request") return hasExactKeys(data, ["kind", "request"]) && isRecord(data["request"]);
  return data["kind"] === "close" && hasExactKeys(data, ["kind"]);
}

/** Options of {@link extensionWorker} and {@link detectUnsaidExtension}. */
export interface ExtensionWorkerOptions {
  /** How long to wait for the extension's first answer, in ms. Default 3000. */
  readonly timeoutMs?: number;
}

/** An {@link extensionWorker} result that also says which binding the extension uses. */
export interface ExtensionWorker extends WorkerLike {
  /** Resolves with the extension's binding (`origin:…`), or rejects if it does not answer. */
  readonly ready: Promise<string>;
}

/**
 * A {@link WorkerLike} served by the Unsaid extension: pass it as `createUnsaidClient`'s
 * `worker` option. If the extension does not answer within `timeoutMs` (not installed, not
 * enabled on this site), or its connection ends, the worker reports an `error`, and pending and
 * later calls fail with `worker_error` until the client starts a new one.
 */
export function extensionWorker(options: ExtensionWorkerOptions = {}): ExtensionWorker {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const origin = window.location.origin;
  const channel = new MessageChannel();
  const port = channel.port1;
  const listeners: Record<"message" | "error" | "messageerror", ((event: Event) => void)[]> = {
    message: [],
    error: [],
    messageerror: [],
  };
  let closed = false;
  let isReady = false;
  let resolveReady: (binding: string) => void = () => undefined;
  let rejectReady: (e: Error) => void = () => undefined;
  const ready = new Promise<string>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  // Callers that never look at `ready` must not see an unhandled rejection.
  ready.catch(() => undefined);

  const send = (message: PageToExtension): void => {
    port.postMessage(message);
  };

  const cleanup = (): void => {
    clearTimeout(timer);
    port.onmessage = null;
    port.onmessageerror = null;
  };

  const fail = (): void => {
    if (closed) return;
    closed = true;
    cleanup();
    port.close();
    rejectReady(new Error("worker_error"));
    for (const l of listeners.error) l(new Event("error"));
  };

  // Only the content script holds the other end of this port.
  port.onmessage = (event: MessageEvent): void => {
    const data: unknown = event.data;
    if (!isRecord(data)) return;
    switch (data["kind"]) {
      case "ready": {
        const binding = data["binding"];
        if (isReady || typeof binding !== "string") return fail();
        isReady = true;
        clearTimeout(timer);
        resolveReady(binding);
        return;
      }
      case "response":
        for (const l of listeners.message) l(new MessageEvent("message", { data: data["response"] }));
        return;
      case "closed":
        return fail();
      default:
        return;
    }
  };
  port.onmessageerror = (): void => fail();

  const timer = setTimeout(fail, timeoutMs);
  const open: ExtensionOpen = { channel: EXTENSION_CHANNEL, to: "extension", kind: "open" };
  window.postMessage(open, origin, [channel.port2]);

  return {
    ready,
    postMessage(message: unknown): void {
      if (closed) throw new Error("worker_error");
      send({ kind: "request", request: message });
    },
    addEventListener(type, listener): void {
      listeners[type].push(listener);
    },
    terminate(): void {
      if (closed) return;
      closed = true;
      cleanup();
      rejectReady(new Error("worker_error"));
      // The extension drops this session's engine, and every password or key still held in it.
      send({ kind: "close" });
      port.close();
    },
  };
}

/**
 * Whether the Unsaid extension serves this page: resolves with the binding it would put into
 * proofs (`"origin:" + this page's origin`, as the browser reports it), or `null` if it does not
 * answer within `timeoutMs` (default 3000).
 */
export async function detectUnsaidExtension(options: ExtensionWorkerOptions = {}): Promise<string | null> {
  const w = extensionWorker(options);
  try {
    return await w.ready;
  } catch {
    return null;
  } finally {
    w.terminate();
  }
}
