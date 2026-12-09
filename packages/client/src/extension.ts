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
 * extension through `window.postMessage`, so a phishing page still learns it (SPEC §2.2, "✅ proof
 * unusable at the real site; password still exposed to the phishing page"). OPAQUE logins carry no
 * client binding at all (D-063), so they are not origin-bound in extension mode either (D-078).
 *
 * Messages (all on `window`, same window only, `targetOrigin` = the page's own origin):
 * - page → extension: `{channel, to: "extension", session, kind: "open" | "request" | "close", request?}`
 * - extension → page: `{channel, to: "page", session, kind: "ready" | "response" | "closed", binding?, response?}`
 *
 * `session` keeps two clients on one page apart; each gets its own engine in the extension.
 */

import type { WorkerLike } from "./rpc";

/** The message channel name; a new protocol version gets a new name. */
export const EXTENSION_CHANNEL = "unsaid-extension/v1";

/** How long {@link extensionWorker} waits for the extension to answer before failing. */
const DEFAULT_TIMEOUT_MS = 3_000;

/** A `session` value: 32 lowercase hex digits. */
export const SESSION_PATTERN = /^[0-9a-f]{32}$/;

/** A message from the page to the extension's content script. */
export interface PageToExtension {
  readonly channel: typeof EXTENSION_CHANNEL;
  readonly to: "extension";
  readonly session: string;
  readonly kind: "open" | "request" | "close";
  /** `kind: "request"`: an engine request `{id, op, args}` (`rpc.ts`). */
  readonly request?: unknown;
}

/** A message from the extension's content script to the page. */
export interface ExtensionToPage {
  readonly channel: typeof EXTENSION_CHANNEL;
  readonly to: "page";
  readonly session: string;
  readonly kind: "ready" | "response" | "closed";
  /** `kind: "ready"`: the binding the extension puts into this session's proofs. */
  readonly binding?: string;
  /** `kind: "response"`: an engine answer `{id, ok, value | error}`. */
  readonly response?: unknown;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Whether `data` is a well-formed {@link PageToExtension} (used by the content script). */
export function isPageToExtension(data: unknown): data is PageToExtension {
  if (!isRecord(data)) return false;
  if (data["channel"] !== EXTENSION_CHANNEL || data["to"] !== "extension") return false;
  const session = data["session"];
  if (typeof session !== "string" || !SESSION_PATTERN.test(session)) return false;
  const kind = data["kind"];
  if (kind === "request") return isRecord(data["request"]);
  return (kind === "open" || kind === "close") && !Object.hasOwn(data, "request");
}

function newSession(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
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
  const session = newSession();
  const origin = window.location.origin;
  const listeners: Record<"message" | "error" | "messageerror", ((event: Event) => void)[]> = {
    message: [],
    error: [],
    messageerror: [],
  };
  let closed = false;
  let resolveReady: (binding: string) => void = () => undefined;
  let rejectReady: (e: Error) => void = () => undefined;
  const ready = new Promise<string>((resolve, reject) => {
    resolveReady = resolve;
    rejectReady = reject;
  });
  // Callers that never look at `ready` must not see an unhandled rejection.
  ready.catch(() => undefined);

  const send = (kind: PageToExtension["kind"], request?: unknown): void => {
    const message: PageToExtension =
      request === undefined
        ? { channel: EXTENSION_CHANNEL, to: "extension", session, kind }
        : { channel: EXTENSION_CHANNEL, to: "extension", session, kind, request };
    window.postMessage(message, origin);
  };

  const fail = (): void => {
    if (closed) return;
    closed = true;
    cleanup();
    rejectReady(new Error("worker_error"));
    for (const l of listeners.error) l(new Event("error"));
  };

  const onMessage = (event: MessageEvent): void => {
    // Only this window's own content script answers: same window, same origin, our session.
    if (event.source !== window || event.origin !== origin) return;
    const data: unknown = event.data;
    if (!isRecord(data) || data["channel"] !== EXTENSION_CHANNEL || data["to"] !== "page" || data["session"] !== session) {
      return;
    }
    switch (data["kind"]) {
      case "ready": {
        const binding = data["binding"];
        if (typeof binding !== "string") return fail();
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

  const cleanup = (): void => {
    clearTimeout(timer);
    window.removeEventListener("message", onMessage);
  };

  window.addEventListener("message", onMessage);
  const timer = setTimeout(fail, timeoutMs);
  send("open");

  return {
    ready,
    postMessage(message: unknown): void {
      if (closed) throw new Error("worker_error");
      send("request", message);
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
      send("close");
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
