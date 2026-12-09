/**
 * The extension's content script (SPEC §13.3, D-078): relays between the page
 * (`window.postMessage`, `@unsaid/client`'s `extensionWorker`) and the service worker (one
 * `chrome.runtime` port per page session).
 *
 * It accepts only messages posted by its own window (`event.source === window`) from its own
 * origin, on the Unsaid channel, and answers with `targetOrigin` set to that origin, so another
 * frame or window can neither talk to it nor read its answers. It adds nothing of its own: the
 * binding is decided by the service worker from what the browser says about this frame.
 */

import { EXTENSION_CHANNEL, isPageToExtension, type ExtensionToPage } from "@unsaid/client/extension";

import { PORT_NAME, type ContentToWorker } from "./ports";

/** Most page sessions one frame may have open at once. */
const MAX_SESSIONS = 4;

function main(): void {
  const origin = window.location.origin;
  if (window.location.protocol !== "http:" && window.location.protocol !== "https:") return;
  const ports = new Map<string, chrome.runtime.Port>();

  const toPage = (session: string, rest: Omit<ExtensionToPage, "channel" | "to" | "session">): void => {
    const message: ExtensionToPage = { channel: EXTENSION_CHANNEL, to: "page", session, ...rest };
    window.postMessage(message, origin);
  };

  const open = (session: string): void => {
    if (ports.has(session) || ports.size >= MAX_SESSIONS) return;
    const port = chrome.runtime.connect({ name: PORT_NAME });
    ports.set(session, port);
    port.onMessage.addListener((message) => {
      if (typeof message !== "object" || message === null) return;
      const m = message as { kind?: unknown; binding?: unknown; response?: unknown };
      if (m.kind === "ready" && typeof m.binding === "string") {
        toPage(session, { kind: "ready", binding: m.binding });
      } else if (m.kind === "response" && typeof m.response === "object" && m.response !== null) {
        toPage(session, { kind: "response", response: m.response });
      }
    });
    port.onDisconnect.addListener(() => {
      if (ports.get(session) === port) {
        ports.delete(session);
        toPage(session, { kind: "closed" });
      }
    });
  };

  window.addEventListener("message", (event: MessageEvent) => {
    if (event.source !== window || event.origin !== origin) return;
    const data: unknown = event.data;
    if (!isPageToExtension(data)) return;
    switch (data.kind) {
      case "open":
        open(data.session);
        return;
      case "request": {
        const message: ContentToWorker = { kind: "request", request: data.request };
        ports.get(data.session)?.postMessage(message);
        return;
      }
      case "close": {
        const port = ports.get(data.session);
        ports.delete(data.session);
        port?.disconnect();
        return;
      }
    }
  });
}

main();
