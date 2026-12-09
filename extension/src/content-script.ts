/**
 * The extension's content script (SPEC §13.3, D-078): relays between the page
 * (`@unsaid/client`'s `extensionWorker`) and the service worker (one `chrome.runtime` port per
 * page session).
 *
 * Handshake (R6 M1, S33b, D-091): the page posts `open` on `window` with one transferred
 * `MessagePort`. The content script accepts it only from its own window
 * (`event.source === window`) and its own origin, on the Unsaid channel, with exactly one port.
 * From then on, requests and answers go over that port and never as `window` `message` events,
 * so a password is not broadcast to every listener in the page. Another frame or window can
 * neither open a session nor read its traffic. The content script adds nothing of its own: the
 * service worker decides the binding from what the browser says about this frame.
 */

import { isExtensionOpen, isPageToExtension, type ExtensionToPage } from "@unsaid/client/extension";

import { PORT_NAME, type ContentToWorker } from "./ports";

/** Most page sessions one frame may have open at once. */
const MAX_SESSIONS = 4;

function main(): void {
  const origin = window.location.origin;
  if (window.location.protocol !== "http:" && window.location.protocol !== "https:") return;
  /** Each page port and the service-worker port it is relayed to. */
  const sessions = new Map<MessagePort, chrome.runtime.Port>();

  const open = (page: MessagePort): void => {
    if (sessions.size >= MAX_SESSIONS) {
      page.close();
      return;
    }
    const toPage = (message: ExtensionToPage): void => page.postMessage(message);
    const worker = chrome.runtime.connect({ name: PORT_NAME });
    sessions.set(page, worker);

    const end = (): void => {
      if (sessions.get(page) !== worker) return;
      sessions.delete(page);
      page.onmessage = null;
      page.onmessageerror = null;
      page.close();
      worker.disconnect();
    };

    worker.onMessage.addListener((message) => {
      if (typeof message !== "object" || message === null) return;
      const m = message as { kind?: unknown; binding?: unknown; response?: unknown };
      if (m.kind === "ready" && typeof m.binding === "string") {
        toPage({ kind: "ready", binding: m.binding });
      } else if (m.kind === "response" && typeof m.response === "object" && m.response !== null) {
        toPage({ kind: "response", response: m.response });
      }
    });
    worker.onDisconnect.addListener(() => {
      if (sessions.get(page) !== worker) return;
      toPage({ kind: "closed" });
      end();
    });

    page.onmessage = (event: MessageEvent): void => {
      const data: unknown = event.data;
      if (!isPageToExtension(data)) return;
      if (data.kind === "close") {
        end();
        return;
      }
      const message: ContentToWorker = { kind: "request", request: data.request };
      worker.postMessage(message);
    };
    page.onmessageerror = (): void => end();
  };

  window.addEventListener("message", (event: MessageEvent) => {
    if (event.source !== window || event.origin !== origin) return;
    if (!isExtensionOpen(event.data)) return;
    const [page, ...rest] = event.ports;
    if (page === undefined || rest.length !== 0) return;
    open(page);
  });
}

main();
