/**
 * The few `chrome.*` extension APIs this extension uses, declared by hand instead of adding the
 * `@types/chrome` dependency (D-078). Shapes follow the Chrome extension API reference.
 */

declare namespace chrome.runtime {
  /** Who opened a port (`runtime.MessageSender`). Filled in by the browser, not by the page. */
  interface MessageSender {
    /** The extension the sender belongs to. */
    readonly id?: string;
    /** The tab a content script runs in (absent for extension pages). */
    readonly tab?: object;
    /** The frame a content script runs in. */
    readonly frameId?: number;
    /** The frame's URL. */
    readonly url?: string;
    /** The frame's origin, from the browser (Chrome 80+). */
    readonly origin?: string;
  }

  /** A long-lived message channel. Messages are JSON-serialized. */
  interface Port {
    readonly name: string;
    readonly sender?: MessageSender;
    postMessage(message: unknown): void;
    disconnect(): void;
    readonly onMessage: { addListener(listener: (message: unknown, port: Port) => void): void };
    readonly onDisconnect: { addListener(listener: (port: Port) => void): void };
  }

  /** This extension's id. */
  const id: string;
  /** Opens a port to the service worker (from a content script). */
  function connect(info: { name: string }): Port;
  /** The `chrome-extension://<id>/<path>` URL of a packaged file. */
  function getURL(path: string): string;
  /** Ports opened by this extension's own content scripts and pages. */
  const onConnect: { addListener(listener: (port: Port) => void): void };
}

declare namespace chrome.storage {
  /** `chrome.storage.local`: per-profile storage of this extension. */
  const local: {
    get(key: string): Promise<Record<string, unknown>>;
    set(items: Record<string, unknown>): Promise<void>;
  };
}
