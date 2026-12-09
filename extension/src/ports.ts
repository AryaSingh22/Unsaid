/** Messages between the content script and the service worker (one port per page session). */

import type { EngineResponse } from "@unsaid/client/host";

/** The port name; a new protocol version gets a new name. */
export const PORT_NAME = "unsaid-engine/v1";

/** Content script → service worker. */
export interface ContentToWorker {
  readonly kind: "request";
  /** The page's engine request, forwarded as is; the service worker decodes it strictly. */
  readonly request: unknown;
}

/** Service worker → content script. */
export type WorkerToContent =
  | { readonly kind: "ready"; readonly binding: string }
  | { readonly kind: "response"; readonly response: EngineResponse };
