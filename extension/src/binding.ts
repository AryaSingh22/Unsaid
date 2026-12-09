/**
 * The origin a proof is bound to (SPEC §13.3): taken from what **the browser** says about the
 * port's sender, never from anything the page sent.
 */

/** The parts of `chrome.runtime.MessageSender` the check reads. */
export interface SenderLike {
  readonly id?: string | undefined;
  readonly tab?: object | undefined;
  readonly frameId?: number | undefined;
  readonly url?: string | undefined;
  readonly origin?: string | undefined;
}

/**
 * `value` if it is the ASCII serialization of an `http:`/`https:` origin (HTML Standard:
 * `scheme://host[:port]`, lowercase host, default port omitted, no trailing slash), else `null`.
 */
export function asWebOrigin(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  return url.origin === value ? value : null;
}

/**
 * The origin of the frame a port comes from, or `null` if the port must be refused: it is not
 * from this extension's own content script in a tab, the browser gave no origin, the origin is
 * not a serialized `http(s)` origin, or it disagrees with the frame's URL.
 */
export function senderOrigin(sender: SenderLike, extensionId: string): string | null {
  if (sender.id !== extensionId) return null;
  // A content script: in a tab and a frame. Extension pages and other contexts have no tab.
  if (sender.tab === undefined || typeof sender.frameId !== "number") return null;
  if (typeof sender.origin !== "string" || typeof sender.url !== "string") return null;
  const origin = asWebOrigin(sender.origin);
  if (origin === null) return null;
  let frameOrigin: string;
  try {
    frameOrigin = new URL(sender.url).origin;
  } catch {
    return null;
  }
  return frameOrigin === origin ? origin : null;
}

/** The `client-binding` transcript value for `origin` (SPEC §8.1, §13.3). */
export function bindingFor(origin: string): string {
  return `origin:${origin}`;
}
