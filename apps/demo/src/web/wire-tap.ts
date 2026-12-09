/**
 * The network inspector's tap (SPEC §14 panel 1, S22): wraps `fetch` so the lab can show each
 * login request body exactly as it was sent, byte for byte, for both the legacy site and Unsaid.
 *
 * `main.tsx` imports this module before anything else, so the wrapper is in place before
 * `@unsaid/client` loads. Nothing is recorded unless the lab page has turned the tap on
 * ({@link setTapEnabled}), and even then only requests to {@link TAPPED_PATHS}: the register and
 * login endpoints, whose bodies hold no secrets except the legacy password the lab means to show.
 * Bodies that carry tokens (verify, reset, password change) are never recorded. Records stay in
 * this page's memory. They are never stored or sent anywhere.
 */

import { LEGACY_BASE, UNSAID_LAB_BASE } from "../shared/config";

/** Which login system a request went to. */
export type WireSide = "legacy" | "unsaid";

/** One recorded request. */
export interface WireRecord {
  readonly id: number;
  readonly side: WireSide;
  readonly method: string;
  /** The path, e.g. `/unsaid-lab/login/finish`. */
  readonly path: string;
  /** The body exactly as sent, or a placeholder for one that is not text. */
  readonly body: string;
  /** The response status, once it is known (`null` before then and on a network error). */
  readonly status: number | null;
}

/** The recorded paths, and which side each belongs to. */
export const TAPPED_PATHS: ReadonlyMap<string, WireSide> = new Map<string, WireSide>([
  [`${LEGACY_BASE}/register`, "legacy"],
  [`${LEGACY_BASE}/login`, "legacy"],
  ...[
    "/register",
    "/login/start",
    "/login/finish",
    "/opaque/register/start",
    "/opaque/register/finish",
    "/opaque/login/start",
    "/opaque/login/finish",
  ].map((p): [string, WireSide] => [`${UNSAID_LAB_BASE}${p}`, "unsaid"]),
]);

let enabled = false;
let nextId = 1;
let records: readonly WireRecord[] = [];
const listeners = new Set<() => void>();

function publish(next: readonly WireRecord[]): void {
  records = next;
  for (const l of listeners) l();
}

/** Turns recording on (the lab is open) or off. */
export function setTapEnabled(on: boolean): void {
  enabled = on;
}

/** Forgets every record. */
export function clearWire(): void {
  publish([]);
}

/** The records so far, oldest first (a new array after every change, for `useSyncExternalStore`). */
export function wireRecords(): readonly WireRecord[] {
  return records;
}

/** Calls `listener` after every change; returns the unsubscribe function. */
export function subscribeWire(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

const decoder = new TextDecoder();

/** The body text of a request, without consuming it. */
async function bodyText(input: RequestInfo | URL, init: RequestInit | undefined): Promise<string> {
  const body = init?.body;
  if (body === undefined || body === null) {
    if (input instanceof Request) return input.body === null ? "" : await input.clone().text();
    return "";
  }
  if (typeof body === "string") return body;
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return decoder.decode(body);
  if (body instanceof Blob) return await body.text();
  if (body instanceof URLSearchParams) return body.toString();
  return "[body that is not text]";
}

/** The tapped path and side of a request, if it is one to record. */
function tapped(input: RequestInfo | URL): { path: string; side: WireSide } | null {
  const raw = input instanceof Request ? input.url : input instanceof URL ? input.href : input;
  let url: URL;
  try {
    url = new URL(raw, window.location.href);
  } catch {
    return null;
  }
  if (url.origin !== window.location.origin) return null;
  const side = TAPPED_PATHS.get(url.pathname);
  return side === undefined ? null : { path: url.pathname, side };
}

const originalFetch = globalThis.fetch.bind(globalThis);

globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
  const hit = enabled ? tapped(input) : null;
  if (hit === null) return originalFetch(input, init);
  const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
  const id = nextId++;
  publish([...records, { id, side: hit.side, method, path: hit.path, body: await bodyText(input, init), status: null }]);
  const res = await originalFetch(input, init);
  publish(records.map((r) => (r.id === id ? { ...r, status: res.status } : r)));
  return res;
};
