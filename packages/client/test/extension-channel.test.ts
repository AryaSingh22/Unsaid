// S33b (R6 M1, D-091): after the extension handshake, page ↔ content-script traffic runs over a
// transferred `MessagePort`, so no `window` `message` event carries a request (or a password).
// And the `wasm` option: the default worker's first message pins the `.wasm` with an SRI hash.

import { afterEach, describe, expect, it, vi } from "vitest";
import { createEngine } from "../src/engine";
import {
  detectUnsaidExtension,
  EXTENSION_CHANNEL,
  extensionWorker,
  isExtensionOpen,
  isPageToExtension,
} from "../src/extension";
import { createUnsaidClient, UnsaidClientError, type UnsaidClient } from "../src/index";
import { answerRequestAsync, fetchWasm, isSriHash, wasmSourceFrom, type EngineEndpoint, type EngineRequest } from "../src/rpc";
import { MockServer, ORIGIN, REALM, wasm } from "./harness";

const PASSWORD = "correct horse battery staple";
const REAL = `origin:${ORIGIN}`;
const SRI = `sha384-${"A".repeat(64)}`;

/**
 * A page `window`: `postMessage` dispatches a `message` event (structured clone, same window,
 * the page's origin, transferred ports), and every event any listener could see is recorded.
 */
class FakeWindow extends EventTarget {
  readonly location = { origin: ORIGIN };
  /** The `data` of every `message` event dispatched on this window. */
  readonly seen: unknown[] = [];

  constructor() {
    super();
    this.addEventListener("message", (event) => this.seen.push((event as MessageEvent).data));
  }

  postMessage(data: unknown, targetOrigin: string, transfer: MessagePort[] = []): void {
    expect(targetOrigin).toBe(ORIGIN);
    const event = Object.assign(new Event("message"), {
      data: structuredClone(data),
      origin: ORIGIN,
      source: this,
      ports: transfer,
    });
    setTimeout(() => this.dispatchEvent(event), 0);
  }
}

/**
 * What the extension's content script and service worker do, in one place: accept `open` from
 * this window with one port, then serve engine requests bound to the real origin on that port.
 */
function fakeExtension(win: FakeWindow): { relayed: EngineRequest[]; ports: MessagePort[] } {
  const relayed: EngineRequest[] = [];
  const ports: MessagePort[] = [];
  win.addEventListener("message", (e) => {
    const event = e as MessageEvent;
    if ((event.source as unknown) !== win || event.origin !== ORIGIN || !isExtensionOpen(event.data)) return;
    const [port, ...rest] = event.ports;
    if (port === undefined || rest.length !== 0) return;
    ports.push(port);
    const engine = createEngine(wasm, { clientBinding: REAL });
    port.onmessage = (m: MessageEvent): void => {
      const data: unknown = m.data;
      if (!isPageToExtension(data)) return;
      if (data.kind === "close") {
        engine.discardAll();
        port.close();
        return;
      }
      const request = data.request as EngineRequest;
      relayed.push(request);
      void answerRequestAsync(engine, request).then((response) => port.postMessage({ kind: "response", response }));
    };
    port.postMessage({ kind: "ready", binding: REAL });
  });
  return { relayed, ports };
}

let open: UnsaidClient[] = [];

afterEach(() => {
  for (const c of open) c.close();
  open = [];
  vi.unstubAllGlobals();
});

describe("extension mode over a MessageChannel (R6 M1)", () => {
  it("no window message event carries a request after open; the requests go over the port", async () => {
    const win = new FakeWindow();
    vi.stubGlobal("window", win);
    const ext = fakeExtension(win);
    const server = new MockServer(undefined, true);
    const c = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => extensionWorker() });
    open.push(c);

    await c.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/login/finish")[0]?.["client_binding"]).toBe(REAL);

    // Positive control: the password did reach the extension, over the port.
    const prepares = ext.relayed.filter((r) => r.op === "prepare");
    expect(prepares.length).toBeGreaterThanOrEqual(2);
    expect(prepares.every((r) => r.op === "prepare" && r.args.password === PASSWORD)).toBe(true);
    expect(ext.relayed.map((r) => r.op)).toContain("login");

    // On `window`: only the handshake, which carries nothing but the channel name.
    expect(win.seen.length).toBeGreaterThan(0);
    for (const data of win.seen) {
      expect(data).toEqual({ channel: EXTENSION_CHANNEL, to: "extension", kind: "open" });
    }
    expect(win.seen.some((d) => typeof d === "object" && d !== null && Object.hasOwn(d, "request"))).toBe(false);
    expect(JSON.stringify(win.seen)).not.toContain(PASSWORD);
  });

  it("each open gets its own port; terminate sends close on it and the extension drops the engine", async () => {
    const win = new FakeWindow();
    vi.stubGlobal("window", win);
    const ext = fakeExtension(win);
    const a = extensionWorker();
    const b = extensionWorker();
    await expect(a.ready).resolves.toBe(REAL);
    await expect(b.ready).resolves.toBe(REAL);
    expect(ext.ports).toHaveLength(2);
    a.terminate();
    b.terminate();
    expect(() => a.postMessage({ id: 1, op: "discard", args: { ticket: 1 } })).toThrow("worker_error");
    expect(win.seen).toHaveLength(2);
  });

  it("without an extension, ready rejects after the timeout and detect says null", async () => {
    vi.stubGlobal("window", new FakeWindow());
    const w = extensionWorker({ timeoutMs: 20 });
    const errors: Event[] = [];
    w.addEventListener("error", (e) => errors.push(e));
    await expect(w.ready).rejects.toThrow("worker_error");
    expect(errors).toHaveLength(1);
    await expect(detectUnsaidExtension({ timeoutMs: 20 })).resolves.toBeNull();
  });

  it("the content script's decoders are strict", () => {
    const openMsg = { channel: EXTENSION_CHANNEL, to: "extension", kind: "open" };
    expect(isExtensionOpen(openMsg)).toBe(true);
    expect(isExtensionOpen({ ...openMsg, channel: "unsaid-extension/v1" })).toBe(false);
    expect(isExtensionOpen({ ...openMsg, session: "0".repeat(32) })).toBe(false);
    expect(isExtensionOpen({ ...openMsg, request: { id: 1 } })).toBe(false);
    expect(isExtensionOpen({ ...openMsg, kind: "request" })).toBe(false);
    expect(isPageToExtension({ kind: "request", request: { id: 1, op: "discard", args: {} } })).toBe(true);
    expect(isPageToExtension({ kind: "request", request: [] })).toBe(false);
    expect(isPageToExtension({ kind: "request", request: {}, extra: 1 })).toBe(false);
    expect(isPageToExtension({ kind: "close" })).toBe(true);
    expect(isPageToExtension({ kind: "close", request: {} })).toBe(false);
    expect(isPageToExtension({ kind: "open" })).toBe(false);
  });
});

/** A DOM `Worker` stand-in that records what the client posts to it. */
class StubWorker {
  static created: StubWorker[] = [];
  readonly posted: unknown[] = [];
  constructor(
    readonly url: URL,
    readonly options: unknown,
  ) {
    StubWorker.created.push(this);
  }
  postMessage(message: unknown): void {
    this.posted.push(message);
  }
  addEventListener(): void {}
  terminate(): void {}
}

/** Starts the client's default worker (first call) and returns what it was sent. */
async function firstMessages(options: { wasm?: { url: string; integrity: string } }): Promise<unknown[]> {
  StubWorker.created = [];
  vi.stubGlobal("Worker", StubWorker);
  vi.stubGlobal("location", { href: "https://example.com/app/login" });
  const c = createUnsaidClient({ realm: REALM, fetch: new MockServer().fetch, ...options });
  const pending = c.login({ username: "alice", password: PASSWORD }).catch((e: unknown) => e);
  await Promise.resolve();
  c.close();
  expect(await pending).toBeInstanceOf(UnsaidClientError);
  expect(StubWorker.created).toHaveLength(1);
  return StubWorker.created[0]?.posted ?? [];
}

describe("the wasm option (R6 carry-forward, D-076, D-091)", () => {
  it("the default worker's first message pins the .wasm, before any request", async () => {
    const posted = await firstMessages({ wasm: { url: "../assets/unsaid_wasm_bg-abc.wasm", integrity: SRI } });
    expect(posted[0]).toEqual({ loadWasm: { url: "https://example.com/assets/unsaid_wasm_bg-abc.wasm", integrity: SRI } });
    expect((posted[1] as { op?: unknown }).op).toBe("prepare");
  });

  it("without it, the first message says load unpinned", async () => {
    const posted = await firstMessages({});
    expect(posted[0]).toEqual({ loadWasm: null });
  });

  it("refuses a malformed pin, and a pin together with a custom worker", () => {
    const fetch = new MockServer().fetch;
    const bad: unknown[] = [
      { url: "/x.wasm", integrity: "sha384-short" },
      { url: "/x.wasm", integrity: `sha1-${"A".repeat(28)}` },
      { url: "/x.wasm", integrity: `${SRI} ${SRI}` },
      { url: "/x.wasm", integrity: `md5-${"A".repeat(64)}` },
      { url: "javascript:alert(1)", integrity: SRI },
      { url: 7, integrity: SRI },
      { url: "/x.wasm", integrity: SRI, extra: true },
      "sha384-…",
    ];
    vi.stubGlobal("location", { href: "https://example.com/" });
    for (const w of bad) {
      expect(() => createUnsaidClient({ realm: REALM, fetch, wasm: w as { url: string; integrity: string } })).toThrow(
        UnsaidClientError,
      );
    }
    const pin = { url: "/x.wasm", integrity: SRI };
    expect(() => createUnsaidClient({ realm: REALM, fetch, wasm: pin, worker: () => new StubWorker(new URL(ORIGIN), {}) })).toThrow(
      UnsaidClientError,
    );
    expect(() => createUnsaidClient({ realm: REALM, fetch, wasm: pin }).close()).not.toThrow();
  });

  it("accepts exactly one sha256, sha384 or sha512 hash of the right length", () => {
    expect(isSriHash(`sha256-${"a".repeat(43)}=`)).toBe(true);
    expect(isSriHash(SRI)).toBe(true);
    expect(isSriHash(`sha512-${"+/".repeat(43)}==`)).toBe(true);
    expect(isSriHash(`sha384-${"A".repeat(63)}`)).toBe(false);
    expect(isSriHash(`sha384-${"A".repeat(64)}=`)).toBe(false);
    expect(isSriHash(`SHA384-${"A".repeat(64)}`)).toBe(false);
  });
});

/** A worker `self` the test can post to. */
function endpoint(): EngineEndpoint & { send(data: unknown): void } {
  const target = new EventTarget();
  return {
    postMessage(): void {},
    addEventListener(type, listener): void {
      target.addEventListener(type, listener as EventListener);
    },
    send(data: unknown): void {
      target.dispatchEvent(Object.assign(new Event("message"), { data }));
    },
  };
}

describe("worker side: wasmSourceFrom and fetchWasm", () => {
  const source = { url: "https://example.com/assets/u.wasm", integrity: SRI };

  it("the first message decides; later ones change nothing", async () => {
    const e = endpoint();
    const decided = wasmSourceFrom(e);
    e.send({ loadWasm: source });
    e.send({ loadWasm: null });
    await expect(decided).resolves.toEqual(source);
  });

  it("an engine request first (custom worker factory) or loadWasm null loads unpinned", async () => {
    const a = endpoint();
    const first = wasmSourceFrom(a);
    a.send({ id: 1, op: "prepare", args: {} });
    a.send({ loadWasm: source });
    await expect(first).resolves.toBeNull();
    const b = endpoint();
    const second = wasmSourceFrom(b);
    b.send({ loadWasm: null });
    await expect(second).resolves.toBeNull();
  });

  it.each([
    { loadWasm: { url: source.url } },
    { loadWasm: { ...source, integrity: "sha384-nope" } },
    { loadWasm: { ...source, url: "file:///etc/passwd" } },
    { loadWasm: { ...source, url: "/relative.wasm" } },
    { loadWasm: source, extra: 1 },
    { loadWasm: "yes" },
  ])("a malformed loadWasm fails closed: %j", async (message) => {
    const e = endpoint();
    const decided = wasmSourceFrom(e);
    e.send(message);
    await expect(decided).rejects.toThrow("worker_error");
  });

  it("fetchWasm passes the SRI hash to fetch", async () => {
    const calls: [string, RequestInit][] = [];
    const response = new Response(new Uint8Array([0, 97, 115, 109]));
    await expect(
      fetchWasm(source, (url, init) => {
        calls.push([url, init]);
        return Promise.resolve(response);
      }),
    ).resolves.toBe(response);
    expect(calls).toEqual([[source.url, { integrity: SRI, credentials: "same-origin", redirect: "error" }]]);
  });
});
