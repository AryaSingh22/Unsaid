// Extension mode at the client level (SPEC §13.3, S27, D-078) and the OPAQUE-only option (R4 M4,
// D-069). The engine host fixes the binding (`createEngine(wasm, { clientBinding })`, as the
// extension's service worker does); the client sends it as `client_binding`; a real verifier with
// `requireOriginBinding` decides. The phishing case is an engine bound to another origin.

import { afterEach, describe, expect, it } from "vitest";
import { createEngine } from "../src/engine";
import { createUnsaidClient, UnsaidClientError, type UnsaidClient, type UnsaidClientOptions } from "../src/index";
import { toBase64Url } from "../src/wire";
import { FakeWorker, MockServer, ORIGIN, REALM, wasm } from "./harness";

const PASSWORD = "correct horse battery staple";
const REAL = `origin:${ORIGIN}`;
const PHISHING = "origin:https://examp1e.com";
const KDF_V1 = { alg: "argon2id", m_kib: 19456, t: 2, p: 1 } as const;
const KDF_V2 = { alg: "argon2id", m_kib: 19456, t: 3, p: 1 } as const;

let open: UnsaidClient[] = [];

function client(
  server: MockServer,
  binding?: string,
  extra: Partial<UnsaidClientOptions> = {},
): { client: UnsaidClient; worker: FakeWorker } {
  const worker = new FakeWorker(createEngine(wasm, binding === undefined ? {} : { clientBinding: binding }));
  const c = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker, ...extra });
  open.push(c);
  return { client: c, worker };
}

async function rejection(p: Promise<unknown>): Promise<UnsaidClientError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(UnsaidClientError);
    return e as UnsaidClientError;
  }
  throw new Error("expected a rejection");
}

async function registered(server: MockServer, username = "alice", mode?: "opaque-v1"): Promise<void> {
  const reg = client(server, undefined, mode === undefined ? {} : { mode });
  await reg.client.register({ username, email: `${username}@example.com`, password: PASSWORD });
}

/** A `login/start` answer for a Schnorr account, made up by whoever rewrites the response. */
function schnorrAnswer(): Response {
  const random = (n: number): string => toBase64Url(crypto.getRandomValues(new Uint8Array(n)));
  const body = {
    challenge_id: random(16),
    nonce: random(32),
    salt: random(16),
    kdf: KDF_V1,
    mode: "schnorr-v1",
    expires_at: new Date(Date.now() + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  };
  return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("client binding (SPEC §8.1, §13.3)", () => {
  it("a proof bound to the real origin logs in where binding is required, and says so on the wire", async () => {
    const server = new MockServer(undefined, true);
    await registered(server);
    const { client: c, worker } = client(server, REAL);
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/login/finish")[0]?.["client_binding"]).toBe(REAL);
    expect(worker.engine.held).toBe(0);
  });

  it("web-unbound is refused when binding is required, and the field is omitted", async () => {
    const server = new MockServer(undefined, true);
    await registered(server);
    const { client: c } = client(server);
    expect((await rejection(c.login({ username: "alice", password: PASSWORD }))).code).toBe("invalid_credentials");
    expect(Object.hasOwn(server.bodies("/login/finish")[0] ?? {}, "client_binding")).toBe(false);
  });

  it.each([false, true])("a proof made on a phishing origin is refused (requireOriginBinding %s)", async (required) => {
    const server = new MockServer(undefined, required);
    await registered(server);
    // As sent: the binding is outside the accept set.
    const { client: c } = client(server, PHISHING);
    expect((await rejection(c.login({ username: "alice", password: PASSWORD }))).code).toBe("invalid_credentials");
    // Relayed with the binding rewritten to the real one: the transcript differs, the proof fails.
    const relay = client(server, PHISHING);
    server.overrides.set("/login/finish", (body) => {
      server.overrides.delete("/login/finish");
      const rewritten = JSON.stringify({ ...(JSON.parse(body) as object), client_binding: REAL });
      return server.fetch("/unsaid/login/finish", { method: "POST", body: rewritten }) as unknown as Response;
    });
    expect((await rejection(relay.client.login({ username: "alice", password: PASSWORD }))).code).toBe(
      "invalid_credentials",
    );
    expect(server.session).toBeUndefined();
  });

  it("change-password and upgrade proofs carry the binding too", async () => {
    // Registered under kdf_v1, logged in where kdf_v2 is the default: the upgrade is offered.
    const server = new MockServer(JSON.stringify(KDF_V2), true);
    await registered(server);
    const { client: c } = client(server, REAL, { kdf: KDF_V2 });
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/upgrade")[0]?.["client_binding"]).toBe(REAL);
    expect(JSON.parse(server.records.get("alice") ?? "{}")["kdf"]).toEqual(KDF_V2);
    await expect(c.changePassword({ oldPassword: PASSWORD, newPassword: `${PASSWORD}!` })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/password/change")[0]?.["client_binding"]).toBe(REAL);
  });
});

describe("opaqueOnly (R4 M4, D-069)", () => {
  it("refuses a Schnorr mode answer for an OPAQUE account: no proof, no login/finish", async () => {
    const server = new MockServer();
    await registered(server, "alice", "opaque-v1");
    server.overrides.set("/login/start", () => schnorrAnswer());
    const { client: c, worker } = client(server, undefined, { opaqueOnly: true });
    expect((await rejection(c.login({ username: "alice", password: PASSWORD }))).code).toBe("unsupported_mode");
    expect(server.calls.filter((x) => x.path !== "/opaque/register/start" && x.path !== "/opaque/register/finish").map((x) => x.path)).toEqual([
      "/login/start",
    ]);
    // The worker was never asked for a proof, and holds nothing.
    expect(worker.received.map((m) => (m as { op: string }).op)).toEqual(["prepare", "discard"]);
    expect(worker.engine.held).toBe(0);

    // A client without the option would have sent a proof: the downgrade the option prevents.
    const plain = client(server);
    await rejection(plain.client.login({ username: "alice", password: PASSWORD }));
    expect(server.bodies("/login/finish")).toHaveLength(1);
  });

  it("refuses a Schnorr answer to password/change/start too", async () => {
    const server = new MockServer();
    await registered(server, "alice", "opaque-v1");
    const { client: c, worker } = client(server, undefined, { opaqueOnly: true });
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    server.overrides.set("/password/change/start", () => schnorrAnswer());
    expect((await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: `${PASSWORD}!` }))).code).toBe(
      "unsupported_mode",
    );
    expect(server.bodies("/password/change")).toEqual([]);
    expect(server.bodies("/opaque/password/change/start")).toEqual([]);
    expect(worker.received.map((m) => (m as { op: string }).op)).not.toContain("change");
    // `changePassword` discards its unused ticket without waiting for the worker's answer.
    await expect.poll(() => worker.engine.held).toBe(0);
  });

  it("still logs in OPAQUE accounts, and registers OPAQUE records without `mode`", async () => {
    const server = new MockServer();
    const { client: c } = client(server, undefined, { opaqueOnly: true });
    await c.register({ username: "bob", email: "bob@example.com", password: PASSWORD });
    expect(JSON.parse(server.records.get("bob") ?? "{}")["mode"]).toBe("opaque-v1");
    await expect(c.login({ username: "bob", password: PASSWORD })).resolves.toEqual({ status: "ok" });
  });

  it("is refused together with mode schnorr-v1 or legacyLogin, and must be a boolean", () => {
    const fetch = new MockServer().fetch;
    for (const extra of [{ mode: "schnorr-v1" }, { legacyLogin: true }, {}] as const) {
      const options = { realm: REALM, fetch, opaqueOnly: Object.keys(extra).length === 0 ? "yes" : true, ...extra };
      expect(() => createUnsaidClient(options as unknown as UnsaidClientOptions)).toThrow(UnsaidClientError);
    }
    expect(() => createUnsaidClient({ realm: REALM, fetch, opaqueOnly: true, mode: "opaque-v1" }).close()).not.toThrow();
  });
});

describe("engine host helpers", () => {
  it("discardAll frees every ticket, holds() reports them", () => {
    const engine = createEngine(wasm, { clientBinding: REAL });
    const a = engine.prepare("alice", PASSWORD);
    const b = engine.prepareChange("alice", PASSWORD, `${PASSWORD}!`);
    expect(engine.holds(a.ticket) && engine.holds(b.ticket)).toBe(true);
    engine.discardAll();
    expect(engine.held).toBe(0);
    expect(engine.holds(a.ticket)).toBe(false);
  });
});
