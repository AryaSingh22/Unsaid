// OPAQUE accounts through @unsaid/client (SPEC §11, S20a, D-063): `mode: "opaque-v1"` registers
// through `/opaque/register/*`, and `login` follows the mode `login/start` answers, so one client
// logs in Schnorr and OPAQUE accounts alike. Real OPAQUE on both sides (the nodejs build).

import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, UnsaidClientError, type UnsaidClient, type UnsaidClientOptions } from "../src/index";
import { toBase64Url } from "../src/wire";
import { FakeWorker, MockServer, REALM, wasm } from "./harness";

const PASSWORD = "correct horse battery staple";
const WRONG = "incorrect horse battery staple";

let open: UnsaidClient[] = [];

function client(server: MockServer, extra: Partial<UnsaidClientOptions> = {}): { client: UnsaidClient; worker: FakeWorker } {
  const worker = new FakeWorker();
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

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("OPAQUE register + login (SPEC §11)", () => {
  it("registers with mode opaque-v1 and logs in with any client; the password is never sent", async () => {
    const server = new MockServer();
    const reg = client(server, { mode: "opaque-v1" });
    await expect(reg.client.register({ username: "Alice", email: "alice@example.com", password: PASSWORD })).resolves.toEqual({
      status: "check_email",
    });
    expect(server.bodies("/register")).toEqual([]);
    const [start] = server.bodies("/opaque/register/start");
    expect(Object.keys(start ?? {}).sort()).toEqual(["request", "username"]);
    expect(start?.["username"]).toBe("alice");
    const [finish] = server.bodies("/opaque/register/finish");
    expect(Object.keys(finish ?? {}).sort()).toEqual(["email", "upload", "username"]);
    expect(JSON.parse(server.records.get("alice") ?? "{}")["mode"]).toBe("opaque-v1");
    expect(reg.worker.engine.held).toBe(0);

    // A default client (no `mode`) follows `login/start`'s answer.
    const { client: c, worker } = client(server);
    await expect(c.login({ username: "ALICE", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.calls.map((x) => x.path)).toEqual([
      "/opaque/register/start",
      "/opaque/register/finish",
      "/login/start",
      "/opaque/login/start",
      "/opaque/login/finish",
    ]);
    expect(Object.keys(server.bodies("/opaque/login/finish")[0] ?? {}).sort()).toEqual([
      "challenge_id",
      "finalization",
      "username",
    ]);
    expect(server.session).toBe("alice");
    expect(worker.engine.held).toBe(0);
    for (const call of server.calls) expect(call.body).not.toContain(PASSWORD);
    // Nothing secret crossed the worker boundary but the password itself, in `prepare`.
    for (const m of worker.received) {
      const op = (m as { op: string }).op;
      if (op !== "prepare") expect(JSON.stringify(m)).not.toContain(PASSWORD);
    }
  });

  it("logs in a Schnorr user and an OPAQUE user from the same client", async () => {
    const server = new MockServer();
    await client(server).client.register({ username: "bob", email: "bob@example.com", password: PASSWORD });
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    const { client: c, worker } = client(server);
    await expect(c.login({ username: "bob", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/login/finish")).toHaveLength(1);
    expect(server.bodies("/opaque/login/finish")).toHaveLength(1);
    expect(worker.engine.held).toBe(0);
  });

  it("a wrong password is invalid_credentials before finish is sent", async () => {
    const server = new MockServer();
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    const { client: c, worker } = client(server);
    const e = await rejection(c.login({ username: "alice", password: WRONG }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/login/finish")).toEqual([]);
    expect(worker.engine.held).toBe(0);
  });

  it("aborts when the server cannot prove it holds the OPAQUE setup (mutual authentication)", async () => {
    const server = new MockServer();
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    // An impostor with the user database but another setup.
    server.ctx.setOpaqueServerSetup(wasm.generateOpaqueServerSetup());
    const { client: c, worker } = client(server);
    const e = await rejection(c.login({ username: "alice", password: PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/login/finish")).toEqual([]);
    expect(worker.engine.held).toBe(0);
  });

  it("aborts when a man in the middle alters only the server's key-exchange MAC (S21)", async () => {
    // The real server answers; the relay flips one bit of the server MAC (the last 64 of the
    // 320 response bytes). The OPRF answer and the envelope are genuine and the password is
    // right, so only the client's check of the server's key-exchange message can reject.
    const server = new MockServer();
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    let tamper = true;
    const relay = async (input: string, init: RequestInit): Promise<Response> => {
      const res = await server.fetch(input, init);
      const path = input.replace(/^\/unsaid/, "");
      if (!tamper || (path !== "/opaque/login/start" && path !== "/opaque/password/change/start")) return res;
      const body = (await res.json()) as Record<string, string>;
      const b64 = (body["response"] ?? "").replace(/-/g, "+").replace(/_/g, "/");
      const bytes = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
      expect(bytes.length).toBe(320);
      bytes[319] = (bytes[319] ?? 0) ^ 0x01;
      return new Response(JSON.stringify({ ...body, response: toBase64Url(bytes) }), { status: res.status });
    };

    const { client: c, worker } = client(server, { fetch: relay });
    const e = await rejection(c.login({ username: "alice", password: PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/login/start")).toHaveLength(1);
    expect(server.bodies("/opaque/login/finish")).toEqual([]);
    expect(server.session).toBeUndefined();
    expect(worker.engine.held).toBe(0);

    // Control: the same client through an honest relay logs in.
    tamper = false;
    await expect(c.login({ username: "alice", password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.session).toBe("alice");
    tamper = true;

    // The tampering relay during a password change: nothing is posted, the record is unchanged.
    const record = server.records.get("alice");
    const e2 = await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: "a brand new passphrase" }));
    expect(e2.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/password/change")).toEqual([]);
    expect(server.records.get("alice")).toBe(record);
    expect(worker.engine.held).toBe(0);
  });

  it("a malformed OPAQUE answer is invalid_response", async () => {
    const server = new MockServer();
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    const bad = (body: unknown) => () => new Response(JSON.stringify(body), { status: 200 });
    const cases: unknown[] = [
      { challenge_id: "AAAAAAAAAAAAAAAAAAAAAA", response: "AAAA", expires_at: "2026-12-07T12:01:00Z" },
      { challenge_id: "AAAAAAAAAAAAAAAAAAAAAA", response: "A".repeat(427), expires_at: "2026-12-07T12:01:00Z", x: 1 },
      { challenge_id: "AAAA", response: "A".repeat(427), expires_at: "2026-12-07T12:01:00Z" },
    ];
    for (const body of cases) {
      server.overrides.set("/opaque/login/start", bad(body));
      const { client: c, worker } = client(server);
      const e = await rejection(c.login({ username: "alice", password: PASSWORD }));
      expect(e.code).toBe("invalid_response");
      expect(worker.engine.held).toBe(0);
    }
    // A response of the right length that is not a valid OPAQUE message.
    server.overrides.set(
      "/opaque/login/start",
      bad({ challenge_id: "AAAAAAAAAAAAAAAAAAAAAA", response: "_".repeat(427), expires_at: "2026-12-07T12:01:00Z" }),
    );
    const { client: c } = client(server);
    const e = await rejection(c.login({ username: "alice", password: PASSWORD }));
    expect(["invalid_response", "invalid_credentials"]).toContain(e.code);
    expect(server.bodies("/opaque/login/finish")).toEqual([]);
    // A bad register answer.
    const reg = new MockServer();
    reg.overrides.set("/opaque/register/start", bad({ response: "AAAA" }));
    const r = client(reg, { mode: "opaque-v1" });
    const e2 = await rejection(r.client.register({ username: "carol", email: "carol@example.com", password: PASSWORD }));
    expect(e2.code).toBe("invalid_response");
    expect(reg.bodies("/opaque/register/finish")).toEqual([]);
    expect(r.worker.engine.held).toBe(0);
  });

  it("refuses an unknown mode option", () => {
    const server = new MockServer();
    expect(() => createUnsaidClient({ realm: REALM, fetch: server.fetch, mode: "opaque-v2" as "opaque-v1" })).toThrow(
      UnsaidClientError,
    );
  });
});

const NEW_PASSWORD = "a brand new passphrase";

/** An OPAQUE `alice` signed in through a default client (S20b). */
async function opaqueSignedIn(): Promise<{ server: MockServer; client: UnsaidClient; worker: FakeWorker }> {
  const server = new MockServer();
  await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
  const { client: c, worker } = client(server);
  await c.login({ username: "alice", password: PASSWORD });
  server.calls.length = 0;
  return { server, client: c, worker };
}

describe("OPAQUE password change + reset (SPEC §9.3, §9.4, §11, S20b, D-064)", () => {
  it("changes an OPAQUE account's password through OPAQUE; only the new one logs in", async () => {
    const { server, client: c, worker } = await opaqueSignedIn();
    const before = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;
    await expect(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
    // The mode from `password/change/start`, then the OPAQUE change; no Schnorr change is posted.
    expect(server.calls.map((x) => x.path)).toEqual([
      "/password/change/start",
      "/opaque/password/change/start",
      "/opaque/password/change",
    ]);
    const [start] = server.bodies("/opaque/password/change/start");
    expect(Object.keys(start ?? {}).sort()).toEqual(["registration_request", "request"]);
    const [change] = server.bodies("/opaque/password/change");
    expect(Object.keys(change ?? {}).sort()).toEqual(["challenge_id", "finalization", "upload"]);
    const after = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;
    expect(after["mode"]).toBe("opaque-v1");
    expect(after["opaque_record"]).not.toBe(before["opaque_record"]);
    expect(after["record_rev"]).toBe((before["record_rev"] as number) + 1);
    expect(worker.engine.held).toBe(0);
    for (const call of server.calls) {
      expect(call.body).not.toContain(PASSWORD);
      expect(call.body).not.toContain(NEW_PASSWORD);
    }
    for (const m of worker.received) {
      // Only `prepare` (the login) and `prepareChange` carry passwords (rpc.ts).
      const op = (m as { op: string }).op;
      if (op !== "prepare" && op !== "prepareChange") {
        expect(JSON.stringify(m)).not.toContain(PASSWORD);
        expect(JSON.stringify(m)).not.toContain(NEW_PASSWORD);
      }
    }
    expect((await rejection(c.login({ username: "alice", password: PASSWORD }))).code).toBe("invalid_credentials");
    await expect(c.login({ username: "alice", password: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
  });

  it("a wrong old password or an impostor server stops before the change is posted", async () => {
    const { server, client: c, worker } = await opaqueSignedIn();
    const record = server.records.get("alice");
    const e = await rejection(c.changePassword({ oldPassword: WRONG, newPassword: NEW_PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/password/change")).toEqual([]);
    expect(server.records.get("alice")).toBe(record);
    expect(worker.engine.held).toBe(0);

    server.ctx.setOpaqueServerSetup(wasm.generateOpaqueServerSetup());
    const e2 = await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }));
    expect(e2.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/password/change")).toEqual([]);
    expect(worker.engine.held).toBe(0);
  });

  it("surfaces failures of the OPAQUE change and frees the ticket on every path", async () => {
    const { server, client: c, worker } = await opaqueSignedIn();
    const settle = () => new Promise((r) => setTimeout(r, 10));
    // A malformed change/start answer.
    server.overrides.set("/opaque/password/change/start", () => new Response('{"challenge_id":"AAAA"}', { status: 200 }));
    expect((await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).code).toBe(
      "invalid_response",
    );
    await settle();
    expect(worker.engine.held).toBe(0);
    // Backoff at change/start, and a lost compare-and-swap.
    server.overrides.set("/opaque/password/change/start", () => new Response('{"error":"rate_limited"}', { status: 429, headers: { "Retry-After": "7" } }));
    expect(await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).toMatchObject({
      code: "rate_limited",
      retryAfter: 7,
    });
    await settle();
    expect(worker.engine.held).toBe(0);
    server.overrides.clear();
    server.overrides.set("/opaque/password/change", () => new Response('{"error":"conflict"}', { status: 409 }));
    expect((await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).code).toBe("conflict");
    expect(worker.engine.held).toBe(0);
  });

  it("a Schnorr account still changes through Schnorr, whatever the client's mode", async () => {
    const server = new MockServer();
    await client(server).client.register({ username: "bob", email: "bob@example.com", password: PASSWORD });
    const { client: c, worker } = client(server, { mode: "opaque-v1" });
    await c.login({ username: "bob", password: PASSWORD });
    await expect(c.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/password/change")).toHaveLength(1);
    expect(server.bodies("/opaque/password/change/start")).toEqual([]);
    expect(JSON.parse(server.records.get("bob") ?? "{}")["mode"]).toBe("schnorr-v1");
    expect(worker.engine.held).toBe(0);
  });

  it("a default client preserves OPAQUE on reset and can sign in again", async () => {
    const { server, client: c, worker } = await opaqueSignedIn();
    await c.requestReset({ email: "alice@example.com" });
    const link = new URLSearchParams(server.lastResetLink ?? "");
    await c.completeReset({ token: link.get("t") ?? "", username: "alice", newPassword: NEW_PASSWORD });
    expect(server.bodies("/password/reset/complete")).toHaveLength(0);
    expect(server.bodies("/opaque/password/reset/complete")).toHaveLength(1);
    await expect(c.login({ username: "alice", password: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
  });

  it("completeReset with mode opaque-v1 writes an OPAQUE record for the link's username", async () => {
    const server = new MockServer();
    // A Schnorr account, reset by an OPAQUE client: the reset picks the new record's kind.
    await client(server).client.register({ username: "bob", email: "bob@example.com", password: PASSWORD });
    const { client: c, worker } = client(server, { mode: "opaque-v1" });
    await c.requestReset({ email: "bob@example.com" });
    const link = new URLSearchParams(server.lastResetLink ?? "");
    const token = link.get("t") ?? "";
    await expect(c.completeReset({ token, username: link.get("u") ?? "", newPassword: NEW_PASSWORD })).resolves.toEqual({
      status: "ok",
    });
    expect(server.bodies("/password/reset/complete")).toEqual([]);
    // The OPRF step goes through the token-gated reset/start, never register/start (R4 C1, D-066).
    expect(server.bodies("/opaque/register/start")).toEqual([]);
    const [start] = server.bodies("/opaque/password/reset/start");
    expect(Object.keys(start ?? {}).sort()).toEqual(["request", "token"]);
    expect(start?.["token"]).toBe(token);
    const [done] = server.bodies("/opaque/password/reset/complete");
    expect(Object.keys(done ?? {}).sort()).toEqual(["token", "upload"]);
    const record = JSON.parse(server.records.get("bob") ?? "{}") as Record<string, unknown>;
    expect(record["mode"]).toBe("opaque-v1");
    expect(record["salt"]).toBeUndefined();
    expect(worker.engine.held).toBe(0);
    for (const call of server.calls) expect(call.body).not.toContain(NEW_PASSWORD);

    // A default client logs in through OPAQUE now; the old password is gone.
    const { client: d } = client(server);
    expect((await rejection(d.login({ username: "bob", password: PASSWORD }))).code).toBe("invalid_credentials");
    await expect(d.login({ username: "bob", password: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
    // The token is single use.
    const again = await rejection(c.completeReset({ token, username: "bob", newPassword: PASSWORD }));
    expect(again.code).toBe("invalid_credentials");
    expect(worker.engine.held).toBe(0);
  });
});
