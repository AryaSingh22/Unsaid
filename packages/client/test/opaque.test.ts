// OPAQUE accounts through @unsaid/client (SPEC §11, S20a, D-063): `mode: "opaque-v1"` registers
// through `/opaque/register/*`, and `login` follows the mode `login/start` answers, so one client
// logs in Schnorr and OPAQUE accounts alike. Real OPAQUE on both sides (the nodejs build).

import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, UnsaidClientError, type UnsaidClient, type UnsaidClientOptions } from "../src/index";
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
    const { client: c } = client(server);
    const e = await rejection(c.login({ username: "alice", password: PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.bodies("/opaque/login/finish")).toEqual([]);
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

  it("refuses an unknown mode option, and password change for an OPAQUE account until S20b", async () => {
    const server = new MockServer();
    expect(() => createUnsaidClient({ realm: REALM, fetch: server.fetch, mode: "opaque-v2" as "opaque-v1" })).toThrow(
      UnsaidClientError,
    );
    await client(server, { mode: "opaque-v1" }).client.register({ username: "alice", email: "alice@example.com", password: PASSWORD });
    const { client: c, worker } = client(server);
    await c.login({ username: "alice", password: PASSWORD });
    const e = await rejection(c.changePassword({ oldPassword: PASSWORD, newPassword: "a brand new passphrase" }));
    expect(e.code).toBe("unsupported_mode");
    // A refused change leaves the ticket to an asynchronous discard (as in change.test.ts).
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
  });
});
