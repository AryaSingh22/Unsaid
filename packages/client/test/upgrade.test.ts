import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, type UnsaidClient } from "../src/index";
import { FakeWorker, MockServer, REALM } from "./harness";

const USER = "Alice";
const EMAIL = "alice@example.com";
const PASSWORD = "correct horse battery staple";
/** The server's raised default: one more Argon2 pass than the client's `kdf_v1`. */
const KDF_V2 = { alg: "argon2id", m_kib: 19456, t: 3, p: 1 } as const;

let open: UnsaidClient[] = [];

/** A server whose default KDF is `KDF_V2`, and Alice registered by a `kdf_v1` client. */
async function oldRecord(): Promise<{ server: MockServer; worker: FakeWorker; client: UnsaidClient }> {
  const server = new MockServer(JSON.stringify(KDF_V2));
  const worker = new FakeWorker();
  const client = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker });
  open.push(client);
  await client.register({ username: USER, email: EMAIL, password: PASSWORD });
  return { server, worker, client };
}

function record(server: MockServer): Record<string, unknown> {
  return JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;
}

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("login handles an upgrade offer transparently (SPEC §9.5, real proofs)", () => {
  it("upgrades a record with older KDF params; the next login uses the new params", async () => {
    const { server, worker, client } = await oldRecord();
    const before = record(server);
    expect(before["kdf"]).toEqual(DEFAULT_KDF);

    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);

    // One `upgrade` with exactly the SPEC §9.5 fields: a fresh salt and the offered KDF.
    const [up] = server.bodies("/upgrade");
    expect(Object.keys(up ?? {}).sort()).toEqual(["challenge_id", "commitment", "new", "response"]);
    const next = up?.["new"] as Record<string, unknown>;
    expect(next["kdf"]).toEqual(KDF_V2);
    expect(next["salt"]).not.toBe(before["salt"]);
    const after = record(server);
    expect(after).toMatchObject({ kdf: KDF_V2, salt: next["salt"], public_key: next["public_key"], record_rev: 1 });

    // The next login derives with the new parameters and is offered nothing.
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/upgrade")).toHaveLength(1);
    expect(record(server)["record_rev"]).toBe(1);
    expect(worker.engine.held).toBe(0);
    // The password went to the worker only (D-034): no request body carries it.
    for (const call of server.calls) expect(call.body).not.toContain(PASSWORD);
  });

  it("a failed upgrade does not fail the login; the offer comes again", async () => {
    const { server, worker, client } = await oldRecord();
    server.overrides.set("/upgrade", () => new Response('{"error":"internal_error"}', { status: 500 }));
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(record(server)["kdf"]).toEqual(DEFAULT_KDF);
    expect(worker.engine.held).toBe(0);

    server.overrides.delete("/upgrade");
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(record(server)["kdf"]).toEqual(KDF_V2);
    expect(worker.engine.held).toBe(0);
  });

  it.each([
    ["an extra field", (o: Record<string, unknown>) => ({ ...o, extra: 1 })],
    ["another mode", (o: Record<string, unknown>) => ({ ...o, mode: "opaque-v1" })],
    ["a KDF below the window floor", (o: Record<string, unknown>) => ({ ...o, kdf: { ...KDF_V2, m_kib: 1024 } })],
    ["a short nonce", (o: Record<string, unknown>) => ({ ...o, nonce: "AAAA" })],
    ["not an object", () => "upgrade"],
  ])("an offer with %s is ignored: the login succeeds and nothing is sent", async (_name, patch) => {
    const { server, worker, client } = await oldRecord();
    const real = server.fetch;
    const patched = async (input: string, init: RequestInit): Promise<Response> => {
      const res = await real(input, init);
      if (!input.endsWith("/login/finish") || res.status !== 200) return res;
      const body = (await res.json()) as { status: string; upgrade: Record<string, unknown> };
      return new Response(JSON.stringify({ ...body, upgrade: patch(body.upgrade) }), { status: 200 });
    };
    const c = createUnsaidClient({ realm: REALM, fetch: patched, worker: () => worker });
    open.push(c);
    await expect(c.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.bodies("/upgrade")).toEqual([]);
    expect(record(server)["kdf"]).toEqual(DEFAULT_KDF);
    expect(worker.engine.held).toBe(0);
  });

  it("a failed login holds nothing", async () => {
    const { server, worker, client } = await oldRecord();
    await expect(client.login({ username: USER, password: "wrong horse battery staple" })).rejects.toMatchObject({
      code: "invalid_credentials",
    });
    expect(server.bodies("/upgrade")).toEqual([]);
    expect(worker.engine.held).toBe(0);
  });
});
