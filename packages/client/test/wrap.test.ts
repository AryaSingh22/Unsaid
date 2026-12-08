import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, type UnsaidClient } from "../src/index";
import { FakeWorker, MockServer, REALM } from "./harness";

/** Published bcrypt vectors (cost 4): the hashes that `tools/migrate-bcrypt` wrapped (SPEC §9.6). */
const CAROL_PASSWORD = "correctbatteryhorsestapler";
const CAROL_HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

let open: UnsaidClient[] = [];

function setup(): { server: MockServer; worker: FakeWorker; client: UnsaidClient } {
  const server = new MockServer();
  server.importWrapped("carol", CAROL_HASH);
  const worker = new FakeWorker();
  const client = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker });
  open.push(client);
  return { server, worker, client };
}

function record(server: MockServer): Record<string, unknown> {
  return JSON.parse(server.records.get("carol") ?? "{}") as Record<string, unknown>;
}

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("login with a wrapped legacy account (SPEC §9.6 instant wrapping, real bcrypt and proofs)", () => {
  it("logs in with the old password by proof, then upgrades to schnorr-v1; the password never travels", async () => {
    const { server, worker, client } = setup();
    expect(record(server)).toMatchObject({ mode: "schnorr-bcrypt-wrap-v1" });
    expect(record(server)).not.toHaveProperty("legacy_hash");

    await expect(client.login({ username: "Carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
    // A proof login, never legacy/login; then the proof-form upgrade.
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/login/finish", "/upgrade"]);
    for (const call of server.calls) expect(call.body).not.toContain(CAROL_PASSWORD);
    const [up] = server.bodies("/upgrade");
    expect(Object.keys(up ?? {}).sort()).toEqual(["challenge_id", "commitment", "new", "response"]);
    const next = up?.["new"] as Record<string, unknown>;
    expect(next["kdf"]).toEqual(DEFAULT_KDF);
    expect(record(server)).toMatchObject({ mode: "schnorr-v1", salt: next["salt"], public_key: next["public_key"] });
    expect(record(server)).not.toHaveProperty("bcrypt");

    // The next login is plain schnorr-v1: no bcrypt, no offer.
    server.calls.length = 0;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/login/finish"]);
    expect(worker.engine.held).toBe(0);
  });

  it("a wrong password is invalid_credentials; the record stays wrapped", async () => {
    const { server, worker, client } = setup();
    await expect(client.login({ username: "carol", password: "correctbatteryhorsestaple" })).rejects.toMatchObject({
      code: "invalid_credentials",
      status: 401,
    });
    expect(worker.engine.held).toBe(0);
    expect(record(server)["mode"]).toBe("schnorr-bcrypt-wrap-v1");
  });

  it("the password reaches the worker as typed only for a wrap record", async () => {
    const { server, worker, client } = setup();
    await client.login({ username: "carol", password: CAROL_PASSWORD });
    const typed = worker.received.filter(
      (m) => (m as { op?: string }).op === "login" && "typed" in ((m as { args: object }).args ?? {}),
    );
    expect(typed).toHaveLength(1);
    // After the upgrade the account is schnorr-v1: the next login sends no typed password.
    worker.received.length = 0;
    await client.login({ username: "carol", password: CAROL_PASSWORD });
    const logins = worker.received.filter((m) => (m as { op?: string }).op === "login");
    expect(logins).toHaveLength(1);
    expect((logins[0] as { args: object }).args).not.toHaveProperty("typed");
    expect(server.calls.at(-1)?.path).toBe("/login/finish");
  });

  it("a failed upgrade does not fail the login; the next login is a wrap login again", async () => {
    const { server, worker, client } = setup();
    server.overrides.set("/upgrade", () => new Response('{"error":"internal_error"}', { status: 500 }));
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
    expect(record(server)["mode"]).toBe("schnorr-bcrypt-wrap-v1");
    // A wrapped account cannot change its password by proof: it upgrades at login instead.
    await expect(
      client.changePassword({ oldPassword: CAROL_PASSWORD, newPassword: "a brand new passphrase" }),
    ).rejects.toMatchObject({ code: "unsupported_mode" });
    server.overrides.clear();
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(record(server)["mode"]).toBe("schnorr-v1");
  });

  it("a wrapped record past its upgrade period no longer logs in", async () => {
    const { server, worker, client } = setup();
    server.ctx.setWrapMaxAgeSecs(60);
    server.now += 60;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).rejects.toMatchObject({
      code: "invalid_credentials",
    });
    expect(worker.engine.held).toBe(0);
  });
});
