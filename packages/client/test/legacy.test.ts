import { afterEach, describe, expect, it, vi } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, type UnsaidClient } from "../src/index";
import { FakeWorker, MockServer, REALM } from "./harness";

/** A published bcrypt vector (cost 4), used as Carol's imported hash (SPEC §9.6). */
const CAROL_PASSWORD = "correctbatteryhorsestapler";
const CAROL_HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

let open: UnsaidClient[] = [];

/** `opts` is passed to the client as is; the default turns the legacy login on. */
function setup(opts: { legacyLogin?: boolean } = { legacyLogin: true }): {
  server: MockServer;
  worker: FakeWorker;
  client: UnsaidClient;
} {
  const legacyLogin = opts.legacyLogin;
  const server = new MockServer();
  server.importLegacy("carol", CAROL_HASH);
  const worker = new FakeWorker();
  const client = createUnsaidClient({
    realm: REALM,
    fetch: server.fetch,
    worker: () => worker,
    ...(legacyLogin === undefined ? {} : { legacyLogin }),
  });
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

describe("the legacyLogin option (R3 I2, D-057)", () => {
  for (const [name, opt] of [
    ["by default", {}],
    ["with legacyLogin: false", { legacyLogin: false }],
  ] as const) {
    it(`${name}, a legacy-bcrypt answer is unsupported_mode and the password is never sent`, async () => {
      const { server, worker, client } = setup(opt);
      await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).rejects.toMatchObject({
        code: "unsupported_mode",
      });
      // Only login/start was sent; it carries the username alone.
      expect(server.calls.map((c) => c.path)).toEqual(["/login/start"]);
      for (const call of server.calls) expect(call.body).not.toContain(CAROL_PASSWORD);
      expect(worker.engine.held).toBe(0);
      expect(record(server)["mode"]).toBe("legacy-bcrypt");
    });
  }

  it("a non-boolean legacyLogin is invalid_config", () => {
    const server = new MockServer();
    expect(() =>
      createUnsaidClient({ realm: REALM, fetch: server.fetch, legacyLogin: "yes" as unknown as boolean }),
    ).toThrow(expect.objectContaining({ code: "invalid_config" }));
  });
});

describe("a legacy login with a second factor (R3 I3, D-058)", () => {
  it("holds no password, then finishUpgrade migrates the account once the session exists", async () => {
    const { server, worker, client } = setup();
    server.secondFactor = true;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({
      status: "second_factor_required",
    });
    // The new key is already derived: the worker holds nothing, and no upgrade was sent yet.
    expect(worker.engine.held).toBe(0);
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login"]);
    expect(record(server)["mode"]).toBe("legacy-bcrypt");

    // The app's second factor creates the session; then the held upgrade goes out.
    server.session = "carol";
    await expect(client.finishUpgrade()).resolves.toBe(true);
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login", "/upgrade"]);
    const [up] = server.bodies("/upgrade");
    expect(Object.keys(up ?? {}).sort()).toEqual(["new", "upgrade_token"]);
    expect(server.calls.at(-1)?.body).not.toContain(CAROL_PASSWORD);
    expect(record(server)).toMatchObject({ mode: "schnorr-v1" });
    expect(record(server)).not.toHaveProperty("legacy_hash");
    // Used once; then nothing is held.
    await expect(client.finishUpgrade()).resolves.toBe(false);
    expect(server.calls).toHaveLength(3);

    // The next login is a proof.
    server.calls.length = 0;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/login/finish"]);
  });

  it("finishUpgrade without a held upgrade, or after close, resolves false and sends nothing", async () => {
    const { server, client } = setup();
    await expect(client.finishUpgrade()).resolves.toBe(false);
    expect(server.calls).toHaveLength(0);

    server.secondFactor = true;
    await client.login({ username: "carol", password: CAROL_PASSWORD });
    client.close();
    await expect(client.finishUpgrade()).resolves.toBe(false);
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login"]);

  });

  it("without the second factor's session the server refuses the held token; the account stays legacy", async () => {
    const { server, client } = setup();
    server.secondFactor = true;
    await client.login({ username: "carol", password: CAROL_PASSWORD });
    expect(server.session).toBeUndefined();
    await expect(client.finishUpgrade()).resolves.toBe(false);
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login", "/upgrade"]);
    expect(record(server)["mode"]).toBe("legacy-bcrypt");
  });
});

describe("login migrates a legacy-bcrypt account (SPEC §9.6, real bcrypt and proofs)", () => {
  it("logs in once via the legacy path, then only via Unsaid; no bcrypt hash remains", async () => {
    const { server, worker, client } = setup();
    expect(record(server)["mode"]).toBe("legacy-bcrypt");

    await expect(client.login({ username: "Carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login", "/upgrade"]);
    // The password travels exactly once, as typed, to legacy/login (SPEC §2.4).
    expect(server.bodies("/legacy/login")).toEqual([{ username: "carol", password: CAROL_PASSWORD }]);
    const [up] = server.bodies("/upgrade");
    expect(Object.keys(up ?? {}).sort()).toEqual(["new", "upgrade_token"]);
    const next = up?.["new"] as Record<string, unknown>;
    expect(next["kdf"]).toEqual(DEFAULT_KDF);
    expect(record(server)).toMatchObject({ mode: "schnorr-v1", salt: next["salt"], public_key: next["public_key"] });
    expect(record(server)).not.toHaveProperty("legacy_hash");
    expect(JSON.stringify([...server.records.values()])).not.toContain("$2b$");

    // The next login is a proof: no legacy path, no password on the wire, nothing to upgrade.
    server.calls.length = 0;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/login/finish"]);
    for (const call of server.calls) expect(call.body).not.toContain(CAROL_PASSWORD);
    expect(worker.engine.held).toBe(0);
    // And the new password works for a change, as for any Unsaid account.
    await expect(
      client.changePassword({ oldPassword: CAROL_PASSWORD, newPassword: "a brand new passphrase" }),
    ).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
  });

  it("a wrong password is invalid_credentials, and nothing is held", async () => {
    const { server, worker, client } = setup();
    await expect(client.login({ username: "carol", password: "wrong" })).rejects.toMatchObject({
      code: "invalid_credentials",
      status: 401,
    });
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login"]);
    expect(worker.engine.held).toBe(0);
    expect(record(server)["mode"]).toBe("legacy-bcrypt");
  });

  it("a failed or malformed upgrade does not fail the login; the next login is legacy again", async () => {
    const { server, worker, client } = setup();
    server.overrides.set("/upgrade", () => new Response('{"error":"internal_error"}', { status: 500 }));
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(worker.engine.held).toBe(0);
    expect(record(server)["mode"]).toBe("legacy-bcrypt");

    // A legacy session cannot change the password by proof: it has no key yet.
    await expect(
      client.changePassword({ oldPassword: CAROL_PASSWORD, newPassword: "a brand new passphrase" }),
    ).rejects.toMatchObject({ code: "unsupported_mode" });
    // The unused change ticket is discarded in the background.
    await vi.waitFor(() => expect(worker.engine.held).toBe(0));

    // A malformed offer is ignored: no upgrade is attempted.
    server.overrides.clear();
    server.overrides.set("/legacy/login", () =>
      Response.json({ status: "ok", upgrade: { kdf: DEFAULT_KDF, upgrade_token: "short", expires_at: "x", mode: "schnorr-v1" } }),
    );
    server.calls.length = 0;
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/legacy/login"]);
    expect(worker.engine.held).toBe(0);

    // Without overrides the next login migrates.
    server.overrides.clear();
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(record(server)["mode"]).toBe("schnorr-v1");
  });

  it("a second factor means no upgrade", async () => {
    const { server, worker, client } = setup();
    server.overrides.set("/legacy/login", () => Response.json({ status: "second_factor_required" }));
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).resolves.toEqual({
      status: "second_factor_required",
    });
    expect(server.bodies("/upgrade")).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });

  it("refuses a legacy/login answer of the wrong shape", async () => {
    const { server, worker, client } = setup();
    server.overrides.set("/legacy/login", () => Response.json({ status: "ok", extra: 1 }));
    await expect(client.login({ username: "carol", password: CAROL_PASSWORD })).rejects.toMatchObject({
      code: "invalid_response",
    });
    expect(worker.engine.held).toBe(0);
  });
});
