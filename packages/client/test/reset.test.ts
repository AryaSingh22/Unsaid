import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, parseResetLink, UnsaidClientError, type UnsaidClient } from "../src/index";
import { FakeWorker, MockServer, REALM } from "./harness";

const USER = "Alice";
const EMAIL = "alice@example.com";
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "a brand new passphrase";
const TOKEN = "UQ5oTdl42TcgG_8krAIkNdEI1NWhq1KlTPR63hIGLpA";

let open: UnsaidClient[] = [];

function setup(server = new MockServer()): { server: MockServer; worker: FakeWorker; client: UnsaidClient } {
  const worker = new FakeWorker();
  const client = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker });
  open.push(client);
  return { server, worker, client };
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

describe("requestReset + completeReset (SPEC §9.4, real keys verified by the nodejs build)", () => {
  it("resets from the mailed link; only the new password logs in afterwards", async () => {
    const { server, worker, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    const before = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;

    await expect(client.requestReset({ email: "  Alice@Example.COM " })).resolves.toEqual({ status: "check_email" });
    // The address is normalized before it is sent, and nothing else is.
    expect(server.bodies("/password/reset/request")).toEqual([{ email: EMAIL }]);

    // A page reload: a fresh client reads the link and completes.
    const fresh = setup(server);
    const link = parseResetLink(`https://example.com/reset#${server.lastResetLink ?? ""}`);
    expect(link).toMatchObject({ username: "alice" });
    if (link === null) throw new Error("no link");
    await expect(fresh.client.completeReset({ ...link, newPassword: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });

    const [body] = server.bodies("/password/reset/complete");
    expect(Object.keys(body ?? {}).sort()).toEqual(["new", "token"]);
    expect(body?.["token"]).toBe(link.token);
    const next = body?.["new"] as Record<string, unknown>;
    expect(Object.keys(next).sort()).toEqual(["kdf", "public_key", "salt"]);
    expect(next["kdf"]).toEqual(DEFAULT_KDF);
    expect(next["salt"]).not.toBe(before["salt"]);
    const after = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;
    expect(after["public_key"]).toBe(next["public_key"]);

    for (const call of server.calls) {
      expect(call.body).not.toContain(PASSWORD);
      expect(call.body).not.toContain(NEW_PASSWORD);
    }
    expect(worker.engine.held).toBe(0);
    expect(fresh.worker.engine.held).toBe(0);

    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).code).toBe("invalid_credentials");
    await expect(client.login({ username: USER, password: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
  });

  it("an unknown address resolves the same way", async () => {
    const { server, client } = setup();
    await expect(client.requestReset({ email: "nobody@example.com" })).resolves.toEqual({ status: "check_email" });
    expect(server.lastResetLink).toBeUndefined();
  });

  it("checks the address and the new password before sending anything", async () => {
    const { server, worker, client } = setup();
    expect(await rejection(client.requestReset({ email: "not an address" }))).toMatchObject({
      code: "invalid_email",
      field: "email",
    });
    expect(await rejection(client.completeReset({ token: TOKEN, username: USER, newPassword: "" }))).toMatchObject({
      code: "empty_string",
      field: "newPassword",
    });
    expect(await rejection(client.completeReset({ token: TOKEN, username: "", newPassword: NEW_PASSWORD }))).toMatchObject({
      code: "empty_string",
      field: "username",
    });
    expect(server.calls).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
    const bad = [null, {}, { token: 1, username: USER, newPassword: NEW_PASSWORD }, { token: TOKEN, newPassword: NEW_PASSWORD }];
    for (const input of bad) {
      expect((await rejection(client.completeReset(input as never))).code).toBe("invalid_config");
    }
    expect((await rejection(client.requestReset({} as never))).code).toBe("invalid_config");
  });

  it("surfaces a used link as invalid_credentials and 409 as conflict, freeing the ticket", async () => {
    const { server, worker, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    await client.requestReset({ email: EMAIL });
    const link = parseResetLink(server.lastResetLink ?? "");
    if (link === null) throw new Error("no link");
    await client.completeReset({ ...link, newPassword: NEW_PASSWORD });
    const used = await rejection(client.completeReset({ ...link, newPassword: NEW_PASSWORD }));
    expect(used).toMatchObject({ code: "invalid_credentials", status: 401 });
    server.overrides.set("/password/reset/complete", () => new Response('{"error":"conflict"}', { status: 409 }));
    expect((await rejection(client.completeReset({ ...link, newPassword: NEW_PASSWORD }))).code).toBe("conflict");
    server.overrides.set("/password/reset/complete", () => new Response('{"status":"ok","x":1}', { status: 200 }));
    expect((await rejection(client.completeReset({ ...link, newPassword: NEW_PASSWORD }))).code).toBe("invalid_response");
    server.overrides.set("/password/reset/request", () => new Response('{"status":"ok"}', { status: 202 }));
    expect((await rejection(client.requestReset({ email: EMAIL }))).code).toBe("invalid_response");
    expect(worker.engine.held).toBe(0);
  });
});

describe("parseResetLink (D-052)", () => {
  it("reads the token and the username from a fragment or a whole URL", () => {
    expect(parseResetLink(`#t=${TOKEN}&u=alice`)).toEqual({ token: TOKEN, username: "alice" });
    expect(parseResetLink(`t=${TOKEN}&u=alice`)).toEqual({ token: TOKEN, username: "alice" });
    expect(parseResetLink(`https://example.com/reset#t=${TOKEN}&u=al%C3%AFce%40x`)).toEqual({
      token: TOKEN,
      username: "alïce@x",
    });
  });

  it("returns null for anything else", () => {
    for (const bad of ["", "#", `#t=${TOKEN}`, "#u=alice", `#t=${TOKEN.slice(1)}&u=alice`, `#t=${TOKEN}=&u=alice`, `#t=${TOKEN}&u=`]) {
      expect(parseResetLink(bad), bad).toBeNull();
    }
    expect(parseResetLink(undefined as never)).toBeNull();
  });
});
