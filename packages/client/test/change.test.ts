import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, UnsaidClientError, type UnsaidClient } from "../src/index";
import { FakeWorker, MockServer, REALM } from "./harness";

const USER = "Alice";
const EMAIL = "alice@example.com";
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "a brand new passphrase";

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

async function signedIn(): Promise<{ server: MockServer; worker: FakeWorker; client: UnsaidClient }> {
  const t = setup();
  await t.client.register({ username: USER, email: EMAIL, password: PASSWORD });
  await t.client.login({ username: USER, password: PASSWORD });
  return t;
}

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("changePassword (SPEC §9.3, real proofs verified by the nodejs build)", () => {
  it("changes the password; only the new one logs in afterwards", async () => {
    const { server, worker, client } = await signedIn();
    const before = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;

    await expect(client.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD })).resolves.toEqual({
      status: "ok",
    });

    // change/start is exactly `{}`; change carries exactly the SPEC §9.3 fields.
    expect(server.bodies("/password/change/start")).toEqual([{}]);
    const [body] = server.bodies("/password/change");
    expect(Object.keys(body ?? {}).sort()).toEqual(["challenge_id", "commitment", "new", "response"]);
    const next = body?.["new"] as Record<string, unknown>;
    expect(Object.keys(next).sort()).toEqual(["kdf", "public_key", "salt"]);
    expect(next["kdf"]).toEqual(DEFAULT_KDF);
    expect(next["salt"]).not.toBe(before["salt"]);
    const after = JSON.parse(server.records.get("alice") ?? "{}") as Record<string, unknown>;
    expect(after["public_key"]).toBe(next["public_key"]);
    expect(after["record_rev"]).toBe((before["record_rev"] as number) + 1);

    // Neither password ever reaches the wire; every ticket was consumed.
    for (const call of server.calls) {
      expect(call.body).not.toContain(PASSWORD);
      expect(call.body).not.toContain(NEW_PASSWORD);
    }
    expect(worker.engine.held).toBe(0);

    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).code).toBe("invalid_credentials");
    await expect(client.login({ username: USER, password: NEW_PASSWORD })).resolves.toEqual({ status: "ok" });
  });

  it("a wrong old password is invalid_credentials and changes nothing", async () => {
    const { server, worker, client } = await signedIn();
    const before = server.records.get("alice");
    const e = await rejection(client.changePassword({ oldPassword: "wrong password", newPassword: NEW_PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(e.status).toBe(401);
    expect(server.records.get("alice")).toBe(before);
    expect(worker.engine.held).toBe(0);
  });

  it("takes an explicit username (after a reload); without one and without a login it is invalid_config", async () => {
    const t = await signedIn();
    // A fresh client (page reload) against the same server and session.
    const { server, client } = setup(t.server);
    const e = await rejection(client.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }));
    expect(e.code).toBe("invalid_config");
    expect(server.bodies("/password/change/start")).toHaveLength(0);
    await expect(
      client.changePassword({ username: USER, oldPassword: PASSWORD, newPassword: NEW_PASSWORD }),
    ).resolves.toEqual({ status: "ok" });
  });

  it("reports a bad new password as field newPassword before any request", async () => {
    const { server, worker, client } = await signedIn();
    const calls = server.calls.length;
    const e = await rejection(client.changePassword({ oldPassword: PASSWORD, newPassword: "" }));
    expect(e).toMatchObject({ code: "empty_string", field: "newPassword" });
    const old = await rejection(client.changePassword({ oldPassword: "", newPassword: NEW_PASSWORD }));
    expect(old).toMatchObject({ code: "empty_string", field: "password" });
    expect(server.calls.length).toBe(calls);
    expect(worker.engine.held).toBe(0);
  });

  it("surfaces 409 as conflict, 401 without a session, and frees the ticket on every path", async () => {
    const { server, worker, client } = await signedIn();
    server.overrides.set("/password/change", () => new Response('{"error":"conflict"}', { status: 409 }));
    expect((await rejection(client.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).code).toBe(
      "conflict",
    );
    expect(worker.engine.held).toBe(0);
    server.overrides.clear();
    server.session = undefined;
    expect((await rejection(client.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).code).toBe(
      "invalid_credentials",
    );
    // A failed change/start leaves the ticket to an asynchronous discard.
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
    // A change/start answer that is not the login/start shape.
    server.session = "alice";
    server.overrides.set("/password/change/start", () => new Response('{"status":"ok"}', { status: 200 }));
    expect((await rejection(client.changePassword({ oldPassword: PASSWORD, newPassword: NEW_PASSWORD }))).code).toBe(
      "invalid_response",
    );
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
  });
});
