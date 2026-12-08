import { afterEach, describe, expect, it } from "vitest";
import { createUnsaidClient, DEFAULT_KDF, UnsaidClientError, type UnsaidClient, type UnsaidClientOptions } from "../src/index";
import { FakeWorker, MockServer, REALM, wasm } from "./harness";

const USER = "Alice";
const EMAIL = "alice@example.com";
const PASSWORD = "correct horse battery staple";

let open: UnsaidClient[] = [];

function setup(extra: Partial<UnsaidClientOptions> = {}): { server: MockServer; worker: FakeWorker; client: UnsaidClient } {
  const server = new MockServer();
  const worker = new FakeWorker();
  const client = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker, ...extra });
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

/** A valid `login/start` answer with `patch` applied. */
function startBody(patch: Record<string, unknown>): string {
  return JSON.stringify({
    challenge_id: "AAAAAAAAAAAAAAAAAAAAAA",
    nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    salt: "AAAAAAAAAAAAAAAAAAAAAA",
    kdf: DEFAULT_KDF,
    mode: "schnorr-v1",
    expires_at: "2026-12-07T12:01:00Z",
    ...patch,
  });
}

afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

describe("register + login (real proofs, verified by the nodejs build)", () => {
  it("registers, then logs in with the right password", async () => {
    const { server, worker, client } = setup();

    await expect(client.register({ username: USER, email: EMAIL, password: PASSWORD })).resolves.toEqual({ status: "check_email" });
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });

    // The register body has exactly the SPEC §8.4 fields, a normalized username, kdf_v1.
    const [reg] = server.bodies("/register");
    expect(Object.keys(reg ?? {}).sort()).toEqual(["email", "kdf", "public_key", "salt", "username"]);
    expect(reg?.["username"]).toBe("alice");
    expect(reg?.["kdf"]).toEqual(JSON.parse(server.ctx.defaultKdf));
    expect(reg?.["salt"]).toMatch(/^[A-Za-z0-9_-]{22}$/);

    // login/finish carries exactly the proof fields (web-unbound: no client_binding).
    const [finish] = server.bodies("/login/finish");
    expect(Object.keys(finish ?? {}).sort()).toEqual(["challenge_id", "commitment", "response", "username"]);

    // Every request is a JSON POST that will store the session cookie and never follows redirects.
    for (const call of server.calls) {
      expect(call.init.method).toBe("POST");
      expect(call.init.headers).toEqual({ "Content-Type": "application/json" });
      expect(call.init.credentials).toBe("same-origin");
      expect(call.init.redirect).toBe("error");
    }
    // Every ticket was consumed or discarded.
    expect(worker.engine.held).toBe(0);
  });

  it("never sends the password; only the worker's prepare message carries it", async () => {
    const { server, worker, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    await client.login({ username: USER, password: PASSWORD });
    await client.login({ username: USER, password: "wrong password" }).catch(() => undefined);

    for (const call of server.calls) {
      expect(call.body).not.toContain(PASSWORD);
      expect(call.body).not.toContain("wrong password");
    }
    const withPassword = worker.received.filter((m) => JSON.stringify(m).includes(PASSWORD));
    expect(withPassword).toHaveLength(2);
    for (const m of withPassword) expect((m as { op: string }).op).toBe("prepare");
  });

  it("normalizes: a differently cased username and NFC-equivalent password log in", async () => {
    const { client } = setup();
    await client.register({ username: "Zoë", email: EMAIL, password: "ﬁnal café" }); // U+FB01, precomposed é
    // Case-folded username; the OpaqueString profile maps nothing but width/NFC (SPEC §5).
    await expect(client.login({ username: "ZOË", password: "ﬁnal café" })).resolves.toEqual({ status: "ok" });
  });

  it("a wrong password is invalid_credentials (401)", async () => {
    const { server, worker, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    const e = await rejection(client.login({ username: USER, password: "Tr0ub4dor&3" }));
    expect(e.code).toBe("invalid_credentials");
    expect(e.status).toBe(401);
    expect(e.message).toBe("invalid_credentials");
    expect(server.calls.map((c) => c.path)).toEqual(["/register", "/login/start", "/login/finish"]);
    expect(worker.engine.held).toBe(0);
  });

  it("an unknown user gets a full login/start answer and fails only at finish", async () => {
    const { server, client } = setup();
    const e = await rejection(client.login({ username: "nobody", password: PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/login/finish"]);
  });

  it("a replayed login/finish is refused", async () => {
    const { server, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    await client.login({ username: USER, password: PASSWORD });
    const finish = server.calls.find((c) => c.path === "/login/finish");
    const replay = await server.fetch("/unsaid/login/finish", { method: "POST", body: finish?.body ?? "" });
    expect(replay.status).toBe(401);
  });

  it("passes second_factor_required through", async () => {
    const { server, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    server.overrides.set("/login/finish", () => new Response('{"status":"second_factor_required"}', { status: 200 }));
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "second_factor_required" });
  });
});

describe("input errors fail before any request", () => {
  it.each([
    ["password", { username: USER, password: "" }, "empty_string"],
    ["password", { username: USER, password: "tab\there" }, "disallowed_code_point"],
    ["username", { username: "", password: PASSWORD }, "empty_string"],
    ["username", { username: "two words", password: PASSWORD }, "disallowed_code_point"],
  ] as const)("%s %j → %s", async (field, input, code) => {
    const { server, worker, client } = setup();
    const e = await rejection(client.login(input));
    expect(e.code).toBe(code);
    expect(e.field).toBe(field);
    const r = await rejection(client.register({ ...input, email: EMAIL }));
    expect(r.code).toBe(code);
    expect(r.field).toBe(field);
    expect(server.calls).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });

  it("a bad username is reported before the password is looked at", async () => {
    const { client } = setup();
    const e = await rejection(client.login({ username: "", password: "" }));
    expect(e.field).toBe("username");
  });

  it.each(["", "alice", "a@b@c", "two words@example.com", "@example.com"])(
    "register checks the email with the server's rule before anything else (R2 M7): %j",
    async (email) => {
      const { server, worker, client } = setup();
      // A bad username too: the address is checked first.
      const e = await rejection(client.register({ username: "", email, password: PASSWORD }));
      expect(e.code).toBe("invalid_email");
      expect(e.field).toBe("email");
      expect(server.calls).toHaveLength(0);
      expect(worker.engine.held).toBe(0);
    },
  );

  it("register sends the normalized email", async () => {
    const { server, client } = setup();
    await client.register({ username: USER, email: "  Alice@Example.COM ", password: PASSWORD });
    expect(server.bodies("/register")[0]?.["email"]).toBe(EMAIL);
  });
});

describe("server responses are untrusted", () => {
  it("refuses KDF parameters outside the window without deriving or sending a proof", async () => {
    const { server, worker, client } = setup();
    for (const kdf of [
      { alg: "argon2id", m_kib: 1024, t: 2, p: 1 },
      { alg: "argon2id", m_kib: 19456, t: 1, p: 1 },
      { alg: "argon2id", m_kib: 1048576, t: 2, p: 1 },
    ]) {
      server.overrides.set("/login/start", () => new Response(startBody({ kdf }), { status: 200 }));
      const e = await rejection(client.login({ username: USER, password: PASSWORD }));
      expect(e.code).toBe("kdf_params_out_of_window");
    }
    expect(server.calls.filter((c) => c.path === "/login/finish")).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });

  it.each([
    ["an extra field", { extra: 1 }],
    ["a missing field", { nonce: undefined }],
    ["a short nonce", { nonce: "AAAA" }],
    ["a padded salt", { salt: "AAAAAAAAAAAAAAAAAAAAAA==" }],
    ["a non-canonical challenge id", { challenge_id: "AAAAAAAAAAAAAAAAAAAAAB" }],
    ["a kdf that is not an object", { kdf: "argon2id" }],
    ["a kdf with an extra field", { kdf: { ...DEFAULT_KDF, salt: "x" } }],
    ["a bad expires_at", { expires_at: 1765000000 }],
    ["a numeric mode", { mode: 1 }],
    // `bcrypt` exactly for wrap records, strictly shaped, cost 4..16 (SPEC §6, §8.4, §9.6).
    ["bcrypt on a schnorr-v1 record", { bcrypt: { cost: 12, salt: "AAAAAAAAAAAAAAAAAAAAAA" } }],
    ["a wrap record without bcrypt", { mode: "schnorr-bcrypt-wrap-v1" }],
    ["a wrap bcrypt cost of 3", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: { cost: 3, salt: "AAAAAAAAAAAAAAAAAAAAAA" } }],
    ["a wrap bcrypt cost of 17", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: { cost: 17, salt: "AAAAAAAAAAAAAAAAAAAAAA" } }],
    ["a fractional wrap bcrypt cost", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: { cost: 12.5, salt: "AAAAAAAAAAAAAAAAAAAAAA" } }],
    ["a short wrap bcrypt salt", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: { cost: 12, salt: "AAAA" } }],
    ["an extra wrap bcrypt field", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: { cost: 12, salt: "AAAAAAAAAAAAAAAAAAAAAA", v: "2b" } }],
    ["a wrap bcrypt that is not an object", { mode: "schnorr-bcrypt-wrap-v1", bcrypt: [12, "AAAAAAAAAAAAAAAAAAAAAA"] }],
  ])("login/start with %s is invalid_response", async (_name, patch) => {
    const { server, worker, client } = setup();
    server.overrides.set("/login/start", () => new Response(startBody(patch), { status: 200 }));
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe("invalid_response");
    expect(server.calls.filter((c) => c.path === "/login/finish")).toHaveLength(0);
    // The ticket was freed on every path.
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
  });

  it.each([
    ["an unknown mode", { mode: "schnorr-v2" }],
    ["an unknown OPAQUE version", { mode: "opaque-v2" }],
  ])("%s is unsupported_mode", async (_name, patch) => {
    const { server, client } = setup();
    server.overrides.set("/login/start", () => new Response(startBody(patch), { status: 200 }));
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe("unsupported_mode");
    // Nothing follows the refused answer.
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start"]);
  });

  it("an opaque-v1 answer runs the OPAQUE flow (S20a; was unsupported_mode before)", async () => {
    const { server, client } = setup();
    server.overrides.set("/login/start", () => new Response(startBody({ mode: "opaque-v1" }), { status: 200 }));
    // No such OPAQUE account on the mock: the dummy answer, refused by the worker.
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe("invalid_credentials");
    expect(server.calls.map((c) => c.path)).toEqual(["/login/start", "/opaque/login/start"]);
  });

  it.each([
    ["not JSON", "<html>"],
    ["an unknown status", '{"status":"maybe"}'],
    ["an extra field", '{"status":"ok","session":"x"}'],
  ])("login/finish answering %s is invalid_response", async (_name, text) => {
    const { server, client } = setup();
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    server.overrides.set("/login/finish", () => new Response(text, { status: 200 }));
    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).code).toBe("invalid_response");
  });

  it("register must answer exactly 202 check_email", async () => {
    const { server, client } = setup();
    server.overrides.set("/register", () => new Response('{"status":"check_email"}', { status: 200 }));
    expect((await rejection(client.register({ username: USER, email: EMAIL, password: PASSWORD }))).code).toBe("invalid_response");
    server.overrides.set("/register", () => new Response('{"status":"ok"}', { status: 202 }));
    expect((await rejection(client.register({ username: USER, email: EMAIL, password: PASSWORD }))).code).toBe("invalid_response");
  });
});

describe("typed HTTP errors (SPEC §8.5)", () => {
  it.each([
    [400, "invalid_request"],
    [401, "invalid_credentials"],
    [403, "forbidden_origin"],
    [409, "conflict"],
    [500, "server_error"],
    [503, "server_error"],
    [302, "invalid_response"],
  ] as const)("%i → %s", async (status, code) => {
    const { server, worker, client } = setup();
    server.overrides.set("/login/start", () => new Response('{"error":"x"}', { status }));
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe(code);
    expect(e.status).toBe(status);
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
  });

  it("429 carries Retry-After", async () => {
    const { server, client } = setup();
    server.overrides.set("/login/start", () => new Response('{"error":"rate_limited"}', { status: 429, headers: { "Retry-After": "30" } }));
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe("rate_limited");
    expect(e.retryAfter).toBe(30);
    server.overrides.set("/login/start", () => new Response("{}", { status: 429, headers: { "Retry-After": "soon" } }));
    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).retryAfter).toBeUndefined();
  });

  it("a fetch that throws is network_error and frees the ticket", async () => {
    const worker = new FakeWorker();
    const client = createUnsaidClient({
      realm: REALM,
      worker: () => worker,
      fetch: () => Promise.reject(new TypeError("Failed to fetch")),
    });
    open.push(client);
    const e = await rejection(client.login({ username: USER, password: PASSWORD }));
    expect(e.code).toBe("network_error");
    await new Promise((r) => setTimeout(r, 10));
    expect(worker.engine.held).toBe(0);
  });
});

describe("configuration and worker lifecycle", () => {
  it.each([
    ["an empty realm", { realm: "" }],
    ["a bad kdf", { realm: REALM, kdf: { ...DEFAULT_KDF, m_kib: 0 } }],
  ])("refuses %s", (_name, options) => {
    expect(() => createUnsaidClient(options as UnsaidClientOptions)).toThrow(UnsaidClientError);
  });

  it("register refuses its own KDF option outside the window as invalid_config", async () => {
    const { server, client } = setup({ kdf: { alg: "argon2id", m_kib: 8192, t: 2, p: 1 } });
    const e = await rejection(client.register({ username: USER, email: EMAIL, password: PASSWORD }));
    expect(e.code).toBe("invalid_config");
    expect(server.calls).toHaveLength(0);
  });

  it("register sends a custom KDF inside the window", async () => {
    const kdf = { alg: "argon2id", m_kib: 19456, t: 3, p: 1 } as const;
    const { server, client } = setup({ kdf });
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    expect(server.bodies("/register")[0]?.["kdf"]).toEqual(kdf);
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
  });

  it("without a Worker global the default factory fails with worker_error", async () => {
    const client = createUnsaidClient({ realm: REALM, fetch: () => Promise.reject(new Error("unreachable")) });
    open.push(client);
    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).code).toBe("worker_error");
  });

  it("a worker crash rejects pending calls with worker_error, and the next call starts a new worker", async () => {
    const server = new MockServer();
    const workers: FakeWorker[] = [];
    // A worker that never answers, so the call is still pending when it crashes.
    const silent = new FakeWorker();
    silent.postMessage = () => undefined;
    const client = createUnsaidClient({
      realm: REALM,
      fetch: server.fetch,
      worker: () => {
        const w = workers.length === 0 ? silent : new FakeWorker();
        workers.push(w);
        return w;
      },
    });
    open.push(client);
    const pending = client.login({ username: USER, password: PASSWORD });
    silent.crash();
    expect((await rejection(pending)).code).toBe("worker_error");
    expect(silent.terminated).toBe(true);
    await client.register({ username: USER, email: EMAIL, password: PASSWORD });
    await expect(client.login({ username: USER, password: PASSWORD })).resolves.toEqual({ status: "ok" });
    expect(workers).toHaveLength(2);
  });

  it("a worker whose WASM failed to load answers worker_error", async () => {
    const { serveEngine } = await import("../src/rpc");
    const channel = new MessageChannel();
    serveEngine(Promise.reject(new Error("fetch failed")), channel.port2);
    channel.port1.start();
    channel.port2.start();
    const client = createUnsaidClient({
      realm: REALM,
      fetch: () => Promise.reject(new Error("unreachable")),
      worker: () => ({
        postMessage: (m) => channel.port1.postMessage(m),
        addEventListener: (type, l) => channel.port1.addEventListener(type, l),
        terminate: () => {
          channel.port1.close();
          channel.port2.close();
        },
      }),
    });
    open.push(client);
    expect((await rejection(client.login({ username: USER, password: PASSWORD }))).code).toBe("worker_error");
  });
});

describe("the nodejs build agrees with the server on the default KDF", () => {
  it("DEFAULT_KDF equals ServerContext.defaultKdf", () => {
    const ctx = new wasm.ServerContext(REALM, "https://example.com", false, new Uint8Array(32));
    expect(JSON.parse(ctx.defaultKdf)).toEqual(DEFAULT_KDF);
  });
});
