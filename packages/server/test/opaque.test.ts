// OPAQUE mode on the deployed path (SPEC §11, S20a, D-063): `/opaque/register/start|finish` and
// `/opaque/login/start|finish` with the real WASM client functions, MongoDB stores and sessions,
// next to Schnorr users on the same router.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  generateOpaqueServerSetup,
  normalizePassword,
  opaqueLoginFinish,
  opaqueLoginStart,
  opaqueRegisterFinish,
  opaqueRegisterStart,
  type NormalizedPassword,
  type OpaqueLogin,
} from "@unsaid/wasm/node";

import { unsaidRouter } from "../src/index.js";
import {
  ORIGIN,
  PASSWORD,
  REALM,
  SECRET,
  VERIFY_URL,
  RESET_URL,
  WRONG,
  harness,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const SETUP_BYTES = generateOpaqueServerSetup();
const SETUP = Buffer.from(SETUP_BYTES).toString("base64url");

function opaqueHarness(opts: Parameters<typeof harness>[0] = {}): Promise<Harness> {
  return harness({ opaqueServerSetup: SETUP, ...opts });
}

async function opaqueRegister(h: Harness, username: string, password = PASSWORD, email = `${username}@example.com`) {
  const pw = normalizePassword(password);
  try {
    const reg = opaqueRegisterStart(pw);
    const r = await h.post("/opaque/register/start", { username, request: reg.message });
    expect(r.status).toBe(200);
    expect(Object.keys(r.body as object)).toEqual(["response"]);
    const upload = opaqueRegisterFinish(reg, pw, REALM, username, (r.body as { response: string }).response);
    return await h.post("/opaque/register/finish", { username, email, upload });
  } finally {
    pw.free();
  }
}

interface Started {
  login: OpaqueLogin;
  pw: NormalizedPassword;
  challengeId: string;
  response: string;
}

async function opaqueStart(h: Harness, username: string, password: string): Promise<Started> {
  const pw = normalizePassword(password);
  const login = opaqueLoginStart(pw);
  const r = await h.post("/opaque/login/start", { username, request: login.message });
  expect(r.status).toBe(200);
  const body = r.body as { challenge_id: string; response: string; expires_at: string };
  expect(Object.keys(body).sort()).toEqual(["challenge_id", "expires_at", "response"]);
  return { login, pw, challengeId: body.challenge_id, response: body.response };
}

/** The client's finalization, or the thrown client error code. */
function clientFinish(s: Started, username: string): { finalization?: string; code?: string } {
  try {
    return { finalization: opaqueLoginFinish(s.login, s.pw, REALM, username, s.response) };
  } catch (e) {
    return { code: (e as { code?: string }).code ?? "?" };
  } finally {
    s.pw.free();
  }
}

/** A full OPAQUE login; the finish response (the client must have accepted the server). */
async function opaqueLogin(h: Harness, username: string, password = PASSWORD, cookie?: string) {
  const s = await opaqueStart(h, username, password);
  const { finalization, code } = clientFinish(s, username);
  expect(code).toBeUndefined();
  return h.post(
    "/opaque/login/finish",
    { challenge_id: s.challengeId, username, finalization },
    cookie === undefined ? {} : { cookie },
  );
}

async function record(h: Harness, username: string): Promise<Record<string, unknown>> {
  const rec = await h.db.collection("unsaid_users").findOne({ username }, { projection: { _id: 0 } });
  if (rec === null) throw new Error("no record");
  return rec;
}

/** A row of the account counter collection (D-041, D-048). */
interface AttemptDoc {
  _id: string;
  failures: number;
  last_attempt: number;
  allowed: boolean;
  expires_at: Date;
}

async function failures(h: Harness, username: string): Promise<number> {
  const row = await h.db.collection<{ _id: string; failures: number }>("unsaid_attempts").findOne({ _id: username });
  return row?.failures ?? 0;
}

describe("OPAQUE register + login (SPEC §11)", () => {
  it("registers, verifies and logs in an OPAQUE user next to a Schnorr user", async () => {
    const h = await opaqueHarness();
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    const reg = await opaqueRegister(h, "Alice");
    expect(reg.status).toBe(202);
    expect(reg.body).toEqual({ status: "check_email" });
    await h.activate("alice");

    // The stored record: opaque-v1 with its OPAQUE record and nothing of the Schnorr modes.
    const rec = await record(h, "alice");
    expect(rec["mode"]).toBe("opaque-v1");
    expect(rec["status"]).toBe("active");
    expect(rec["opaque_record"]).toMatch(/^[A-Za-z0-9_-]{256}$/);
    for (const f of ["salt", "kdf", "public_key", "legacy_hash", "bcrypt"]) expect(rec[f]).toBeUndefined();

    // `/login/start` tells the client which flow to run (SPEC §3, D-063).
    const ls = await h.start("alice");
    expect(ls.mode).toBe("opaque-v1");
    expect(Object.keys(ls).sort()).toEqual(["challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);

    const ok = await opaqueLogin(h, "Alice");
    expect(ok.status).toBe(200);
    expect(ok.body).toEqual({ status: "ok" });
    const cookie = sessionCookieOf(ok) ?? "";
    expect(cookie).not.toBe("");
    const me = await h.get("/me", cookie);
    expect(me.status).toBe(200);
    expect(me.body).toEqual({ userId: rec["user_id"] });
    // The challenge, with its secret state, is gone.
    expect(await h.db.collection("unsaid_challenges").countDocuments({ opaque_state: { $exists: true } })).toBe(0);

    // The Schnorr user is unaffected.
    expect((await h.login("bob", PASSWORD)).status).toBe(200);
  });

  it("keeps the two modes apart: no Schnorr proof for an OPAQUE record and no OPAQUE login for a Schnorr one", async () => {
    const h = await opaqueHarness();
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");

    // A Schnorr user through OPAQUE gets the dummy: the client cannot open it.
    const s = await opaqueStart(h, "bob", PASSWORD);
    expect(clientFinish(s, "bob").code).toBe("invalid_credentials");
    // A Schnorr proof against the OPAQUE record is the uniform 401 (dummy key).
    const r = await h.login("alice", PASSWORD);
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
  });

  it("registration stays enumeration-safe: a taken name gets the same 202 and the username-taken mail", async () => {
    const h = await opaqueHarness();
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");
    const r = await opaqueRegister(h, "alice", PASSWORD, "someone@example.com");
    expect(r.status).toBe(202);
    expect(r.body).toEqual({ status: "check_email" });
    const mails = await h.flushMail();
    expect(mails.at(-1)).toMatchObject({ kind: "username_taken", to: "someone@example.com" });
    // The Schnorr record is untouched.
    expect((await record(h, "alice"))["mode"]).toBe("schnorr-v1");
  });

  it("register/start evaluates under the login key only for a free or pending name, uncounted (R4 C1, D-066)", async () => {
    const h = await opaqueHarness();
    // One blinded guess `α`, sent to register/start and inside a login/start CredentialRequest.
    const guess = normalizePassword(WRONG);
    const reg = opaqueRegisterStart(guess);
    const alpha = reg.message;
    const login = opaqueLoginStart(guess);
    const credentialRequest = Buffer.concat([
      Buffer.from(alpha, "base64url"),
      Buffer.from(login.message, "base64url").subarray(32),
    ]).toString("base64url");
    reg.free();
    login.free();
    guess.free();
    const evaluation = (r: { status: number; body: unknown }): string => {
      expect(r.status).toBe(200);
      return Buffer.from((r.body as { response: string }).response, "base64url").subarray(0, 32).toString("hex");
    };
    const viaRegister = async () => evaluation(await h.post("/opaque/register/start", { username: "alice", request: alpha }));

    const free = await viaRegister();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    expect(await viaRegister()).toBe(free); // pending: its owner re-registers through here
    await h.activate("alice");
    const viaLogin = evaluation(await h.post("/opaque/login/start", { username: "alice", request: credentialRequest }));
    expect(viaLogin).toBe(free); // the account key is the login key
    const taken = await viaRegister();
    expect(taken).not.toBe(viaLogin); // active: a fake key
    expect(await viaRegister()).toBe(taken); // stable per name
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $set: { status: "locked" } });
    expect(await viaRegister()).toBe(taken); // locked: the same fake key
    // Only the login start was counted.
    expect(await failures(h, "alice")).toBe(1);
    // The guess is still a guess: the right password logs in after the queries.
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $set: { status: "active" } });
    expect((await opaqueLogin(h, "alice")).status).toBe(200);
  });

  it("a wrong password fails on the client; an unknown user gets a response of the same shape", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    const real = await opaqueStart(h, "alice", WRONG);
    expect(clientFinish(real, "alice").code).toBe("invalid_credentials");
    const unknown = await opaqueStart(h, "nobody", PASSWORD);
    expect(unknown.response.length).toBe(real.response.length);
    expect(clientFinish(unknown, "nobody").code).toBe("invalid_credentials");
    // A pending record answers from the dummy too.
    expect((await opaqueRegister(h, "carol")).status).toBe(202);
    const pending = await opaqueStart(h, "carol", PASSWORD);
    expect(clientFinish(pending, "carol").code).toBe("invalid_credentials");
  });
});

describe("OPAQUE counting and lockout at /opaque/login/start (D-063)", () => {
  it("counts every start, unknown names included, and a successful finish clears the counter", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    clientFinish(await opaqueStart(h, "alice", WRONG), "alice");
    clientFinish(await opaqueStart(h, "alice", WRONG), "alice");
    expect(await failures(h, "alice")).toBe(2);
    clientFinish(await opaqueStart(h, "nobody", WRONG), "nobody");
    expect(await failures(h, "nobody")).toBe(1);
    expect((await opaqueLogin(h, "alice")).status).toBe(200);
    expect(await failures(h, "alice")).toBe(0);
  });

  it("answers 429 during backoff, the same for known and unknown names", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    const now = Math.floor(h.clock.t / 1000);
    const attempts = h.db.collection<AttemptDoc>("unsaid_attempts");
    for (const name of ["alice", "nobody"]) {
      await attempts.insertOne({ _id: name, failures: 5, last_attempt: now, allowed: true, expires_at: new Date(h.clock.t + 86_400_000) });
    }
    const pw = normalizePassword(PASSWORD);
    const login = opaqueLoginStart(pw);
    const bodies: string[] = [];
    for (const name of ["alice", "nobody"]) {
      const r = await h.post("/opaque/login/start", { username: name, request: login.message });
      expect(r.status).toBe(429);
      expect(r.headers["retry-after"]).toBe("1");
      bodies.push(r.text);
    }
    expect(bodies[0]).toBe(bodies[1]);
    login.free();
    pw.free();
    // After the backoff the start answers again.
    h.clock.t += 1000;
    clientFinish(await opaqueStart(h, "alice", WRONG), "alice");
  });

  it("the start that reaches the threshold locks the record and answers from the dummy", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    // 49 failures, the last one past the 900 s backoff cap but well inside the 30-day counter life.
    const now = Math.floor(h.clock.t / 1000);
    await h.db
      .collection<AttemptDoc>("unsaid_attempts")
      .insertOne({ _id: "alice", failures: 49, last_attempt: now - 1000, allowed: true, expires_at: new Date(h.clock.t + 86_400_000) });
    // The 50th counted start: even the right password no longer opens anything.
    const s = await opaqueStart(h, "alice", PASSWORD);
    expect((await record(h, "alice"))["status"]).toBe("locked");
    expect(clientFinish(s, "alice").code).toBe("invalid_credentials");
  });
});

describe("OPAQUE /opaque/login/finish failures are the uniform 401", () => {
  async function aliceStarted(h: Harness): Promise<{ challengeId: string; finalization: string }> {
    // Every unfinished start counts (D-063): clear the counter so these cases stay out of backoff.
    await h.db.collection("unsaid_attempts").deleteMany({});
    const s = await opaqueStart(h, "alice", PASSWORD);
    const { finalization } = clientFinish(s, "alice");
    if (finalization === undefined) throw new Error("client refused");
    return { challengeId: s.challengeId, finalization };
  }

  async function alice(): Promise<Harness> {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    return h;
  }

  it("replays, wrong MACs, expired challenges and Schnorr challenges", async () => {
    const h = await alice();
    const a = await aliceStarted(h);
    const body = { challenge_id: a.challengeId, username: "alice", finalization: a.finalization };
    expect((await h.post("/opaque/login/finish", body)).status).toBe(200);
    // Replay: the challenge is consumed.
    const replay = await h.post("/opaque/login/finish", body);
    expect([replay.status, replay.text]).toEqual([401, UNIFORM_401]);

    // A wrong MAC (well-formed) and a malformed one.
    for (const finalization of [Buffer.alloc(64, 7).toString("base64url"), "AAAA", ""]) {
      const b = await aliceStarted(h);
      const r = await h.post("/opaque/login/finish", { challenge_id: b.challengeId, username: "alice", finalization });
      expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    }
    // Another username than the challenge's.
    const c = await aliceStarted(h);
    const other = await h.post("/opaque/login/finish", { challenge_id: c.challengeId, username: "bob", finalization: c.finalization });
    expect([other.status, other.text]).toEqual([401, UNIFORM_401]);

    // Expired.
    const d = await aliceStarted(h);
    h.clock.t += 61_000;
    const late = await h.post("/opaque/login/finish", { challenge_id: d.challengeId, username: "alice", finalization: d.finalization });
    expect([late.status, late.text]).toEqual([401, UNIFORM_401]);

    // A Schnorr login challenge at the OPAQUE finish, and an OPAQUE challenge at the Schnorr finish.
    const schnorr = await h.start("alice");
    const e = await aliceStarted(h);
    const crossed = await h.post("/opaque/login/finish", { challenge_id: schnorr.challenge_id, username: "alice", finalization: e.finalization });
    expect([crossed.status, crossed.text]).toEqual([401, UNIFORM_401]);
    const f = await aliceStarted(h);
    const schnorrFinish = await h.post("/login/finish", {
      challenge_id: f.challengeId,
      username: "alice",
      commitment: Buffer.alloc(32, 1).toString("base64url"),
      response: Buffer.alloc(32, 1).toString("base64url"),
    });
    expect([schnorrFinish.status, schnorrFinish.text]).toEqual([401, UNIFORM_401]);

    // A malformed challenge id is 401; a malformed body is 400.
    const bad = await h.post("/opaque/login/finish", { challenge_id: "AAAA", username: "alice", finalization: "" });
    expect(bad.status).toBe(401);
    expect((await h.post("/opaque/login/finish", { challenge_id: "AAAA" })).status).toBe(400);
  });

  it("the stored login state is sealed: a DB reader learns no MAC, and a swapped, edited or re-bound state is the uniform 401 (R4 I1, D-067)", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    const challenges = h.db.collection<{ _id: string; opaque_state?: string; opaque_record_rev?: number | null }>(
      "unsaid_challenges",
    );
    const started = async () => {
      const s = await opaqueStart(h, "alice", PASSWORD);
      const { finalization } = clientFinish(s, "alice");
      const row = await challenges.findOne({ _id: s.challengeId });
      return { id: s.challengeId, finalization: finalization ?? "", state: row?.opaque_state ?? "" };
    };
    const finish = (id: string, finalization: string) =>
      h.post("/opaque/login/finish", { challenge_id: id, username: "alice", finalization });

    // A read-only DB attacker sees only ciphertext: the expected client MAC (= the honest
    // finalization) is not in the stored state, so the S20a attack (post it as the finalization)
    // has nothing to post.
    const a = await started();
    const mac = Buffer.from(a.finalization, "base64url");
    expect(mac.length).toBe(64);
    expect(Buffer.from(a.state, "base64url").includes(mac)).toBe(false);

    // Two live logins with their states swapped: neither opens.
    const b = await started();
    await challenges.updateOne({ _id: a.id }, { $set: { opaque_state: b.state } });
    await challenges.updateOne({ _id: b.id }, { $set: { opaque_state: a.state } });
    for (const s of [a, b]) {
      const r = await finish(s.id, s.finalization);
      expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    }
    // An edited state, and a state whose record revision was rewritten: neither opens.
    const c = await started();
    const edited = Buffer.from(c.state, "base64url");
    edited[30] = (edited[30] ?? 0) ^ 1;
    await challenges.updateOne({ _id: c.id }, { $set: { opaque_state: edited.toString("base64url") } });
    expect((await finish(c.id, c.finalization)).status).toBe(401);
    const d = await started();
    await challenges.updateOne({ _id: d.id }, { $set: { opaque_record_rev: 7 } });
    expect((await finish(d.id, d.finalization)).status).toBe(401);
    // The logs say why, without the state.
    const reasons = h.logs.filter((e) => e.event === "opaque_login_finish").map((e) => e.reason);
    expect(reasons.filter((r) => r === "invalid credentials: OPAQUE login state rejected").length).toBe(4);
    expect(JSON.stringify(h.logs)).not.toContain(a.state);
    // The honest path still works.
    const e = await started();
    expect((await finish(e.id, e.finalization)).status).toBe(200);
  });

  it("a record that changed between start and finish ends the login", async () => {
    const h = await alice();
    const a = await aliceStarted(h);
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $inc: { record_rev: 1 } });
    const r = await h.post("/opaque/login/finish", { challenge_id: a.challengeId, username: "alice", finalization: a.finalization });
    expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    expect(sessionCookieOf(r)).toBeUndefined();
  });

  it("a record locked between start and finish fails", async () => {
    const h = await alice();
    const a = await aliceStarted(h);
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $set: { status: "locked" } });
    const r = await h.post("/opaque/login/finish", { challenge_id: a.challengeId, username: "alice", finalization: a.finalization });
    expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
  });

  it("a second factor gets second_factor_required and no cookie", async () => {
    const h = await opaqueHarness({ onPrimaryAuthSuccess: async () => "require_second_factor" });
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    const r = await opaqueLogin(h, "alice");
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ status: "second_factor_required" });
    expect(sessionCookieOf(r)).toBeUndefined();
  });
});

describe("OPAQUE requests, logs and options", () => {
  it("malformed requests are 400 and the per-IP buckets apply", async () => {
    const h = await opaqueHarness({ rateLimit: { ip: { capacity: 2, periodSecs: 60 } } });
    expect((await h.post("/opaque/register/start", { username: "alice", request: "AAAA" })).status).toBe(400);
    expect((await h.post("/opaque/register/start", { username: "alice" })).status).toBe(400);
    const r = await h.post("/opaque/register/start", { username: "alice", request: "AAAA" });
    expect(r.status).toBe(429);
    expect((await h.post("/opaque/login/start", { username: "alice", request: "!!" })).status).toBe(400);
    expect((await h.post("/opaque/register/finish", { username: "alice", email: "a@example.com", upload: "AAAA" })).status).toBe(400);
  });

  it("an OPAQUE login takes one token from its own bucket, not a second login_start token (R4 M2, D-069)", async () => {
    const h = await opaqueHarness({ rateLimit: { ip: { capacity: 2, periodSecs: 60 } } });
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    // The client's full path: `login/start` (learns the mode), then the OPAQUE login.
    for (let i = 0; i < 2; i++) {
      expect((await h.post("/login/start", { username: "alice" })).status).toBe(200);
      expect((await opaqueLogin(h, "alice")).status).toBe(200);
    }
    // Each bucket held two tokens and both are now spent.
    expect((await h.post("/login/start", { username: "alice" })).status).toBe(429);
    const pw = normalizePassword(PASSWORD);
    const login = opaqueLoginStart(pw);
    expect((await h.post("/opaque/login/start", { username: "alice", request: login.message })).status).toBe(429);
    login.free();
    pw.free();
  });

  it("logs no OPAQUE message or state, a user_ref before and a user_id after authentication", async () => {
    const h = await opaqueHarness();
    expect((await opaqueRegister(h, "alice")).status).toBe(202);
    await h.activate("alice");
    expect((await opaqueLogin(h, "alice")).status).toBe(200);
    const states = (await h.db.collection("unsaid_challenges").find({}).toArray()).map((c) => c["opaque_state"]);
    const text = JSON.stringify(h.logs);
    const rec = await record(h, "alice");
    expect(text).not.toContain(String(rec["opaque_record"]));
    for (const s of states) if (typeof s === "string") expect(text).not.toContain(s);
    const events = h.logs.map((e) => [e.event, e.result, e.user_id === undefined ? "ref" : "id"]);
    expect(events).toContainEqual(["opaque_register_start", "ok", "ref"]);
    expect(events).toContainEqual(["opaque_register_finish", "check_email", "ref"]);
    expect(events).toContainEqual(["opaque_login_start", "ok", "ref"]);
    expect(events).toContainEqual(["opaque_login_finish", "ok", "id"]);
    const allowed = new Set(["event", "result", "at", "ip", "user_ref", "user_id", "reason"]);
    for (const e of h.logs) for (const k of Object.keys(e)) expect(allowed.has(k)).toBe(true);
  });

  it("the OPAQUE routes exist only with opaqueServerSetup", async () => {
    const h = await harness();
    for (const path of ["/opaque/register/start", "/opaque/register/finish", "/opaque/login/start", "/opaque/login/finish"]) {
      expect((await h.post(path, {})).status).toBe(404);
    }
  });

  it("checks opaqueServerSetup at startup", async () => {
    const base = {
      realm: REALM,
      expectedOrigin: ORIGIN,
      serverSecret: SECRET,
      stores: (await harness()).stores,
      mail: { verifyUrl: VERIFY_URL, resetUrl: RESET_URL, send: async () => undefined },
    };
    expect(() => unsaidRouter({ ...base, opaqueServerSetup: "short" })).toThrow(TypeError);
    expect(() => unsaidRouter({ ...base, opaqueServerSetup: `${SETUP}A` })).toThrow(TypeError);
    expect(() => unsaidRouter({ ...base, opaqueServerSetup: 42 as unknown as string })).toThrow(TypeError);
    // 128 bytes that are not a setup (a non-canonical scalar): the WASM error.
    expect(() => unsaidRouter({ ...base, opaqueServerSetup: new Uint8Array(128).fill(0xff) })).toThrow(/invalid_config/);
    // Bytes work as well as base64url, and the caller's copy is left to the caller.
    const bytes = Uint8Array.from(SETUP_BYTES);
    expect(() => unsaidRouter({ ...base, opaqueServerSetup: bytes })).not.toThrow();
  });
});
