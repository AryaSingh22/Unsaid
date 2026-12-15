// OPAQUE password change and reset on the deployed path (SPEC §9.3, §9.4, §11, S20b, D-064):
// `/opaque/password/change/start` → `/opaque/password/change` under a session, and
// `/opaque/password/reset/start` + `/opaque/password/reset/complete` (R4 C1, D-066), with the real WASM client
// functions and MongoDB stores, next to Schnorr users on the same router.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  generateOpaqueServerSetup,
  normalizePassword,
  opaqueLoginFinish,
  opaqueLoginStart,
  opaqueRegisterFinish,
  opaqueRegisterStart,
} from "@unsaid/wasm/node";

import type { UnsaidMail } from "../src/index.js";
import { key, KDF, SALT, PASSWORD, REALM, RESET_URL, WRONG, harness, sessionCookieOf, startMongo, stopMongo, type Harness } from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const SETUP = Buffer.from(generateOpaqueServerSetup()).toString("base64url");
const NEW_PASSWORD = "a brand new passphrase";

function opaqueHarness(opts: Parameters<typeof harness>[0] = {}): Promise<Harness> {
  return harness({ opaqueServerSetup: SETUP, ...opts });
}

/** The client's `RegistrationUpload` of `password` for `username`, through `/opaque/register/start`. */
async function upload(h: Harness, username: string, password: string): Promise<string> {
  const pw = normalizePassword(password);
  try {
    const reg = opaqueRegisterStart(pw);
    const r = await h.post("/opaque/register/start", { username, request: reg.message });
    expect(r.status).toBe(200);
    return opaqueRegisterFinish(reg, pw, REALM, username, (r.body as { response: string }).response);
  } finally {
    pw.free();
  }
}

/**
 * The client's `RegistrationUpload` of `password` for `username`, through
 * `/opaque/password/reset/start` with the reset `token` (R4 C1, D-066): evaluated under the token
 * account's key, so the upload opens after the reset.
 */
async function resetUpload(h: Harness, token: string, username: string, password: string): Promise<string> {
  const pw = normalizePassword(password);
  try {
    const reg = opaqueRegisterStart(pw);
    const r = await h.post("/opaque/password/reset/start", { token, request: reg.message });
    expect(r.status).toBe(200);
    expect(Object.keys(r.body as object)).toEqual(["response"]);
    return opaqueRegisterFinish(reg, pw, REALM, username, (r.body as { response: string }).response);
  } finally {
    pw.free();
  }
}

/** A full OPAQUE login; the client must accept the server. Returns the response. */
async function opaqueLogin(h: Harness, username: string, password: string) {
  await h.db.collection("unsaid_attempts").deleteMany({});
  const pw = normalizePassword(password);
  try {
    const login = opaqueLoginStart(pw);
    const s = await h.post("/opaque/login/start", { username, request: login.message });
    expect(s.status).toBe(200);
    const body = s.body as { challenge_id: string; response: string };
    const finalization = opaqueLoginFinish(login, pw, REALM, username, body.response);
    return h.post("/opaque/login/finish", { challenge_id: body.challenge_id, username, finalization });
  } finally {
    pw.free();
  }
}

/** Whether `password` opens `username`'s OPAQUE record (the client accepts the server's answer). */
async function opens(h: Harness, username: string, password: string): Promise<boolean> {
  await h.db.collection("unsaid_attempts").deleteMany({});
  const pw = normalizePassword(password);
  try {
    const login = opaqueLoginStart(pw);
    const s = await h.post("/opaque/login/start", { username, request: login.message });
    try {
      opaqueLoginFinish(login, pw, REALM, username, (s.body as { response: string }).response);
      return true;
    } catch {
      return false;
    }
  } finally {
    pw.free();
  }
}

/** An active OPAQUE `alice` and her session cookie. */
async function signedIn(opts: Parameters<typeof harness>[0] = {}): Promise<{ h: Harness; cookie: string }> {
  const h = await opaqueHarness(opts);
  const up = await upload(h, "alice", PASSWORD);
  expect((await h.post("/opaque/register/finish", { username: "alice", email: "alice@example.com", upload: up })).status).toBe(202);
  await h.activate("alice");
  const r = await opaqueLogin(h, "alice", PASSWORD);
  expect(r.status).toBe(200);
  return { h, cookie: sessionCookieOf(r) ?? "" };
}

interface ChangeStarted {
  status: number;
  text: string;
  challengeId: string;
  /** The change body's parts, or the client's error code. */
  finalization?: string;
  upload?: string;
  code?: string;
}

/** `/opaque/password/change/start` with the client's two messages, then both client finishes. */
async function changeStart(h: Harness, cookie: string, oldPassword: string, newPassword = NEW_PASSWORD, username = "alice"): Promise<ChangeStarted> {
  const oldPw = normalizePassword(oldPassword);
  const newPw = normalizePassword(newPassword);
  try {
    const login = opaqueLoginStart(oldPw);
    const reg = opaqueRegisterStart(newPw);
    const r = await h.post("/opaque/password/change/start", { request: login.message, registration_request: reg.message }, { cookie });
    if (r.status !== 200) {
      login.free();
      reg.free();
      return { status: r.status, text: r.text, challengeId: "" };
    }
    const body = r.body as { challenge_id: string; response: string; registration_response: string; expires_at: string };
    expect(Object.keys(body).sort()).toEqual(["challenge_id", "expires_at", "registration_response", "response"]);
    try {
      const finalization = opaqueLoginFinish(login, oldPw, REALM, username, body.response);
      const up = opaqueRegisterFinish(reg, newPw, REALM, username, body.registration_response);
      return { status: 200, text: r.text, challengeId: body.challenge_id, finalization, upload: up };
    } catch (e) {
      reg.free();
      return { status: 200, text: r.text, challengeId: body.challenge_id, code: (e as { code?: string }).code ?? "?" };
    }
  } finally {
    oldPw.free();
    newPw.free();
  }
}

function changeBody(s: ChangeStarted): Record<string, unknown> {
  return { challenge_id: s.challengeId, finalization: s.finalization, upload: s.upload };
}

async function record(h: Harness, username: string): Promise<Record<string, unknown>> {
  const rec = await h.db.collection("unsaid_users").findOne({ username }, { projection: { _id: 0 } });
  if (rec === null) throw new Error("no record");
  return rec;
}

async function failures(h: Harness, username: string): Promise<number> {
  const row = await h.db.collection<{ _id: string; failures: number }>("unsaid_attempts").findOne({ _id: username });
  return row?.failures ?? 0;
}

describe("OPAQUE password change (SPEC §9.3, §11, D-064)", () => {
  it("changes the password: one compare-and-swap, every session revoked, a new cookie; only the new password opens", async () => {
    const { h, cookie } = await signedIn();
    // A second session of alice elsewhere.
    const other = sessionCookieOf(await opaqueLogin(h, "alice", PASSWORD)) ?? "";
    const before = await record(h, "alice");

    const s = await changeStart(h, cookie, PASSWORD);
    expect(s.code).toBeUndefined();
    // The challenge is stored with its secret state, for the session's user.
    const stored = await h.db.collection("unsaid_challenges").findOne({ purpose: "opaque-change" });
    expect(stored?.["username"]).toBe("alice");
    expect(typeof stored?.["opaque_state"]).toBe("string");

    const r = await h.post("/opaque/password/change", changeBody(s), { cookie });
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ status: "ok" });
    const fresh = sessionCookieOf(r) ?? "";
    expect(fresh).not.toBe("");
    expect(fresh).not.toBe(cookie);

    const after = await record(h, "alice");
    expect(after["mode"]).toBe("opaque-v1");
    expect(after["opaque_record"]).toMatch(/^[A-Za-z0-9_-]{256}$/);
    expect(after["opaque_record"]).not.toBe(before["opaque_record"]);
    expect(after["record_rev"]).toBe((before["record_rev"] as number) + 1);
    for (const f of ["salt", "kdf", "public_key"]) expect(after[f]).toBeUndefined();
    expect(await failures(h, "alice")).toBe(0);
    expect(await h.db.collection("unsaid_challenges").countDocuments({ opaque_state: { $exists: true } })).toBe(0);

    // M8: the old cookie and the other session are gone; the new cookie works.
    expect((await h.get("/me", cookie)).status).toBe(401);
    expect((await h.get("/me", other)).status).toBe(401);
    expect((await h.get("/me", fresh)).status).toBe(200);

    expect(await opens(h, "alice", PASSWORD)).toBe(false);
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(true);
    expect((await opaqueLogin(h, "alice", NEW_PASSWORD)).status).toBe(200);
  });

  it("needs a session and a well-formed body; the body is checked first", async () => {
    const { h, cookie } = await signedIn();
    const noSession = await changeStart(h, "", PASSWORD);
    expect([noSession.status, noSession.text]).toEqual([401, UNIFORM_401]);
    expect((await h.post("/opaque/password/change/start", { request: "AAAA" })).status).toBe(400);
    expect((await h.post("/opaque/password/change/start", { request: "!!", registration_request: "AAAA" }, { cookie })).status).toBe(400);
    expect((await h.post("/opaque/password/change/start", { request: "AAAA", registration_request: "AAAA", username: "bob" }, { cookie })).status).toBe(400);
    // Messages of the wrong length decode as base64url but not as OPAQUE: 400.
    expect((await h.post("/opaque/password/change/start", { request: "AAAA", registration_request: "AAAA" }, { cookie })).status).toBe(400);

    // `/opaque/password/change` without a session: the body (upload) first, then the session.
    const s = await changeStart(h, cookie, PASSWORD);
    expect((await h.post("/opaque/password/change", { ...changeBody(s), upload: "AAAA" })).status).toBe(400);
    const r = await h.post("/opaque/password/change", changeBody(s));
    expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    // A malformed challenge id is the uniform 401; a missing field is 400.
    expect((await h.post("/opaque/password/change", { ...changeBody(s), challenge_id: "AAAA" }, { cookie })).status).toBe(401);
    expect((await h.post("/opaque/password/change", { challenge_id: s.challengeId }, { cookie })).status).toBe(400);
  });

  it("a bad upload consumes nothing: the same challenge still changes the password", async () => {
    const { h, cookie } = await signedIn();
    const s = await changeStart(h, cookie, PASSWORD);
    const bad = await h.post("/opaque/password/change", { ...changeBody(s), upload: Buffer.alloc(192).toString("base64url") }, { cookie });
    expect(bad.status).toBe(400);
    expect((await h.post("/opaque/password/change", changeBody(s), { cookie })).status).toBe(200);
  });

  it("counts every change start and locks at the threshold, answering from the dummy", async () => {
    const { h, cookie } = await signedIn();
    expect((await changeStart(h, cookie, WRONG)).code).toBe("invalid_credentials");
    expect((await changeStart(h, cookie, WRONG)).code).toBe("invalid_credentials");
    expect(await failures(h, "alice")).toBe(2);

    // Backoff: 429, nothing issued.
    const now = Math.floor(h.clock.t / 1000);
    await h.db
      .collection<{ _id: string; failures: number; last_attempt: number; allowed: boolean; expires_at: Date }>("unsaid_attempts")
      .replaceOne({ _id: "alice" }, { failures: 5, last_attempt: now, allowed: true, expires_at: new Date(h.clock.t + 86_400_000) }, { upsert: true });
    const limited = await changeStart(h, cookie, PASSWORD);
    expect(limited.status).toBe(429);

    // The 50th counted start locks first: even the right password no longer opens anything.
    await h.db
      .collection<{ _id: string; failures: number; last_attempt: number; allowed: boolean; expires_at: Date }>("unsaid_attempts")
      .replaceOne({ _id: "alice" }, { failures: 49, last_attempt: now - 1000, allowed: true, expires_at: new Date(h.clock.t + 86_400_000) });
    const s = await changeStart(h, cookie, PASSWORD);
    expect(s.status).toBe(200);
    expect(s.code).toBe("invalid_credentials");
    expect((await record(h, "alice"))["status"]).toBe("locked");
  });

  it("refuses replays, crossed challenges, other users' challenges and records that moved", async () => {
    const { h, cookie } = await signedIn();
    // Replay.
    const a = await changeStart(h, cookie, PASSWORD, NEW_PASSWORD);
    const ok = await h.post("/opaque/password/change", changeBody(a), { cookie });
    expect(ok.status).toBe(200);
    const live = sessionCookieOf(ok) ?? "";
    const replay = await h.post("/opaque/password/change", changeBody(a), { cookie: live });
    expect([replay.status, replay.text]).toEqual([401, UNIFORM_401]);

    // An OPAQUE login challenge at the change, and a change challenge at both finishes.
    await h.db.collection("unsaid_attempts").deleteMany({});
    const pw = normalizePassword(NEW_PASSWORD);
    const login = opaqueLoginStart(pw);
    const ls = await h.post("/opaque/login/start", { username: "alice", request: login.message });
    const lsBody = ls.body as { challenge_id: string; response: string };
    const loginFin = opaqueLoginFinish(login, pw, REALM, "alice", lsBody.response);
    pw.free();
    const b = await changeStart(h, live, NEW_PASSWORD, PASSWORD);
    const crossed = await h.post("/opaque/password/change", { ...changeBody(b), challenge_id: lsBody.challenge_id }, { cookie: live });
    expect([crossed.status, crossed.text]).toEqual([401, UNIFORM_401]);
    const atLogin = await h.post("/opaque/login/finish", { challenge_id: b.challengeId, username: "alice", finalization: loginFin });
    expect([atLogin.status, atLogin.text]).toEqual([401, UNIFORM_401]);
    const c = await changeStart(h, live, NEW_PASSWORD, PASSWORD);
    const atSchnorr = await h.post("/login/finish", {
      challenge_id: c.challengeId,
      username: "alice",
      commitment: Buffer.alloc(32, 1).toString("base64url"),
      response: Buffer.alloc(32, 1).toString("base64url"),
    });
    expect([atSchnorr.status, atSchnorr.text]).toEqual([401, UNIFORM_401]);

    // Another user's session with alice's challenge.
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    const bob = sessionCookieOf(await h.login("bob", PASSWORD)) ?? "";
    const d = await changeStart(h, live, NEW_PASSWORD, PASSWORD);
    const foreign = await h.post("/opaque/password/change", changeBody(d), { cookie: bob });
    expect([foreign.status, foreign.text]).toEqual([401, UNIFORM_401]);

    // A record that changed between start and change.
    const e = await changeStart(h, live, NEW_PASSWORD, PASSWORD);
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $inc: { record_rev: 1 } });
    const moved = await h.post("/opaque/password/change", changeBody(e), { cookie: live });
    expect([moved.status, moved.text]).toEqual([401, UNIFORM_401]);
    expect(sessionCookieOf(moved)).toBeUndefined();

    // Expired. (Every unfinished start above counted, D-063: clear the counter to stay out of backoff.)
    await h.db.collection("unsaid_attempts").deleteMany({});
    const f = await changeStart(h, live, NEW_PASSWORD, PASSWORD);
    expect(f.code).toBeUndefined();
    h.clock.t += 61_000;
    const late = await h.post("/opaque/password/change", changeBody(f), { cookie: live });
    expect([late.status, late.text]).toEqual([401, UNIFORM_401]);
    // The password is still the first change's.
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(true);
  });

  it("a lost compare-and-swap is 409 and keeps the old password", async () => {
    const { h, cookie } = await signedIn();
    const users = h.stores.users;
    users.swapCredentials = async () => false;
    const s = await changeStart(h, cookie, PASSWORD);
    const r = await h.post("/opaque/password/change", changeBody(s), { cookie });
    expect([r.status, r.text]).toEqual([409, '{"error":"conflict"}']);
    expect(await opens(h, "alice", PASSWORD)).toBe(true);
  });

  it("a Schnorr account cannot change through OPAQUE, and password/change/start answers an OPAQUE account's mode", async () => {
    const { h, cookie } = await signedIn();
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    const bob = sessionCookieOf(await h.login("bob", PASSWORD)) ?? "";
    // Bob's record is not OPAQUE: the dummy, so even his right password does not open it.
    const s = await changeStart(h, bob, PASSWORD, NEW_PASSWORD, "bob");
    expect(s.code).toBe("invalid_credentials");
    expect((await record(h, "bob"))["mode"]).toBe("schnorr-v1");
    // Alice's Schnorr change start tells the client to run the OPAQUE change (D-064).
    const r = await h.post("/password/change/start", {}, { cookie });
    expect(r.status).toBe(200);
    expect((r.body as { mode: string }).mode).toBe("opaque-v1");
  });

  it("logs the change with the session's user_id and no OPAQUE message or state", async () => {
    const { h, cookie } = await signedIn();
    const s = await changeStart(h, cookie, PASSWORD);
    const states = (await h.db.collection("unsaid_challenges").find({}).toArray()).map((c) => c["opaque_state"]);
    expect((await h.post("/opaque/password/change", changeBody(s), { cookie })).status).toBe(200);
    const text = JSON.stringify(h.logs);
    for (const st of states) if (typeof st === "string") expect(text).not.toContain(st);
    expect(text).not.toContain(String(s.upload));
    expect(text).not.toContain(String(s.finalization));
    const events = h.logs.map((e) => [e.event, e.result, e.user_id === undefined ? "none" : "id"]);
    expect(events).toContainEqual(["opaque_password_change_start", "ok", "id"]);
    expect(events).toContainEqual(["opaque_password_change", "ok", "id"]);
  });
});

/** Requests a reset for `email` and returns the mailed link's token and username. */
async function resetLink(h: Harness, email: string): Promise<{ token: string; username: string }> {
  expect((await h.post("/password/reset/request", { email })).status).toBe(202);
  const mail = (await h.flushMail()).filter((m): m is Extract<UnsaidMail, { kind: "reset_password" }> => m.kind === "reset_password").at(-1);
  if (mail === undefined) throw new Error("no reset mail");
  const p = new URLSearchParams(mail.link.slice(RESET_URL.length + 1));
  return { token: p.get("t") ?? "", username: p.get("u") ?? "" };
}

describe("OPAQUE password reset (SPEC §9.4, §11, D-064)", () => {
  it("re-runs OPAQUE registration: unlocks, revokes every session, logs nobody in", async () => {
    const { h, cookie } = await signedIn();
    await h.db.collection("unsaid_users").updateOne({ username: "alice" }, { $set: { status: "locked" }, $inc: { record_rev: 1 } });
    const link = await resetLink(h, "alice@example.com");
    expect(link.username).toBe("alice");
    // A stale reset UI cannot convert this account to Schnorr or spend the link.
    const wrongMode = await h.post("/password/reset/complete", {
      token: link.token,
      new: { salt: SALT, kdf: KDF, public_key: key(NEW_PASSWORD, "alice", SALT).publicKey },
    });
    expect(wrongMode.status).toBe(409);
    const up = await resetUpload(h, link.token, link.username, NEW_PASSWORD);
    const r = await h.post("/opaque/password/reset/complete", { token: link.token, upload: up }, { cookie });
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ status: "ok" });
    // No new session; this browser's cookie is cleared, and the session is gone.
    expect(String(r.headers["set-cookie"] ?? "")).toMatch(/Max-Age=0/);
    expect((await h.get("/me", cookie)).status).toBe(401);
    const rec = await record(h, "alice");
    expect([rec["mode"], rec["status"]]).toEqual(["opaque-v1", "active"]);
    expect(await opens(h, "alice", PASSWORD)).toBe(false);
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(true);
    // Single use.
    const again = await h.post("/opaque/password/reset/complete", { token: link.token, upload: up });
    expect([again.status, again.text]).toEqual([401, UNIFORM_401]);
  });

  it("turns a Schnorr account into an OPAQUE one; the old key is gone", async () => {
    const h = await opaqueHarness();
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    const link = await resetLink(h, "bob@example.com");
    const r = await h.post("/opaque/password/reset/complete", {
      token: link.token,
      upload: await resetUpload(h, link.token, "bob", NEW_PASSWORD),
    });
    expect(r.status).toBe(200);
    const rec = await record(h, "bob");
    expect(rec["mode"]).toBe("opaque-v1");
    for (const f of ["salt", "kdf", "public_key"]) expect(rec[f]).toBeUndefined();
    expect((await h.login("bob", PASSWORD)).status).toBe(401);
    expect((await opaqueLogin(h, "bob", NEW_PASSWORD)).status).toBe(200);
  });

  it("checks the upload before the token, and a bad token is the uniform 401", async () => {
    const { h } = await signedIn();
    const link = await resetLink(h, "alice@example.com");
    const bad = await h.post("/opaque/password/reset/complete", { token: link.token, upload: Buffer.alloc(192).toString("base64url") });
    expect(bad.status).toBe(400);
    expect((await h.post("/opaque/password/reset/complete", { token: link.token })).status).toBe(400);
    const up = await resetUpload(h, link.token, "alice", NEW_PASSWORD);
    for (const token of ["short", Buffer.alloc(32, 9).toString("base64url")]) {
      const r = await h.post("/opaque/password/reset/complete", { token, upload: up });
      expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    }
    // The 400 left the token usable.
    expect((await h.post("/opaque/password/reset/complete", { token: link.token, upload: up })).status).toBe(200);
    const events = h.logs.map((e) => [e.event, e.result]);
    expect(events).toContainEqual(["opaque_reset_complete", "ok"]);
    expect(JSON.stringify(h.logs)).not.toContain(link.token);
  });

  it("the new routes exist only with opaqueServerSetup", async () => {
    const h = await harness();
    for (const path of [
      "/opaque/password/change/start",
      "/opaque/password/change",
      "/opaque/password/reset/start",
      "/opaque/password/reset/complete",
    ]) {
      expect((await h.post(path, {})).status).toBe(404);
    }
  });
});

describe("OPAQUE /opaque/password/reset/start (R4 C1, D-066)", () => {
  it("an upload made through /opaque/register/start for a taken name does not open: only reset/start's does", async () => {
    const { h } = await signedIn();
    const link = await resetLink(h, "alice@example.com");
    // The register route answers a taken name from its fake key: that envelope opens nothing.
    const viaRegister = await upload(h, "alice", NEW_PASSWORD);
    expect((await h.post("/opaque/password/reset/complete", { token: link.token, upload: viaRegister })).status).toBe(200);
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(false);
    const link2 = await resetLink(h, "alice@example.com");
    const up = await resetUpload(h, link2.token, "alice", NEW_PASSWORD);
    expect((await h.post("/opaque/password/reset/complete", { token: link2.token, upload: up })).status).toBe(200);
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(true);
  });

  it("does not consume the token, and needs a live one: malformed, unknown, used and expired are the uniform 401", async () => {
    const { h } = await signedIn();
    const request = opaqueRegisterStart(normalizePassword(NEW_PASSWORD)).message;
    const link = await resetLink(h, "alice@example.com");
    // Twice: not consumed.
    for (let i = 0; i < 2; i++) {
      expect((await h.post("/opaque/password/reset/start", { token: link.token, request })).status).toBe(200);
    }
    for (const token of ["short", Buffer.alloc(32, 9).toString("base64url")]) {
      const r = await h.post("/opaque/password/reset/start", { token, request });
      expect([r.status, r.text]).toEqual([401, UNIFORM_401]);
    }
    // Body and request first (400), and no username in the body.
    expect((await h.post("/opaque/password/reset/start", { token: link.token })).status).toBe(400);
    expect((await h.post("/opaque/password/reset/start", { token: link.token, request: "!!" })).status).toBe(400);
    expect((await h.post("/opaque/password/reset/start", { token: link.token, request, username: "bob" })).status).toBe(400);
    expect((await h.post("/opaque/password/reset/start", { token: link.token, request: "AAAA" })).status).toBe(400);
    // Used: the completed reset kills it.
    const up = await resetUpload(h, link.token, "alice", NEW_PASSWORD);
    expect((await h.post("/opaque/password/reset/complete", { token: link.token, upload: up })).status).toBe(200);
    const used = await h.post("/opaque/password/reset/start", { token: link.token, request });
    expect([used.status, used.text]).toEqual([401, UNIFORM_401]);
    // Expired: 15 minutes after the request.
    const late = await resetLink(h, "alice@example.com");
    h.clock.t += 15 * 60 * 1000;
    const expired = await h.post("/opaque/password/reset/start", { token: late.token, request });
    expect([expired.status, expired.text]).toEqual([401, UNIFORM_401]);
  });

  it("evaluates under the token's account, not a name of the caller's choosing", async () => {
    const { h } = await signedIn();
    // bob is another OPAQUE account; alice's token must not give bob's key.
    const bobUp = await upload(h, "bob", PASSWORD);
    expect((await h.post("/opaque/register/finish", { username: "bob", email: "bob@example.com", upload: bobUp })).status).toBe(202);
    await h.activate("bob");
    const link = await resetLink(h, "alice@example.com");
    const up = await resetUpload(h, link.token, "alice", NEW_PASSWORD);
    expect((await h.post("/opaque/password/reset/complete", { token: link.token, upload: up })).status).toBe(200);
    expect(await opens(h, "alice", NEW_PASSWORD)).toBe(true);
    expect(await opens(h, "bob", PASSWORD)).toBe(true);
  });

  it("has its own per-IP bucket and logs neither a user_ref nor a user_id", async () => {
    const { h } = await signedIn({ rateLimit: { ip: { capacity: 2, periodSecs: 60 } } });
    const request = opaqueRegisterStart(normalizePassword(NEW_PASSWORD)).message;
    const token = Buffer.alloc(32, 9).toString("base64url");
    const codes: number[] = [];
    for (let i = 0; i < 3; i++) codes.push((await h.post("/opaque/password/reset/start", { token, request })).status);
    expect(codes).toEqual([401, 401, 429]);
    const ev = h.logs.filter((e) => e.event === "opaque_reset_start");
    expect(ev.map((e) => e.result)).toEqual(["invalid_credentials", "invalid_credentials", "rate_limited"]);
    for (const e of ev) {
      expect(e.user_ref).toBeUndefined();
      expect(e.user_id).toBeUndefined();
    }
    expect(JSON.stringify(h.logs)).not.toContain(request);
  });
});
