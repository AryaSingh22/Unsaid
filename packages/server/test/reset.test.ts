// Password reset on the deployed path (SPEC §9.4, S15, D-052): `password/reset/request` and
// `password/reset/complete` with MongoDB stores, real keys and sessions.

import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { unsaidRouter, type UnsaidMail, type UserStore } from "../src/index.js";
import {
  KDF,
  ORIGIN,
  PASSWORD,
  REALM,
  RESET_URL,
  SECRET,
  VERIFY_URL,
  WRONG,
  harness,
  key,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const NEW_PASSWORD = "a brand new passphrase";
const NEW_SALT = "AwMDAwMDAwMDAwMDAwMDAw";
const FIFTEEN_MIN_MS = 15 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

function newRecord(password = NEW_PASSWORD, salt = NEW_SALT): { salt: string; kdf: typeof KDF; public_key: string } {
  return { salt, kdf: KDF, public_key: key(password, "alice", salt).publicKey };
}

/** The reset mails sent so far. */
async function resetMails(h: Harness): Promise<Extract<UnsaidMail, { kind: "reset_password" }>[]> {
  return (await h.flushMail()).filter((m) => m.kind === "reset_password");
}

/** Token and username from a reset link (`RESET_URL#t=<token>&u=<username>`). */
function parseLink(link: string): { token: string; username: string } {
  expect(link.startsWith(`${RESET_URL}#`)).toBe(true);
  const p = new URLSearchParams(link.slice(RESET_URL.length + 1));
  return { token: p.get("t") ?? "", username: p.get("u") ?? "" };
}

/** Requests a reset for `email` and returns the newest mailed token. */
async function tokenFor(h: Harness, email = "alice@example.com"): Promise<string> {
  expect((await h.post("/password/reset/request", { email })).status).toBe(202);
  const m = (await resetMails(h)).at(-1);
  if (m === undefined) throw new Error("no reset mail");
  return parseLink(m.link).token;
}

async function userRow(h: Harness): Promise<Record<string, unknown>> {
  const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
  if (rec === null) throw new Error("no record");
  return rec;
}

async function activeAlice(): Promise<Harness> {
  const h = await harness();
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  return h;
}

describe("password reset (SPEC §9.4)", () => {
  it("replaces the record, revokes every session, creates none; only the new password logs in", async () => {
    const h = await activeAlice();
    const a = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const b = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    expect((await h.get("/me", a)).status).toBe(200);
    expect((await h.get("/me", b)).status).toBe(200);
    // A failed login leaves a counter; the reset clears it (SPEC §10.4).
    expect((await h.login("alice", WRONG)).status).toBe(401);
    expect(await h.db.collection("unsaid_attempts").countDocuments({ _id: "alice" as never })).toBe(1);
    const before = await userRow(h);

    // The address is normalized like at registration.
    const r = await h.post("/password/reset/request", { email: "  Alice@Example.COM " });
    expect(r.status).toBe(202);
    expect(r.text).toBe('{"status":"check_email"}');
    const [mail] = await resetMails(h);
    expect(mail).toMatchObject({ kind: "reset_password", to: "alice@example.com", username: "alice" });
    const link = parseLink(mail?.link ?? "");
    expect(link.username).toBe("alice");
    expect(link.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // The stored form is the hash, never the token.
    const entry = await h.db.collection("unsaid_resets").findOne({});
    expect(JSON.stringify(entry)).not.toContain(link.token);

    const done = await h.post("/password/reset/complete", { token: link.token, new: newRecord() });
    expect(done.status).toBe(200);
    expect(done.text).toBe('{"status":"ok"}');
    expect(sessionCookieOf(done)).toBeUndefined();

    const after = await userRow(h);
    expect(after).toMatchObject({ salt: NEW_SALT, public_key: newRecord().public_key, status: "active", mode: "schnorr-v1" });
    expect(after["record_rev"]).toBe((before["record_rev"] as number) + 1);
    expect([after["user_id"], after["email"], after["created_at"]]).toEqual([
      before["user_id"],
      before["email"],
      before["created_at"],
    ]);
    expect(await h.db.collection("unsaid_attempts").countDocuments({ _id: "alice" as never })).toBe(0);
    // Every session ended (OQ-22: and no new one).
    expect((await h.get("/me", a)).status).toBe(401);
    expect((await h.get("/me", b)).status).toBe(401);
    expect(await h.db.collection("unsaid_sessions").countDocuments({})).toBe(0);

    expect((await h.login("alice", PASSWORD)).status).toBe(401);
    expect((await h.login("alice", NEW_PASSWORD)).status).toBe(200);
  });

  it("a reused token is the uniform 401 and changes nothing", async () => {
    const h = await activeAlice();
    const token = await tokenFor(h);
    expect((await h.post("/password/reset/complete", { token, new: newRecord() })).status).toBe(200);
    const after = await userRow(h);
    const again = await h.post("/password/reset/complete", { token, new: newRecord(PASSWORD, "BAQEBAQEBAQEBAQEBAQEBA") });
    expect(again.status).toBe(401);
    expect(again.text).toBe(UNIFORM_401);
    expect(await userRow(h)).toEqual(after);
  });

  it("an expired token is the uniform 401 and changes nothing", async () => {
    const h = await activeAlice();
    const before = await userRow(h);
    const token = await tokenFor(h);
    h.clock.t += FIFTEEN_MIN_MS;
    const r = await h.post("/password/reset/complete", { token, new: newRecord() });
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(await userRow(h)).toEqual(before);
    // One second before the deadline it still works.
    const fresh = await tokenFor(h);
    h.clock.t += FIFTEEN_MIN_MS - 1000;
    expect((await h.post("/password/reset/complete", { token: fresh, new: newRecord() })).status).toBe(200);
  });

  it("an unknown email gets the same response, headers and log line, and no mail", async () => {
    const h = await activeAlice();
    const known = await h.post("/password/reset/request", { email: "alice@example.com" });
    const unknown = await h.post("/password/reset/request", { email: "carol@example.com" });
    expect(unknown.status).toBe(known.status);
    expect(unknown.text).toBe(known.text);
    const headers = (r: request.Response) => {
      const { date: _date, ...rest } = r.headers as Record<string, string>;
      return rest;
    };
    expect(headers(unknown)).toEqual(headers(known));
    const mails = await h.flushMail();
    expect(mails.filter((m) => m.kind === "reset_password").map((m) => m.to)).toEqual(["alice@example.com"]);
    const [lk, lu] = h.logs.filter((e) => e.event === "reset_request");
    expect(Object.keys(lu ?? {}).sort()).toEqual(Object.keys(lk ?? {}).sort());
    expect(lu).toMatchObject({ result: "check_email" });
    expect(lu?.user_ref).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(lu?.user_ref).not.toBe(lk?.user_ref);
    expect(lu?.user_id).toBeUndefined();
    // Both paths wrote the address's entry (equal work, SPEC §10.3).
    expect(await h.db.collection("unsaid_resets").countDocuments({})).toBe(2);
    // A malformed address is a 400 (it depends only on the request).
    expect((await h.post("/password/reset/request", { email: "nope" })).status).toBe(400);
    expect((await h.post("/password/reset/request", { email: "a@b", x: 1 })).status).toBe(400);
  });

  it("an invalid new record is 400 and does not consume the token; a malformed token is 401", async () => {
    const h = await activeAlice();
    const token = await tokenFor(h);
    const low = { ...newRecord(), kdf: { ...KDF, m_kib: 1024 } };
    expect((await h.post("/password/reset/complete", { token, new: low })).status).toBe(400);
    // `new` comes first: a bad `new` with a bad token is still 400.
    expect((await h.post("/password/reset/complete", { token: "x", new: low })).status).toBe(400);
    const bad = await h.post("/password/reset/complete", { token: "x", new: newRecord() });
    expect(bad.status).toBe(401);
    expect(bad.text).toBe(UNIFORM_401);
    expect((await h.post("/password/reset/complete", { token, new: newRecord() })).status).toBe(200);
  });

  it("unlocks a locked account and activates a pending one, dropping its verification and legacy data", async () => {
    const h = await activeAlice();
    await h.stores.users.lock("alice", "2027-01-15T08:00:00Z");
    expect((await userRow(h))["status"]).toBe("locked");
    expect((await h.post("/password/reset/complete", { token: await tokenFor(h), new: newRecord() })).status).toBe(200);
    expect((await userRow(h))["status"]).toBe("active");
    expect((await h.login("alice", NEW_PASSWORD)).status).toBe(200);

    const p = await harness();
    expect((await p.register("alice")).status).toBe(202);
    const verifyToken = await p.tokenFor("alice");
    await p.db.collection("unsaid_users").updateOne({ username: "alice" }, { $set: { legacy_hash: "$2b$12$x", bcrypt: { cost: 12 } } });
    expect((await p.post("/password/reset/complete", { token: await tokenFor(p), new: newRecord() })).status).toBe(200);
    const row = await p.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(row?.["status"]).toBe("active");
    for (const f of ["verify_token_hash", "pending_expires_at", "legacy_hash", "bcrypt"]) {
      expect(row, f).not.toHaveProperty(f);
    }
    // The verification link is dead (SPEC §9.1 step 7).
    expect((await p.post("/verify", { token: verifyToken })).status).toBe(401);
    expect((await p.login("alice", NEW_PASSWORD)).status).toBe(200);
  });

  it("caps reset mails at 3 per address per hour; one use ends every link of the address", async () => {
    const h = await activeAlice();
    const tokens = [await tokenFor(h), await tokenFor(h), await tokenFor(h)];
    for (let i = 0; i < 3; i++) {
      const r = await h.post("/password/reset/request", { email: "alice@example.com" });
      expect(r.status).toBe(202);
      expect(r.text).toBe('{"status":"check_email"}');
    }
    expect(await resetMails(h)).toHaveLength(3);

    expect((await h.post("/password/reset/complete", { token: tokens[1], new: newRecord() })).status).toBe(200);
    for (const token of [tokens[0], tokens[2]]) {
      expect((await h.post("/password/reset/complete", { token, new: newRecord() })).status).toBe(401);
    }
    // Still capped until the hour is over.
    h.clock.t += HOUR_MS - 1000;
    await h.post("/password/reset/request", { email: "alice@example.com" });
    expect(await resetMails(h)).toHaveLength(3);
    h.clock.t += 1000;
    await h.post("/password/reset/request", { email: "alice@example.com" });
    expect(await resetMails(h)).toHaveLength(4);
  });

  it("concurrent completes with one token: exactly one succeeds", async () => {
    const h = await activeAlice();
    const token = await tokenFor(h);
    const rs = await Promise.all(Array.from({ length: 4 }, () => h.post("/password/reset/complete", { token, new: newRecord() })));
    expect(rs.map((r) => r.status).sort()).toEqual([200, 401, 401, 401]);
    expect((await userRow(h))["record_rev"]).toBe(2);
  });

  it("a lost compare-and-swap is 409 and the token stays consumed", async () => {
    const h = await activeAlice();
    const token = await tokenFor(h);
    // A store that locks the account (record_rev + 1) between the read and the swap.
    const users: UserStore = Object.create(h.stores.users) as UserStore;
    users.resetCredentials = async (userId, rev, next, now) => {
      await h.stores.users.lock("alice", now);
      return h.stores.users.resetCredentials(userId, rev, next, now);
    };
    const app = express();
    app.use(
      "/unsaid",
      unsaidRouter({
        realm: REALM,
        expectedOrigin: ORIGIN,
        serverSecret: SECRET,
        stores: { ...h.stores, users },
        mail: { verifyUrl: VERIFY_URL, resetUrl: RESET_URL, send: async () => undefined },
        log: () => undefined,
      }),
    );
    const complete = () =>
      request(app)
        .post("/unsaid/password/reset/complete")
        .set("Origin", ORIGIN)
        .set("Content-Type", "application/json")
        .send(JSON.stringify({ token, new: newRecord() }));
    const r = await complete();
    expect(r.status).toBe(409);
    expect(r.text).toBe('{"error":"conflict"}');
    expect((await userRow(h))["status"]).toBe("locked");
    expect((await complete()).status).toBe(401);
  });

  it("clears this browser's cookie, has its own IP bucket, and never logs the token", async () => {
    const h = await harness({ rateLimit: { ip: { capacity: 2, periodSecs: 60 } } });
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const token = await tokenFor(h);
    const done = await h.post("/password/reset/complete", { token, new: newRecord() }, { cookie });
    expect(done.status).toBe(200);
    expect(String(done.headers["set-cookie"])).toMatch(/__Host-unsaid_session=;.*Max-Age=0/);
    // The reset/request bucket holds 2: one used above, one left, then 429.
    expect((await h.post("/password/reset/request", { email: "x@example.com" })).status).toBe(202);
    const limited = await h.post("/password/reset/request", { email: "y@example.com" });
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toMatch(/^\d+$/);

    const logged = JSON.stringify(h.logs);
    expect(logged).not.toContain(token);
    const complete = h.logs.filter((e) => e.event === "reset_complete");
    expect(complete.map((e) => e.result)).toEqual(["ok"]);
    expect(complete[0]?.user_id).toBeUndefined();
    expect(complete[0]?.user_ref).toBeUndefined();
  });
});
