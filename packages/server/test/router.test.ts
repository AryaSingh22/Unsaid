import { createHash } from "node:crypto";

import express from "express";
import { ReadConcern, type Collection, type CollectionOptions } from "mongodb";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { mongoStores, requireSession } from "../src/index.js";
import {
  KDF,
  ORIGIN,
  PASSWORD,
  SALT,
  SECRET,
  RESET_URL,
  VERIFY_URL,
  WRONG,
  finishBody,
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

async function activeAlice(): Promise<Harness> {
  const h = await harness();
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  return h;
}

describe("register", () => {
  it("answers 202 check_email and stores a pending record", async () => {
    const h = await harness();
    const r = await h.register("alice");
    expect(r.status).toBe(202);
    expect(r.text).toBe('{"status":"check_email"}');
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(rec).toMatchObject({
      record_version: 1,
      mode: "schnorr-v1",
      username: "alice",
      email: "alice@example.com",
      salt: SALT,
      kdf: KDF,
      status: "pending_verification",
      record_rev: 0,
      created_at: "2027-01-15T08:00:00Z",
    });
    expect(rec?.["user_id"]).toMatch(/^[A-Za-z0-9_-]{22}$/);
    // The verification state rides on the row: the token's hash and the 24 h TTL deadline.
    expect(rec?.["verify_token_hash"]).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(rec?.["pending_expires_at"]).toEqual(new Date("2027-01-16T08:00:00Z"));
    // Reads never return the hidden fields.
    const read = await h.stores.users.findByUsername("alice");
    for (const k of ["verify_token_hash", "pending_expires_at", "last_register_attempt", "_id"]) {
      expect(read).not.toHaveProperty(k);
    }
    // One verification mail to the registrant, sent after the response; only the hash is stored.
    const mails = await h.flushMail();
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ kind: "verify_email", to: "alice@example.com", username: "alice", expiresAt: "2027-01-16T08:00:00Z" });
    const token = await h.tokenFor("alice");
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const hash = createHash("sha256").update(Buffer.from(token, "base64url")).digest("base64url");
    expect(rec?.["verify_token_hash"]).toBe(hash);
    expect(JSON.stringify(rec)).not.toContain(token);
    expect(JSON.stringify(h.logs)).not.toContain(token);
  });

  it("is byte-identical for free and taken usernames and emails (SPEC §10.3)", async () => {
    const h = await harness();
    // An existing, verified account: alice / alice@example.com.
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");
    await h.flushMail();
    h.mails.length = 0;
    h.logs.length = 0;
    const strip = (r: request.Response) => {
      const { date: _date, ...rest } = r.headers as Record<string, string>;
      return rest;
    };
    const cases = [
      { name: "free username, free email", username: "bob", email: "bob@example.com", mail: "verify_email" },
      { name: "taken username, taken email", username: "alice", email: "alice@example.com", mail: "account_exists" },
      { name: "free username, taken email", username: "carol", email: "alice@example.com", mail: "account_exists" },
      { name: "taken username, free email", username: "alice", email: "dave@example.com", mail: "username_taken" },
    ];
    const responses = [];
    for (const c of cases) {
      responses.push(await h.register(c.username, WRONG, SALT, c.email));
    }
    const [first] = responses;
    for (const [i, r] of responses.entries()) {
      const what = cases[i]?.name;
      expect(r.status, what).toBe(202);
      expect(r.text, what).toBe('{"status":"check_email"}');
      expect(r.text, what).toBe(first?.text);
      expect(strip(r), what).toEqual(strip(first as request.Response));
    }
    // Every case logged the same line, apart from the username reference.
    expect(h.logs.map((e) => [e.event, e.result, e.reason])).toEqual(cases.map(() => ["register", "check_email", undefined]));
    // Exactly one mail each, always to the address in the request.
    const mails = await h.flushMail();
    expect(mails.map((m) => [m.kind, m.to])).toEqual(cases.map((c) => [c.mail, c.email]));
    // The taken paths changed nothing but the write every path makes (R2 I1).
    const users = h.db.collection("unsaid_users");
    const alice = await users.findOne({ username: "alice" });
    expect(alice).toMatchObject({ status: "active", email: "alice@example.com", public_key: key(PASSWORD, "alice", SALT).publicKey });
    expect(await users.countDocuments({ username: "carol" })).toBe(0);
    expect(await users.countDocuments()).toBe(2);
    expect(alice?.["last_register_attempt"]).toBe("2027-01-15T08:00:00Z");
    h.clock.t += 5_000;
    await h.register("alice", WRONG, SALT, "dave@example.com");
    expect((await users.findOne({ username: "alice" }))?.["last_register_attempt"]).toBe("2027-01-15T08:00:05Z");
  });

  it("a new registration for a pending address replaces it; a pending name with another address stays held", async () => {
    const h = await harness();
    const users = h.db.collection("unsaid_users");
    await h.register("bob");
    const firstToken = await h.tokenFor("bob");
    // Same name and address, new key: replaced; the old link dies.
    await h.register("bob", WRONG);
    const secondToken = await h.tokenFor("bob");
    expect(secondToken).not.toBe(firstToken);
    expect((await users.findOne({ username: "bob" }))?.["public_key"]).toBe(key(WRONG, "bob", SALT).publicKey);
    expect((await h.post("/verify", { token: firstToken })).status).toBe(401);
    // Someone else's address cannot take the pending name.
    await h.register("bob", PASSWORD, SALT, "mallory@example.com");
    const mails = await h.flushMail();
    expect(mails.at(-1)).toEqual({ kind: "username_taken", to: "mallory@example.com", username: "bob" });
    // Same address, another name: replaced again, and "bob" is free.
    await h.register("bobby", PASSWORD, SALT, "bob@example.com");
    expect(await users.countDocuments({ username: "bob" })).toBe(0);
    expect((await h.post("/verify", { token: secondToken })).status).toBe(401);
    await h.activate("bobby");
    expect((await users.findOne({ username: "bobby" }))?.["status"]).toBe("active");
  });

  it("a pending record dies after 24 h, before the TTL monitor runs", async () => {
    const h = await harness();
    const users = h.db.collection("unsaid_users");
    await h.register("bob");
    const token = await h.tokenFor("bob");
    h.clock.t += 24 * 3_600_000 - 1_000;
    // Still held one second before the deadline.
    await h.register("bob", PASSWORD, SALT, "mallory@example.com");
    expect((await h.flushMail()).at(-1)?.kind).toBe("username_taken");
    h.clock.t += 1_000;
    expect((await h.post("/verify", { token })).status).toBe(401);
    // At the deadline the name and the address are free for anyone.
    await h.register("bob", PASSWORD, SALT, "mallory@example.com");
    expect((await h.flushMail()).at(-1)?.kind).toBe("verify_email");
    await h.register("robert", PASSWORD, SALT, "bob@example.com");
    expect((await h.flushMail()).at(-1)).toMatchObject({ kind: "verify_email", to: "bob@example.com" });
    expect(await users.countDocuments()).toBe(2);
  });

  it("rejects invalid requests with 400 and stores nothing", async () => {
    const h = await harness();
    const k = key(PASSWORD, "alice", SALT);
    const good = { username: "alice", email: "a@example.com", salt: SALT, kdf: KDF, public_key: k.publicKey };
    for (const bad of [
      { ...good, extra: 1 },
      { ...good, email: "no-at-sign" },
      { ...good, kdf: { ...KDF, m_kib: 1024 } },
      { ...good, username: "" },
      { ...good, policy_proof: "A" },
      { ...good, policy_proof: null },
      "{not json",
    ]) {
      const r = await h.post("/register", bad);
      expect(r.status, JSON.stringify(bad)).toBe(400);
      expect(r.text).toBe('{"error":"invalid_request"}');
    }
    expect(await h.db.collection("unsaid_users").countDocuments()).toBe(0);
  });
});

describe("verify (SPEC §9.1)", () => {
  it("activates the record once: 200 ok, no session, record_rev + 1, state dropped", async () => {
    const h = await harness();
    await h.register("alice");
    const token = await h.tokenFor("alice");
    // The pending record cannot log in.
    expect((await h.login("alice", PASSWORD)).text).toBe(UNIFORM_401);
    const r = await h.post("/verify", { token });
    expect(r.status).toBe(200);
    expect(r.text).toBe('{"status":"ok"}');
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(await h.db.collection("unsaid_sessions").countDocuments()).toBe(0);
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(rec).toMatchObject({ status: "active", record_rev: 1, updated_at: "2027-01-15T08:00:00Z" });
    expect(rec).not.toHaveProperty("verify_token_hash");
    expect(rec).not.toHaveProperty("pending_expires_at");
    // Single use.
    const again = await h.post("/verify", { token });
    expect(again.status).toBe(401);
    expect(again.text).toBe(UNIFORM_401);
    // Now it logs in, and it never expires.
    expect((await h.login("alice", PASSWORD)).status).toBe(200);
    expect(h.logs.filter((e) => e.event === "verify").map((e) => [e.result, e.user_id])).toEqual([
      ["ok", undefined],
      ["invalid_credentials", undefined],
    ]);
    expect(JSON.stringify(h.logs)).not.toContain(token);
  });

  it("a malformed token is the uniform 401, a malformed body is 400, and the guard applies", async () => {
    const h = await harness();
    await h.register("alice");
    const token = await h.tokenFor("alice");
    for (const bad of ["", "short", `${token}=`, token.slice(0, 42), "A".repeat(43), `${token.slice(0, 42)}+`]) {
      const r = await h.post("/verify", { token: bad });
      expect(r.status, bad).toBe(401);
      expect(r.text).toBe(UNIFORM_401);
    }
    for (const bad of [{}, { token: 1 }, { token, extra: 1 }, [token], "{bad"]) {
      const r = await h.post("/verify", bad);
      expect(r.status, JSON.stringify(bad)).toBe(400);
      expect(r.text).toBe('{"error":"invalid_request"}');
    }
    const foreign = await request(h.app)
      .post("/unsaid/verify")
      .set("Origin", "https://evil.example")
      .set("Content-Type", "application/json")
      .send(JSON.stringify({ token }));
    expect(foreign.status).toBe(403);
    // A GET never changes state (mail scanners prefetch links).
    expect((await request(h.app).get(`/unsaid/verify?t=${token}`)).status).toBe(404);
    // Nothing above used the token up.
    expect((await h.post("/verify", { token })).status).toBe(200);
  });

  it("bounds a stuck mail send and continues draining the queue", async () => {
    let aborted = false;
    const delivered: string[] = [];
    const h = await harness({
      mail: {
        verifyUrl: VERIFY_URL, resetUrl: RESET_URL, timeoutMs: 20,
        send: async (mail, signal) => {
          if (mail.to === "alice@example.com") {
            signal.addEventListener("abort", () => { aborted = true; });
            return new Promise<void>(() => {});
          }
          delivered.push(mail.to);
        },
      },
    });
    await h.register("alice");
    await h.register("bob");
    await h.unsaid.mailIdle();
    expect(aborted).toBe(true);
    expect(delivered).toEqual(["bob@example.com"]);
    expect(h.logs.some((e) => e.reason === "mail send timed out")).toBe(true);
  });

  it("delivers mail after the response; a failing mailer is logged without data", async () => {
    const sent: string[] = [];
    const h = await harness({
      mail: {
        verifyUrl: VERIFY_URL,
        resetUrl: RESET_URL,
        send: async (m) => {
          sent.push(m.to);
          throw new Error(`smtp refused ${m.to}`);
        },
      },
    });
    const r = await h.register("alice");
    expect(r.status).toBe(202);
    await h.unsaid.mailIdle();
    expect(sent).toEqual(["alice@example.com"]);
    const failures = h.logs.filter((e) => e.event === "mail");
    expect(failures).toEqual([{ event: "mail", result: "internal_error", at: "2027-01-15T08:00:00Z", ip: "unknown", reason: "mail send failed" }]);
    expect(JSON.stringify(h.logs)).not.toContain("alice@example.com");
  });
});

describe("login", () => {
  it("succeeds with the right password, sets a __Host- session cookie, and /me works", async () => {
    const h = await activeAlice();
    const r = await h.login("alice", PASSWORD);
    expect(r.status).toBe(200);
    expect(r.text).toBe('{"status":"ok"}');
    const set = (r.headers["set-cookie"] as unknown as string[])[0] ?? "";
    expect(set).toMatch(
      /^__Host-unsaid_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=86400; HttpOnly; Secure; SameSite=Lax$/,
    );
    expect(set).not.toMatch(/Domain/i);
    const cookie = sessionCookieOf(r) ?? "";
    const me = await h.get("/me", cookie);
    expect(me.status).toBe(200);
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(me.body).toEqual({ userId: rec?.["user_id"] });
  });

  it("login/start answers the record's parameters with exactly the SPEC §8.4 fields", async () => {
    const h = await activeAlice();
    const s = await h.start("alice");
    expect(Object.keys(s).sort()).toEqual(["challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);
    expect(s.salt).toBe(SALT);
    expect(s.kdf).toEqual(KDF);
    expect(s.mode).toBe("schnorr-v1");
    expect(s.challenge_id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(s.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(s.expires_at).toBe("2027-01-15T08:01:00Z");
  });

  it("a replayed finish is the uniform 401, and concurrent finishes let exactly one through", async () => {
    const h = await activeAlice();
    const s = await h.start("alice");
    const body = finishBody(key(PASSWORD, "alice", SALT), "alice", s);
    expect((await h.post("/login/finish", body)).status).toBe(200);
    const replay = await h.post("/login/finish", body);
    expect(replay.status).toBe(401);
    expect(replay.text).toBe(UNIFORM_401);
    expect(sessionCookieOf(replay)).toBeUndefined();

    const s2 = await h.start("alice");
    const body2 = finishBody(key(PASSWORD, "alice", SALT), "alice", s2);
    const results = await Promise.all(Array.from({ length: 8 }, () => h.post("/login/finish", body2)));
    expect(results.map((r) => r.status).sort()).toEqual([200, 401, 401, 401, 401, 401, 401, 401]);
  });

  it("an unknown user gets a stable fake template and the same 401 as a wrong password", async () => {
    const h = await activeAlice();
    const a = await h.start("mallory");
    const b = await h.start("mallory");
    expect(Object.keys(a).sort()).toEqual(["challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);
    expect(a.salt).toBe(b.salt);
    expect(a.salt).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(a.kdf).toEqual(KDF);
    expect(a.mode).toBe("schnorr-v1");
    expect(a.challenge_id).not.toBe(b.challenge_id);

    const unknown = await h.post("/login/finish", finishBody(key(PASSWORD, "mallory", a.salt), "mallory", a));
    const wrong = await h.login("alice", WRONG);
    for (const r of [unknown, wrong]) {
      expect(r.status).toBe(401);
      expect(r.text).toBe(UNIFORM_401);
      expect(sessionCookieOf(r)).toBeUndefined();
    }
  });

  it("a pending (unverified) record cannot log in", async () => {
    const h = await harness();
    await h.register("alice");
    const r = await h.login("alice", PASSWORD);
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
  });

  it("an expired challenge is the uniform 401 and is consumed", async () => {
    const h = await activeAlice();
    const s = await h.start("alice");
    h.clock.t += 60_000;
    const body = finishBody(key(PASSWORD, "alice", SALT), "alice", s);
    expect((await h.post("/login/finish", body)).text).toBe(UNIFORM_401);
    expect(await h.db.collection("unsaid_challenges").countDocuments()).toBe(0);
  });

  it("malformed proof fields are 401, a malformed body is 400", async () => {
    const h = await activeAlice();
    const s = await h.start("alice");
    const body = finishBody(key(PASSWORD, "alice", SALT), "alice", s);
    expect((await h.post("/login/finish", { ...body, challenge_id: "x" })).status).toBe(401);
    expect((await h.post("/login/finish", { ...body, extra: 1 })).status).toBe(400);
    expect((await h.post("/login/finish", { ...body, username: "" })).status).toBe(400);
    // Another user's challenge.
    const m = await h.start("mallory");
    const stolen = await h.post("/login/finish", { ...finishBody(key(PASSWORD, "alice", SALT), "alice", m) });
    expect(stolen.status).toBe(401);
  });

  it("onPrimaryAuthSuccess can require a second factor: 200, no cookie, no session", async () => {
    const seen: unknown[] = [];
    const h = await harness({
      onPrimaryAuthSuccess: async (user) => {
        seen.push(user);
        return "require_second_factor";
      },
    });
    await h.register("alice");
    await h.activate("alice");
    const r = await h.login("alice", PASSWORD);
    expect(r.status).toBe(200);
    expect(r.text).toBe('{"status":"second_factor_required"}');
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(await h.db.collection("unsaid_sessions").countDocuments()).toBe(0);
    expect(seen).toEqual([{ userId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/), username: "alice" }]);
  });
});

describe("CSRF and request shape (SPEC §10.5, §8.5)", () => {
  it("needs an allowed Origin and exactly application/json", async () => {
    const h = await harness();
    const app = h.app;
    const body = JSON.stringify({ username: "alice" });
    const noOrigin = await request(app).post("/unsaid/login/start").set("Content-Type", "application/json").send(body);
    expect(noOrigin.status).toBe(403);
    expect(noOrigin.text).toBe('{"error":"forbidden_origin"}');
    const foreign = await request(app)
      .post("/unsaid/login/start")
      .set("Origin", "https://evil.example")
      .set("Content-Type", "application/json")
      .send(body);
    expect(foreign.status).toBe(403);
    for (const type of ["text/plain", "application/x-www-form-urlencoded", "application/json; charset=utf-8"]) {
      const r = await request(app).post("/unsaid/login/start").set("Origin", ORIGIN).set("Content-Type", type).send(body);
      expect(r.status, type).toBe(400);
      expect(r.text).toBe('{"error":"invalid_request"}');
    }
    // No challenge was issued for any of them.
    expect(await h.db.collection("unsaid_challenges").countDocuments()).toBe(0);
  });

  it("refuses bodies over 64 KiB and compressed bodies", async () => {
    const h = await harness();
    const big = JSON.stringify({ username: "a".repeat(64 * 1024) });
    expect((await h.post("/login/start", big)).status).toBe(400);
    const gz = await request(h.app)
      .post("/unsaid/login/start")
      .set("Origin", ORIGIN)
      .set("Content-Type", "application/json")
      .set("Content-Encoding", "gzip")
      .send(JSON.stringify({ username: "alice" }));
    expect(gz.status).toBe(400);
  });

  it("answers with Cache-Control: no-store and no CORS grant", async () => {
    const h = await harness();
    const r = await h.post("/login/start", { username: "alice" });
    expect(r.headers["cache-control"]).toBe("no-store");
    expect(r.headers["access-control-allow-origin"]).toBeUndefined();
  });
});

describe("rate limiting (SPEC §10.4)", () => {
  it("per-IP bucket on login/start: 429 + Retry-After, other IPs and endpoints unaffected", async () => {
    const h = await harness({ rateLimit: { ip: { capacity: 3, periodSecs: 60 } } });
    for (let i = 0; i < 3; i++) expect((await h.post("/login/start", { username: "alice" })).status).toBe(200);
    const limited = await h.post("/login/start", { username: "alice" });
    expect(limited.status).toBe(429);
    expect(limited.text).toBe('{"error":"rate_limited"}');
    expect(limited.headers["retry-after"]).toBe("20");
    // An unknown name and a malformed body get the same 429 (the bucket comes first).
    expect((await h.post("/login/start", { username: "nobody" })).status).toBe(429);
    expect((await h.post("/login/start", "{bad")).status).toBe(429);
    // IPv6 clients in the same /64 share a bucket; another IP and another endpoint do not.
    expect((await h.post("/login/start", { username: "alice" }, { ip: "198.51.100.1" })).status).toBe(200);
    expect((await h.register("alice")).status).toBe(202);
    for (let i = 0; i < 3; i++) {
      const ip = `2001:db8:1:2::${i + 1}`;
      expect((await h.post("/login/start", { username: "alice" }, { ip })).status).toBe(200);
    }
    expect((await h.post("/login/start", { username: "alice" }, { ip: "2001:db8:1:2:ffff::9" })).status).toBe(429);
    // The bucket refills: one token every 20 s.
    h.clock.t += 20_000;
    expect((await h.post("/login/start", { username: "alice" })).status).toBe(200);
  });

  it("account backoff after 5 failures; refused attempts do not count; success clears", async () => {
    const h = await activeAlice();
    for (let i = 0; i < 5; i++) expect((await h.login("alice", WRONG)).status).toBe(401);
    const limited = await h.login("alice", PASSWORD);
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    const attempts = h.db.collection("unsaid_attempts");
    expect((await attempts.findOne({ _id: "alice" as never }))?.["failures"]).toBe(5);
    h.clock.t += 1_000;
    expect((await h.login("alice", PASSWORD)).status).toBe(200);
    expect(await attempts.countDocuments({ _id: "alice" as never })).toBe(0);
  });

  it("parallel finishes cannot bypass backoff", async () => {
    const h = await activeAlice();
    const starts = [];
    for (let i = 0; i < 12; i++) starts.push(await h.start("alice"));
    const wrong = key(WRONG, "alice", SALT);
    const results = await Promise.all(starts.map((s) => h.post("/login/finish", finishBody(wrong, "alice", s))));
    const statuses = results.map((r) => r.status);
    expect(statuses.filter((s) => s === 401)).toHaveLength(5);
    expect(statuses.filter((s) => s === 429)).toHaveLength(7);
  });

  it("locks an active record at 50 counted failures; a correct proof then fails", async () => {
    const h = await activeAlice();
    for (let i = 0; i < 50; i++) {
      h.clock.t += 900_000;
      expect((await h.login("alice", WRONG)).status).toBe(401);
    }
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    // Verification made it 1; the lock makes it 2.
    expect(rec).toMatchObject({ status: "locked", record_rev: 2 });
    h.clock.t += 900_000;
    expect((await h.login("alice", PASSWORD)).text).toBe(UNIFORM_401);
    // An unknown name walks the same path without error.
    for (let i = 0; i < 50; i++) {
      h.clock.t += 900_000;
      const s = await h.start("mallory");
      const r = await h.post("/login/finish", finishBody(key(PASSWORD, "mallory", s.salt), "mallory", s));
      expect(r.status).toBe(401);
    }
  }, 120_000);

  it("registering a new record clears its counter; a taken name resets nothing", async () => {
    const h = await harness();
    for (let i = 0; i < 5; i++) {
      const s = await h.start("bob");
      await h.post("/login/finish", finishBody(key(PASSWORD, "bob", s.salt), "bob", s));
    }
    const attempts = h.db.collection("unsaid_attempts");
    expect((await attempts.findOne({ _id: "bob" as never }))?.["failures"]).toBe(5);
    await h.register("bob");
    expect(await attempts.countDocuments({ _id: "bob" as never })).toBe(0);
    await h.activate("bob");
    for (let i = 0; i < 3; i++) await h.login("bob", WRONG);
    await h.register("bob", WRONG);
    expect((await attempts.findOne({ _id: "bob" as never }))?.["failures"]).toBe(3);
  });
});

describe("sessions (SPEC §10.5)", () => {
  it("stores only SHA-256 of the token", async () => {
    const h = await activeAlice();
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const token = cookie.split("=")[1] ?? "";
    const rows = await h.db.collection("unsaid_sessions").find().toArray();
    expect(rows).toHaveLength(1);
    const expected = createHash("sha256").update(Buffer.from(token, "base64url")).digest("base64url");
    expect(rows[0]?._id).toBe(expected);
    expect(JSON.stringify(rows)).not.toContain(token);
  });

  it("idle timeout 2 h, sliding; absolute lifetime 24 h", async () => {
    const h = await activeAlice();
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    // Touch every 110 minutes: alive until the absolute deadline.
    let elapsed = 0;
    while (elapsed + 110 * 60_000 < 24 * 3_600_000) {
      h.clock.t += 110 * 60_000;
      elapsed += 110 * 60_000;
      expect((await h.get("/me", cookie)).status).toBe(200);
    }
    h.clock.t += 24 * 3_600_000 - elapsed;
    expect((await h.get("/me", cookie)).status).toBe(401);

    const c2 = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    h.clock.t += 2 * 3_600_000;
    const idle = await h.get("/me", c2);
    expect(idle.status).toBe(401);
    expect(idle.text).toBe(UNIFORM_401);
  });

  it("rejects missing, malformed, duplicated and unknown cookies with the uniform 401", async () => {
    const h = await activeAlice();
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    for (const c of [
      undefined,
      "__Host-unsaid_session=short",
      `__Host-unsaid_session=${"A".repeat(42)}B`, // non-canonical trailing bits
      `__Host-unsaid_session=${"A".repeat(43)}`,
      `${cookie}; ${cookie}`,
      cookie.replace("__Host-", ""),
    ]) {
      const r = await h.get("/me", c);
      expect(r.status, String(c)).toBe(401);
      expect(r.text).toBe(UNIFORM_401);
      // A dead session cookie is cleared (R2 M5); nothing is set when none was sent.
      expect(r.headers["set-cookie"], String(c)).toEqual(
        c?.includes("__Host-unsaid_session=")
          ? ["__Host-unsaid_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"]
          : undefined,
      );
    }
    expect((await h.get("/me", `other=1; ${cookie}`)).status).toBe(200);
  });

  it("revocation: per session (logout) and all sessions of a user; login replaces the old session", async () => {
    const h = await activeAlice();
    const a = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const b = sessionCookieOf(await h.login("alice", PASSWORD, { cookie: a })) ?? "";
    expect((await h.get("/me", a)).status).toBe(401); // replaced at login
    const c = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const out = await request(h.app).post("/logout").set("Cookie", b);
    expect(out.headers["set-cookie"]).toEqual([
      "__Host-unsaid_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
    ]);
    expect((await h.get("/me", b)).status).toBe(401);
    expect((await h.get("/me", c)).status).toBe(200);
    const d = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    const userId = ((await h.get("/me", d)).body as { userId: string }).userId;
    expect(await h.unsaid.revokeAllSessions(userId)).toBe(2);
    expect((await h.get("/me", c)).status).toBe(401);
    expect((await h.get("/me", d)).status).toBe(401);
  });

  it("requireSession() without a mounted router is a 500, not an open door", async () => {
    const app = express();
    app.get("/me", requireSession(), (_req, res) => res.json({ ok: true }));
    expect((await request(app).get("/me")).status).toBe(500);
  });

  it("requireSession() without a router refuses an app with several routers; with one it works (R8 M6)", async () => {
    const h = await activeAlice();
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    expect((await h.get("/me", cookie)).status).toBe(200);
    // The same router mounted twice is not ambiguous.
    h.app.use("/unsaid-again", h.unsaid);
    expect((await h.get("/me", cookie)).status).toBe(200);
    // A second, different router: the no-argument lookup fails closed instead of taking the last one.
    const other = await harness();
    h.app.use("/other", other.unsaid);
    h.app.get("/me-explicit", requireSession(h.unsaid), (req, res) => {
      res.json({ userId: req.unsaidSession?.userId });
    });
    expect((await h.get("/me", cookie)).status).toBe(500);
    expect((await h.get("/me-explicit", cookie)).status).toBe(200);
    expect((await h.get("/me-explicit")).status).toBe(401);
  });
});

describe("MongoDB adapters (SPEC §10.7)", () => {
  it("has TTL indexes on challenges, sessions, buckets, pending records, and unique username and email", async () => {
    const h = await harness();
    const ttl = async (name: string) =>
      (await h.db.collection(name).listIndexes().toArray()).find((i) => i["key"]?.expires_at === 1);
    for (const name of ["unsaid_challenges", "unsaid_sessions", "unsaid_ip_buckets", "unsaid_attempts"]) {
      expect((await ttl(name))?.["expireAfterSeconds"], name).toBe(0);
    }
    const users = await h.db.collection("unsaid_users").listIndexes().toArray();
    expect(users.find((i) => i["key"]?.username === 1)?.["unique"]).toBe(true);
    expect(users.find((i) => i["key"]?.email === 1)?.["unique"]).toBe(true);
    expect(users.find((i) => i["key"]?.user_id === 1)?.["unique"]).toBe(true);
    expect(users.find((i) => i["key"]?.verify_token_hash === 1)?.["unique"]).toBe(true);
    expect(users.find((i) => i["key"]?.pending_expires_at === 1)?.["expireAfterSeconds"]).toBe(0);
  });

  it("opens every collection with majority writes, majority reads and the primary (R2 I2)", async () => {
    const h = await harness();
    const opened: { name: string; col: Collection }[] = [];
    // A client-wide secondaryPreferred / w:1 must not leak into the stores.
    const loose = h.db.client.db(h.db.databaseName, {
      readPreference: "secondaryPreferred",
      writeConcern: { w: 1 },
      readConcern: new ReadConcern("local"),
    });
    const spy = new Proxy(loose, {
      get(target, prop, receiver) {
        if (prop !== "collection") return Reflect.get(target, prop, receiver) as unknown;
        return (name: string, opts?: CollectionOptions) => {
          const col = target.collection(name, opts);
          opened.push({ name, col });
          return col;
        };
      },
    });
    await mongoStores(spy).ready;
    expect(opened.map((o) => o.name).sort()).toEqual([
      "unsaid_attempts",
      "unsaid_challenges",
      "unsaid_ip_buckets",
      "unsaid_register_mails",
      "unsaid_resets",
      "unsaid_sessions",
      "unsaid_users",
    ]);
    for (const { name, col } of opened) {
      expect(col.writeConcern?.w, name).toBe("majority");
      expect(col.readConcern?.level, name).toBe("majority");
      expect(col.readPreference?.mode, name).toBe("primary");
    }
  });

  it("account counters expire 30 days after the last counted attempt (R2 I4, D-048)", async () => {
    const h = await harness();
    const limits = h.stores.limits;
    const t0 = 1_800_000_000;
    const ttl = 30 * 24 * 3600;
    for (let i = 0; i < 5; i++) expect((await limits.beginAttempt("ghost", t0 + i)).kind).toBe("verify");
    const last = t0 + 4;
    const row = await h.db.collection("unsaid_attempts").findOne({ _id: "ghost" as never });
    expect(row?.["failures"]).toBe(5);
    expect(row?.["expires_at"]).toEqual(new Date((last + ttl) * 1000));
    expect(row).not.toHaveProperty("expired");
    // In backoff right away (not counted); still counting one second before the 30 days are up.
    expect(await limits.beginAttempt("ghost", last)).toEqual({ kind: "limited", retryAfterSecs: 1 });
    expect((await limits.beginAttempt("ghost", last + ttl - 1)).kind).toBe("verify");
    const kept = await h.db.collection("unsaid_attempts").findOne({ _id: "ghost" as never });
    expect(kept?.["failures"]).toBe(6);
    // 30 days after that attempt the counter starts from zero, before the TTL monitor runs.
    const later = last + ttl - 1 + ttl;
    expect(await limits.beginAttempt("ghost", later)).toEqual({ kind: "verify", lockIfRejected: false });
    const reset = await h.db.collection("unsaid_attempts").findOne({ _id: "ghost" as never });
    expect(reset?.["failures"]).toBe(1);
    expect(reset?.["last_attempt"]).toBe(later);
    expect(reset?.["expires_at"]).toEqual(new Date((later + ttl) * 1000));
  });

  it("consume is atomic delete-on-read", async () => {
    const h = await harness();
    const c = { id: "ICEiIyQlJicoKSorLC0uLw", nonce: "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8", username: "alice", purpose: "login" as const, expiresAt: 1_800_000_060 };
    await h.stores.challenges.put(c);
    await expect(h.stores.challenges.put(c)).rejects.toThrow();
    const got = await Promise.all(Array.from({ length: 10 }, () => h.stores.challenges.consume(c.id)));
    expect(got.filter((x) => x !== null)).toEqual([c]);
  });

  it("concurrent registrations of one name store exactly one record", async () => {
    const h = await harness();
    const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => h.register("carol", i % 2 ? WRONG : PASSWORD)));
    expect(rs.map((r) => r.status)).toEqual([202, 202, 202, 202, 202, 202]);
    expect(await h.db.collection("unsaid_users").countDocuments({ username: "carol" })).toBe(1);
    // ... and of one address under different names, exactly one record holds it.
    const rs2 = await Promise.all(Array.from({ length: 6 }, (_, i) => h.register(`dan${i}`, PASSWORD, SALT, "dan@example.com")));
    expect(rs2.map((r) => r.status)).toEqual([202, 202, 202, 202, 202, 202]);
    expect(await h.db.collection("unsaid_users").countDocuments({ email: "dan@example.com" })).toBe(1);
  });
});

describe("configuration", () => {
  it("rejects a bad secret, origin, rate, verify URL or reset URL", async () => {
    const h = await harness();
    const mail = { verifyUrl: VERIFY_URL, resetUrl: RESET_URL, send: async () => undefined };
    const base = { realm: "example.com", expectedOrigin: ORIGIN, serverSecret: SECRET, stores: h.stores, mail };
    const { unsaidRouter } = await import("../src/index.js");
    expect(() => unsaidRouter({ ...base, serverSecret: "AAAA" })).toThrow(/serverSecret/);
    expect(() => unsaidRouter({ ...base, serverSecret: new Uint8Array(31) })).toThrow();
    expect(() => unsaidRouter({ ...base, expectedOrigin: "https://example.com/" })).toThrow(/origin/);
    expect(() => unsaidRouter({ ...base, allowedOrigins: ["example.com"] })).toThrow(/origin/);
    expect(() => unsaidRouter({ ...base, rateLimit: { ip: { capacity: 0, periodSecs: 60 } } })).toThrow();
    expect(() => unsaidRouter({ ...base, sessions: { idleSecs: 1.5 } })).toThrow();
    for (const verifyUrl of ["/verify", "ftp://example.com/verify", `${VERIFY_URL}#t=`, "https://evil.example/verify"]) {
      expect(() => unsaidRouter({ ...base, mail: { ...mail, verifyUrl } }), verifyUrl).toThrow(/verifyUrl/);
    }
    for (const resetUrl of ["/reset", "ftp://example.com/reset", `${RESET_URL}#t=`, "https://evil.example/reset"]) {
      expect(() => unsaidRouter({ ...base, mail: { ...mail, resetUrl } }), resetUrl).toThrow(/resetUrl/);
    }
    expect(() => unsaidRouter(base)).not.toThrow();
  });

  it("rejects unknown option keys and mistyped values at runtime (R2 I3)", async () => {
    const h = await harness();
    const mail = { verifyUrl: VERIFY_URL, resetUrl: RESET_URL, send: async () => undefined };
    const base = { realm: "example.com", expectedOrigin: ORIGIN, serverSecret: SECRET, stores: h.stores, mail };
    const { unsaidRouter } = await import("../src/index.js");
    // What a plain-JS app or a loosely typed options object can pass.
    const loose = unsaidRouter as (o: unknown) => unknown;
    const unknown: [Record<string, unknown>, string][] = [
      // `policy` itself is accepted since S30 (D-083); its keys are checked too.
      [{ ...base, policy: { requireProofs: true } }, "policy.requireProofs"],
      [{ ...base, mail: { ...mail, from: "x" } }, "mail.from"],
      [{ ...base, requireOriginBindings: true }, "requireOriginBindings"],
      [{ ...base, rateLimit: { ipp: { capacity: 1, periodSecs: 1 } } }, "rateLimit.ipp"],
      [{ ...base, rateLimit: { ip: { capacity: 1, periodSecs: 1, burst: 2 } } }, "rateLimit.ip.burst"],
      [{ ...base, sessions: { idleSeconds: 60 } }, "sessions.idleSeconds"],
    ];
    for (const [opts, name] of unknown) {
      expect(() => loose(opts), name).toThrow(new TypeError(`unsaidRouter: unknown option ${name}`));
    }
    for (const [i, opts] of [
      // Accepted since S20a (D-063); a wrong type or length still throws.
      { ...base, opaqueServerSetup: "x" },
      { ...base, opaqueServerSetup: 42 },
      { ...base, requireOriginBinding: "false" },
      { ...base, requireOriginBinding: 1 },
      { ...base, onPrimaryAuthSuccess: "done" },
      { ...base, log: console },
      { ...base, now: 0 },
      { ...base, rateLimit: [] },
      { ...base, sessions: null },
      { ...base, realm: undefined },
      { ...base, stores: undefined },
      { ...base, mail: undefined },
      { ...base, mail: { verifyUrl: VERIFY_URL } },
      { ...base, mail: { verifyUrl: VERIFY_URL, send: mail.send } },
      { ...base, mail: { ...mail, resetUrl: 1 } },
      { ...base, mail: { send: mail.send } },
      { ...base, mail: { ...mail, send: "smtp" } },
      { ...base, allowedOrigins: ORIGIN },
      null,
      [],
    ].entries()) {
      expect(() => loose(opts), `case ${i}`).toThrow(TypeError);
    }
    expect(() =>
      loose({ ...base, requireOriginBinding: true, rateLimit: { ip: { capacity: 5, periodSecs: 60 } }, sessions: { idleSecs: 60 } }),
    ).not.toThrow();
  });
});
