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
  });

  it("is byte-identical for a free and a taken username", async () => {
    const h = await harness();
    const free = await h.register("alice");
    const taken = await h.register("alice", WRONG);
    const strip = (r: request.Response) => {
      const { date: _date, ...rest } = r.headers as Record<string, string>;
      return rest;
    };
    expect(taken.status).toBe(free.status);
    expect(taken.text).toBe(free.text);
    expect(strip(taken)).toEqual(strip(free));
    // The taken path changed nothing.
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(rec?.["public_key"]).toBe(key(PASSWORD, "alice", SALT).publicKey);
    expect(await h.db.collection("unsaid_users").countDocuments()).toBe(1);
    // ... except the write both paths make (R2 I1), which reads never return.
    expect(rec?.["last_register_attempt"]).toBe("2027-01-15T08:00:00Z");
    h.clock.t += 5_000;
    await h.register("alice", WRONG);
    const again = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(again?.["last_register_attempt"]).toBe("2027-01-15T08:00:05Z");
    expect(await h.stores.users.findByUsername("alice")).not.toHaveProperty("last_register_attempt");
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
      { ...good, policy_proof: "AA" },
      "{not json",
    ]) {
      const r = await h.post("/register", bad);
      expect(r.status, JSON.stringify(bad)).toBe(400);
      expect(r.text).toBe('{"error":"invalid_request"}');
    }
    expect(await h.db.collection("unsaid_users").countDocuments()).toBe(0);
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
    expect(rec).toMatchObject({ status: "locked", record_rev: 1 });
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
});

describe("MongoDB adapters (SPEC §10.7)", () => {
  it("has TTL indexes on challenges, sessions, buckets and a unique username index", async () => {
    const h = await harness();
    const ttl = async (name: string) =>
      (await h.db.collection(name).listIndexes().toArray()).find((i) => i["key"]?.expires_at === 1);
    for (const name of ["unsaid_challenges", "unsaid_sessions", "unsaid_ip_buckets", "unsaid_attempts"]) {
      expect((await ttl(name))?.["expireAfterSeconds"], name).toBe(0);
    }
    const users = await h.db.collection("unsaid_users").listIndexes().toArray();
    expect(users.find((i) => i["key"]?.username === 1)?.["unique"]).toBe(true);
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
  });
});

describe("configuration", () => {
  it("rejects a bad secret, origin or rate", async () => {
    const h = await harness();
    const base = { realm: "example.com", expectedOrigin: ORIGIN, serverSecret: SECRET, stores: h.stores };
    const { unsaidRouter } = await import("../src/index.js");
    expect(() => unsaidRouter({ ...base, serverSecret: "AAAA" })).toThrow(/serverSecret/);
    expect(() => unsaidRouter({ ...base, serverSecret: new Uint8Array(31) })).toThrow();
    expect(() => unsaidRouter({ ...base, expectedOrigin: "https://example.com/" })).toThrow(/origin/);
    expect(() => unsaidRouter({ ...base, allowedOrigins: ["example.com"] })).toThrow(/origin/);
    expect(() => unsaidRouter({ ...base, rateLimit: { ip: { capacity: 0, periodSecs: 60 } } })).toThrow();
    expect(() => unsaidRouter({ ...base, sessions: { idleSecs: 1.5 } })).toThrow();
    expect(() => unsaidRouter(base)).not.toThrow();
  });

  it("rejects unknown option keys and mistyped values at runtime (R2 I3)", async () => {
    const h = await harness();
    const base = { realm: "example.com", expectedOrigin: ORIGIN, serverSecret: SECRET, stores: h.stores };
    const { unsaidRouter } = await import("../src/index.js");
    // What a plain-JS app or a loosely typed options object can pass.
    const loose = unsaidRouter as (o: unknown) => unknown;
    const unknown: [Record<string, unknown>, string][] = [
      [{ ...base, policy: { requireProof: true } }, "policy"],
      [{ ...base, mail: {} }, "mail"],
      [{ ...base, opaqueServerSetup: "x" }, "opaqueServerSetup"],
      [{ ...base, requireOriginBindings: true }, "requireOriginBindings"],
      [{ ...base, rateLimit: { ipp: { capacity: 1, periodSecs: 1 } } }, "rateLimit.ipp"],
      [{ ...base, rateLimit: { ip: { capacity: 1, periodSecs: 1, burst: 2 } } }, "rateLimit.ip.burst"],
      [{ ...base, sessions: { idleSeconds: 60 } }, "sessions.idleSeconds"],
    ];
    for (const [opts, name] of unknown) {
      expect(() => loose(opts), name).toThrow(new TypeError(`unsaidRouter: unknown option ${name}`));
    }
    for (const [i, opts] of [
      { ...base, requireOriginBinding: "false" },
      { ...base, requireOriginBinding: 1 },
      { ...base, onPrimaryAuthSuccess: "done" },
      { ...base, log: console },
      { ...base, now: 0 },
      { ...base, rateLimit: [] },
      { ...base, sessions: null },
      { ...base, realm: undefined },
      { ...base, stores: undefined },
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
