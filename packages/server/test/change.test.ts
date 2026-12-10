// Password change on the deployed path (SPEC §9.3, S14): `password/change/start` and
// `password/change`, with real proofs, MongoDB stores and sessions.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { prove, type KeyPair } from "@unsaid/wasm/node";

import {
  KDF,
  PASSWORD,
  REALM,
  SALT,
  WRONG,
  finishBody,
  harness,
  key,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
  type LoginStart,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const NEW_PASSWORD = "a brand new passphrase";
const OTHER_PASSWORD = "another brand new passphrase";
const NEW_SALT = "AwMDAwMDAwMDAwMDAwMDAw";
const OTHER_SALT = "BAQEBAQEBAQEBAQEBAQEBA";

interface NewRecord {
  salt: string;
  kdf: typeof KDF;
  public_key: string;
}

function newRecord(password: string, salt: string): NewRecord {
  return { salt, kdf: KDF, public_key: key(password, "alice", salt).publicKey };
}

/** A `password/change` body proving with `k` for `purpose`, carrying `wire` as `new`. */
function changeBody(
  k: KeyPair,
  start: LoginStart,
  wire: NewRecord,
  opts: { purpose?: "change-password" | "login"; signed?: NewRecord } = {},
): Record<string, unknown> {
  const purpose = opts.purpose ?? "change-password";
  const signed = purpose === "login" ? undefined : JSON.stringify(opts.signed ?? wire);
  const p = prove(k, purpose, signed, REALM, "alice", "schnorr-v1", undefined, start.challenge_id, start.nonce);
  try {
    return { challenge_id: start.challenge_id, commitment: p.commitment, response: p.response, new: wire };
  } finally {
    p.free();
  }
}

/** Alice, active, logged in once: her harness and session cookie. */
async function aliceWithSession(): Promise<{ h: Harness; cookie: string }> {
  const h = await harness();
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
  expect(cookie).not.toBe("");
  return { h, cookie };
}

async function changeStart(h: Harness, cookie: string): Promise<LoginStart> {
  const r = await h.post("/password/change/start", {}, { cookie });
  expect(r.status).toBe(200);
  return r.body as LoginStart;
}

async function aliceRecord(h: Harness): Promise<Record<string, unknown>> {
  const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
  if (rec === null) throw new Error("no record");
  return rec;
}

describe("password change (SPEC §9.3)", () => {
  it("succeeds: swaps the record, revokes every other session, rotates this one", async () => {
    const { h, cookie } = await aliceWithSession();
    const other = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    expect((await h.get("/me", other)).status).toBe(200);
    const before = await aliceRecord(h);

    const s = await changeStart(h, cookie);
    // The login/start shape with the record's parameters (OQ-8).
    expect(Object.keys(s).sort()).toEqual(["challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);
    expect(s).toMatchObject({ salt: SALT, kdf: KDF, mode: "schnorr-v1" });

    const next = newRecord(NEW_PASSWORD, NEW_SALT);
    const r = await h.post("/password/change", changeBody(key(PASSWORD, "alice", SALT), s, next), { cookie });
    expect(r.status).toBe(200);
    expect(r.text).toBe('{"status":"ok"}');
    const fresh = sessionCookieOf(r) ?? "";
    expect(fresh).toMatch(/^__Host-unsaid_session=[A-Za-z0-9_-]{43}$/);
    expect(fresh).not.toBe(cookie);

    // Every other session is revoked, the current token too; the new one works.
    expect((await h.get("/me", cookie)).status).toBe(401);
    expect((await h.get("/me", other)).status).toBe(401);
    const me = await h.get("/me", fresh);
    expect(me.status).toBe(200);
    expect(me.body).toEqual({ userId: before["user_id"] });
    expect(await h.db.collection("unsaid_sessions").countDocuments({ user_id: before["user_id"] })).toBe(1);

    const after = await aliceRecord(h);
    expect(after).toMatchObject({
      salt: NEW_SALT,
      kdf: KDF,
      public_key: next.public_key,
      mode: "schnorr-v1",
      record_version: 1,
      status: "active",
      record_rev: (before["record_rev"] as number) + 1,
      user_id: before["user_id"],
      email: before["email"],
      created_at: before["created_at"],
    });

    // Only the new password logs in now.
    expect((await h.login("alice", PASSWORD)).text).toBe(UNIFORM_401);
    expect((await h.login("alice", NEW_PASSWORD)).status).toBe(200);

    // Logged with the session's user id; no proof or token in any event.
    const events = h.logs.filter((e) => e.event === "password_change_start" || e.event === "password_change");
    expect(events.map((e) => [e.event, e.result, e.user_id])).toEqual([
      ["password_change_start", "ok", before["user_id"]],
      ["password_change", "ok", before["user_id"]],
    ]);
    const logText = JSON.stringify(h.logs);
    for (const secret of [cookie.split("=")[1] ?? "", fresh.split("=")[1] ?? "", NEW_PASSWORD, PASSWORD]) {
      expect(logText).not.toContain(secret);
    }
  });

  it("a wrong old password is the uniform 401, counts toward the limit and changes nothing", async () => {
    const { h, cookie } = await aliceWithSession();
    const before = await aliceRecord(h);
    const s = await changeStart(h, cookie);
    const next = newRecord(NEW_PASSWORD, NEW_SALT);
    const r = await h.post("/password/change", changeBody(key(WRONG, "alice", SALT), s, next), { cookie });
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(await aliceRecord(h)).toEqual(before);
    // Every proof verification counts (SPEC §10.4): a stolen session gets no free guesses.
    expect(await h.db.collection("unsaid_attempts").findOne({ _id: "alice" as never })).toMatchObject({ failures: 1 });
    // The session survives a failed change; the challenge does not.
    expect((await h.get("/me", cookie)).status).toBe(200);
    const again = await h.post("/password/change", changeBody(key(PASSWORD, "alice", SALT), s, next), { cookie });
    expect(again.text).toBe(UNIFORM_401);
    expect(h.logs.filter((e) => e.event === "password_change").map((e) => e.reason)).toEqual([
      "invalid credentials: proof rejected",
      "unknown challenge",
    ]);
  });

  it("a counted failure at the threshold locks the record", async () => {
    const { h, cookie } = await aliceWithSession();
    const s = await changeStart(h, cookie);
    await h.db.collection("unsaid_attempts").updateOne(
      { _id: "alice" as never },
      { $set: { failures: 49, last_attempt: Math.floor(h.clock.t / 1000) - 10_000, expires_at: new Date(h.clock.t + 1e9) } },
      { upsert: true },
    );
    const next = newRecord(NEW_PASSWORD, NEW_SALT);
    const r = await h.post("/password/change", changeBody(key(WRONG, "alice", SALT), s, next), { cookie });
    expect(r.status).toBe(401);
    expect(await aliceRecord(h)).toMatchObject({ status: "locked" });
  });

  it("a login-purpose proof is rejected for change, and challenges do not cross purposes", async () => {
    const { h, cookie } = await aliceWithSession();
    const before = await aliceRecord(h);
    const old = key(PASSWORD, "alice", SALT);
    const next = newRecord(NEW_PASSWORD, NEW_SALT);

    // A login proof over a change challenge.
    let s = await changeStart(h, cookie);
    let r = await h.post("/password/change", changeBody(old, s, next, { purpose: "login" }), { cookie });
    expect(r.text).toBe(UNIFORM_401);
    // A change proof for one new record does not authorize another.
    s = await changeStart(h, cookie);
    const other = newRecord(OTHER_PASSWORD, OTHER_SALT);
    r = await h.post("/password/change", changeBody(old, s, other, { signed: next }), { cookie });
    expect(r.text).toBe(UNIFORM_401);
    // A login challenge used for a change, and a change challenge used for a login.
    const ls = await h.start("alice");
    r = await h.post("/password/change", changeBody(old, ls, next), { cookie });
    expect(r.text).toBe(UNIFORM_401);
    s = await changeStart(h, cookie);
    r = await h.post("/login/finish", finishBody(old, "alice", s));
    expect(r.text).toBe(UNIFORM_401);

    expect(await aliceRecord(h)).toEqual(before);
    const reasons = h.logs.filter((e) => e.event === "password_change").map((e) => e.reason);
    expect(reasons).toEqual([
      "invalid credentials: proof rejected",
      "invalid credentials: proof rejected",
      "invalid credentials: challenge issued for another purpose",
    ]);
  });

  it("concurrent changes: exactly one wins, the other is 409 conflict", async () => {
    const { h, cookie } = await aliceWithSession();
    const before = await aliceRecord(h);
    const old = key(PASSWORD, "alice", SALT);
    const a = newRecord(NEW_PASSWORD, NEW_SALT);
    const b = newRecord(OTHER_PASSWORD, OTHER_SALT);
    const sa = await changeStart(h, cookie);
    const sb = await changeStart(h, cookie);

    // Hold both swaps until both requests have verified against the same `record_rev`.
    const users = h.stores.users;
    const swap = users.swapCredentials.bind(users);
    let arrived = 0;
    let release: () => void = () => undefined;
    const bothArrived = new Promise<void>((resolve) => {
      release = resolve;
    });
    users.swapCredentials = async (...args) => {
      arrived += 1;
      if (arrived === 2) release();
      await bothArrived;
      return swap(...args);
    };

    const [ra, rb] = await Promise.all([
      h.post("/password/change", changeBody(old, sa, a), { cookie }),
      h.post("/password/change", changeBody(old, sb, b), { cookie }),
    ]);
    expect([ra.status, rb.status].sort()).toEqual([200, 409]);
    const [won, lost, wonRecord] = ra.status === 200 ? [ra, rb, a] : [rb, ra, b];
    expect(lost.text).toBe('{"error":"conflict"}');
    expect(lost.headers["set-cookie"]).toBeUndefined();
    const after = await aliceRecord(h);
    expect(after).toMatchObject({
      public_key: wonRecord.public_key,
      salt: wonRecord.salt,
      record_rev: (before["record_rev"] as number) + 1,
    });
    expect((await h.get("/me", sessionCookieOf(won) ?? "")).status).toBe(200);
    expect(h.logs.filter((e) => e.event === "password_change").map((e) => e.result).sort()).toEqual([
      "conflict",
      "ok",
    ]);
  });

  it("an invalid `new` is 400 and consumes nothing; the challenge still works afterwards", async () => {
    const { h, cookie } = await aliceWithSession();
    const s = await changeStart(h, cookie);
    const old = key(PASSWORD, "alice", SALT);
    const next = newRecord(NEW_PASSWORD, NEW_SALT);
    const good = changeBody(old, s, next);
    for (const bad of [
      { ...good, new: { ...next, kdf: { ...KDF, m_kib: 1024 } } },
      { ...good, new: { ...next, public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },
      { ...good, new: { ...next, policy_proof: "x" } },
      { ...good, new: { ...next, kdf: { ...KDF, m_kib: 1024 } }, challenge_id: "x" },
      { ...good, username: "alice" },
    ]) {
      const r = await h.post("/password/change", bad, { cookie });
      expect(r.status, JSON.stringify(bad)).toBe(400);
    }
    // A malformed challenge id in a valid body is the uniform 401.
    expect((await h.post("/password/change", { ...good, challenge_id: "x" }, { cookie })).text).toBe(UNIFORM_401);
    const r = await h.post("/password/change", good, { cookie });
    expect(r.status).toBe(200);
  });

  it("requires a live session; change/start takes exactly {}", async () => {
    const { h, cookie } = await aliceWithSession();
    const s = await changeStart(h, cookie);
    const body = changeBody(key(PASSWORD, "alice", SALT), s, newRecord(NEW_PASSWORD, NEW_SALT));
    for (const c of [undefined, "__Host-unsaid_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "junk=1"]) {
      const opts = c === undefined ? {} : { cookie: c };
      expect((await h.post("/password/change/start", {}, opts)).text).toBe(UNIFORM_401);
      expect((await h.post("/password/change", body, opts)).text).toBe(UNIFORM_401);
    }
    for (const bad of [{ username: "alice" }, [], "null"]) {
      expect((await h.post("/password/change/start", bad, { cookie })).status).toBe(400);
    }
    // The 401s consumed nothing: the challenge still works with the session.
    expect((await h.post("/password/change", body, { cookie })).status).toBe(200);
    // The guard applies: a foreign Origin is 403.
    const r = await h.post("/password/change/start", {}, { cookie }).set("Origin", "https://evil.example");
    expect(r.status).toBe(403);
  });

  it("the swap deletes any legacy or OPAQUE data and upgrade token the record carries (R3 M2)", async () => {
    const { h } = await aliceWithSession();
    const users = h.db.collection("unsaid_users");
    // Stray fields a schnorr-v1 record must not keep (Phase 4 adds `opaque_record`).
    await users.updateOne(
      { username: "alice" },
      {
        $set: {
          legacy_hash: "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie",
          upgrade_token_hash: "x".repeat(43),
          upgrade_token_expires_at: new Date(h.clock.t + 60_000),
          opaque_record: "opaque",
        },
      },
    );
    const before = await aliceRecord(h);
    const at = new Date(h.clock.t).toISOString().replace(/\.\d{3}Z$/, "Z");
    const ok = await h.stores.users.swapCredentials(
      String(before["user_id"]),
      Number(before["record_rev"]),
      newRecord(NEW_PASSWORD, NEW_SALT),
      at,
    );
    expect(ok).toBe(true);
    const after = await aliceRecord(h);
    for (const f of ["legacy_hash", "upgrade_token_hash", "upgrade_token_expires_at", "opaque_record", "bcrypt"]) {
      expect(after, f).not.toHaveProperty(f);
    }
    expect(after["record_rev"]).toBe(Number(before["record_rev"]) + 1);
  });
});
