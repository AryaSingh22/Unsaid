// The lazy bcrypt migration on the deployed path (SPEC §9.6, D-024, D-054, S17): an imported
// `legacy-bcrypt` account logs in once through `POST /legacy/login`, upgrades with the token form
// of `POST /upgrade`, and from then on logs in only with a proof; no bcrypt hash remains.

import { createHash } from "node:crypto";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { decodeUserRecord, upgradeTokenTtlSecs } from "@unsaid/wasm/node";

import { KDF, PASSWORD, harness, key, sessionCookieOf, startMongo, stopMongo, type Harness } from "./harness.js";
import { unsaidRouter, type UnsaidRouterOptions } from "../src/index.js";
import { newSessionToken } from "../src/session.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
/** Published bcrypt vectors (cost 4), used as the imported hashes. */
const CAROL_PASSWORD = "correctbatteryhorsestapler";
const CAROL_HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const DAVE_PASSWORD = "password";
const DAVE_HASH = "$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96";
const NEW_SALT = "BwcHBwcHBwcHBwcHBwcHBw";
/** The upgrade token's lifetime (SPEC §9.6 step 3: 15 min, D-058). */
const TOKEN_TTL_MS = upgradeTokenTtlSecs() * 1000;

interface LegacyOffer {
  kdf: unknown;
  upgrade_token: string;
  expires_at: string;
  mode: string;
}

/** A router whose dummy bcrypt has the imported hashes' cost, with Carol and Dave imported. */
async function legacyHarness(opts: Partial<UnsaidRouterOptions> = {}): Promise<Harness> {
  const h = await harness({ legacy: { enabled: true, dummyCost: 4 }, ...opts });
  await importLegacy(h, "carol", CAROL_HASH, "AwMDAwMDAwMDAwMDAwMDAw");
  await importLegacy(h, "dave", DAVE_HASH, "BAQEBAQEBAQEBAQEBAQEBA");
  return h;
}

/** Inserts an imported account the way an operator's import would (SPEC §7, §9.6). */
async function importLegacy(h: Harness, username: string, hash: string, userId: string): Promise<void> {
  const at = "2026-01-01T00:00:00Z";
  const doc = {
    record_version: 1,
    mode: "legacy-bcrypt",
    username,
    user_id: userId,
    legacy_hash: hash,
    email: `${username}@example.com`,
    status: "active",
    record_rev: 0,
    created_at: at,
    updated_at: at,
  };
  // The record is exactly what the strict decoder accepts.
  expect(decodeUserRecord(JSON.stringify(doc))).toBe(JSON.stringify(doc));
  await h.db.collection("unsaid_users").insertOne(doc);
}

function users(h: Harness) {
  return h.db.collection<Record<string, unknown>>("unsaid_users");
}

/** Carol's password under a fresh salt and kdf_v1: her upgraded record. */
function carolNew(salt = NEW_SALT) {
  return { salt, kdf: KDF, public_key: key(CAROL_PASSWORD, "carol", salt).publicKey };
}

async function legacyLogin(h: Harness, username: string, password: string, ip?: string) {
  return h.post("/legacy/login", { username, password }, ip === undefined ? {} : { ip });
}

/** A successful legacy login: the session cookie and the offer. */
async function legacyOk(h: Harness, username = "carol", password = CAROL_PASSWORD) {
  const r = await legacyLogin(h, username, password);
  expect(r.status).toBe(200);
  const cookie = sessionCookieOf(r) ?? "";
  expect(cookie).not.toBe("");
  const body = r.body as { status: string; upgrade: LegacyOffer };
  expect(body.status).toBe("ok");
  return { cookie, offer: body.upgrade };
}

/** Every string stored anywhere in the test database, as one JSON text. */
async function wholeDb(h: Harness): Promise<string> {
  const out: unknown[] = [];
  for (const c of await h.db.listCollections().toArray()) {
    out.push(await h.db.collection(c.name).find({}).toArray());
  }
  return JSON.stringify(out);
}

describe("legacy/login and the token upgrade (SPEC §9.6)", () => {
  it("a legacy user logs in once via the legacy path, then only via Unsaid; no bcrypt hash remains", async () => {
    const h = await legacyHarness();

    // Step 1: login/start says the account is not migrated; its kdf is the template's.
    const st = await h.start("carol");
    expect(st.mode).toBe("legacy-bcrypt");
    expect(st.kdf).toEqual(KDF);
    expect(Object.keys(st).sort()).toEqual(["challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);

    // Steps 2–3: the password, once; a session and the token offer.
    const { cookie, offer } = await legacyOk(h);
    expect(Object.keys(offer).sort()).toEqual(["expires_at", "kdf", "mode", "upgrade_token"]);
    expect(offer.kdf).toEqual(KDF);
    expect(offer.mode).toBe("schnorr-v1");
    expect(offer.upgrade_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(TOKEN_TTL_MS).toBe(15 * 60 * 1000);
    expect(offer.expires_at).toBe(new Date(h.clock.t + TOKEN_TTL_MS).toISOString().replace(/\.\d{3}Z$/, "Z"));
    expect((await h.get("/me", cookie)).status).toBe(200);
    // Only the token's SHA-256 is stored, on the record; the record is still legacy.
    const stored = await users(h).findOne({ username: "carol" });
    expect(stored?.["mode"]).toBe("legacy-bcrypt");
    expect(stored?.["upgrade_token_hash"]).toBe(
      createHash("sha256").update(Buffer.from(offer.upgrade_token, "base64url")).digest("base64url"),
    );
    expect(await wholeDb(h)).not.toContain(offer.upgrade_token);

    // Step 4: the token form of upgrade, under the new session.
    const up = await h.post("/upgrade", { upgrade_token: offer.upgrade_token, new: carolNew() }, { cookie });
    expect(up.status).toBe(200);
    expect(up.text).toBe('{"status":"ok"}');
    expect(sessionCookieOf(up)).toBeUndefined();
    expect((await h.get("/me", cookie)).status).toBe(200);

    // The record is schnorr-v1; the bcrypt hash and the token are gone from the whole database.
    const after = await users(h).findOne({ username: "carol" }, { projection: { _id: 0 } });
    expect(after).toMatchObject({ mode: "schnorr-v1", record_version: 1, record_rev: 1, ...carolNew() });
    expect(after).not.toHaveProperty("legacy_hash");
    expect(after).not.toHaveProperty("upgrade_token_hash");
    expect(after).not.toHaveProperty("upgrade_token_expires_at");
    // Still a valid record for the strict decoder (MongoDB appends `$set` fields, so compare values).
    expect(JSON.parse(decodeUserRecord(JSON.stringify(after)))).toEqual(after);
    const db = await wholeDb(h);
    expect(db).not.toContain(CAROL_HASH);
    expect(db).toContain(DAVE_HASH); // Dave has not logged in yet.

    // From now on only Unsaid: the legacy path refuses even the right password …
    const again = await legacyLogin(h, "carol", CAROL_PASSWORD);
    expect(again.status).toBe(401);
    expect(again.text).toBe(UNIFORM_401);
    // … the token is spent …
    const reuse = await h.post("/upgrade", { upgrade_token: offer.upgrade_token, new: carolNew() }, { cookie });
    expect(reuse.status).toBe(401);
    // … and a proof logs in, with no further offer.
    const st2 = await h.start("carol");
    expect(st2).toMatchObject({ mode: "schnorr-v1", salt: NEW_SALT });
    const li = await h.login("carol", CAROL_PASSWORD);
    expect(li.status).toBe(200);
    expect(li.text).toBe('{"status":"ok"}');

    // The log never carries the password or the token.
    const logs = JSON.stringify(h.logs);
    expect(logs).not.toContain(CAROL_PASSWORD);
    expect(logs).not.toContain(offer.upgrade_token);
    expect(h.logs.filter((e) => e.event === "legacy_login").map((e) => e.result)).toEqual(["ok", "invalid_credentials"]);
    expect(h.logs.find((e) => e.event === "legacy_login" && e.result === "ok")?.user_id).toBe("AwMDAwMDAwMDAwMDAwMDAw");
  });

  it("the upgrade token needs the session, is bound to its user, single use and short-lived", async () => {
    const h = await legacyHarness();
    const carol = await legacyOk(h);
    const dave = await legacyOk(h, "dave", DAVE_PASSWORD);
    const body = { upgrade_token: carol.offer.upgrade_token, new: carolNew() };

    // No session, or Dave's session: the uniform 401, nothing consumed.
    expect((await h.post("/upgrade", body)).status).toBe(401);
    const other = await h.post("/upgrade", body, { cookie: dave.cookie });
    expect(other.status).toBe(401);
    expect(other.text).toBe(UNIFORM_401);
    // Malformed token: 401. `new` below the window, both forms, or neither: 400 first.
    expect((await h.post("/upgrade", { ...body, upgrade_token: "x" }, { cookie: carol.cookie })).status).toBe(401);
    const low = { ...body, new: { ...carolNew(), kdf: { ...KDF, t: 1 } } };
    expect((await h.post("/upgrade", low, { cookie: carol.cookie })).status).toBe(400);
    const both = { ...body, challenge_id: "AAAAAAAAAAAAAAAAAAAAAA", commitment: "c", response: "r" };
    expect((await h.post("/upgrade", both, { cookie: carol.cookie })).status).toBe(400);
    expect((await h.post("/upgrade", { new: carolNew() }, { cookie: carol.cookie })).status).toBe(400);
    expect((await users(h).findOne({ username: "carol" }))?.["mode"]).toBe("legacy-bcrypt");

    // A later legacy login replaces the token; the older one is dead.
    const carol2 = await legacyOk(h);
    expect((await h.post("/upgrade", body, { cookie: carol.cookie })).status).toBe(401);

    // Dead at exactly 15 minutes.
    h.clock.t += TOKEN_TTL_MS;
    const late = await h.post(
      "/upgrade",
      { upgrade_token: carol2.offer.upgrade_token, new: carolNew() },
      { cookie: carol2.cookie },
    );
    expect(late.status).toBe(401);
    const still = await users(h).findOne({ username: "carol" });
    expect(still?.["legacy_hash"]).toBe(CAROL_HASH);

    // Dave's own token works with his session.
    h.clock.t -= TOKEN_TTL_MS;
    const daveNew = { salt: NEW_SALT, kdf: KDF, public_key: key(DAVE_PASSWORD, "dave", NEW_SALT).publicKey };
    const ok = await h.post("/upgrade", { upgrade_token: dave.offer.upgrade_token, new: daveNew }, { cookie: dave.cookie });
    expect(ok.status).toBe(200);
    expect(await users(h).findOne({ username: "dave" })).not.toHaveProperty("legacy_hash");
  });

  it("everyone but an active legacy user with the right password gets the uniform 401", async () => {
    const h = await legacyHarness();
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");

    const cases: [string, string][] = [
      ["carol", "wrong"],
      ["carol", ""],
      ["carol", DAVE_PASSWORD],
      ["nobody", CAROL_PASSWORD],
      ["alice", PASSWORD], // a schnorr-v1 account never logs in with a password
    ];
    for (const [username, password] of cases) {
      const r = await legacyLogin(h, username, password);
      expect(r.status).toBe(401);
      expect(r.text).toBe(UNIFORM_401);
      expect(sessionCookieOf(r)).toBeUndefined();
    }
    // Locked and pending legacy records fail with the right password.
    await users(h).updateOne({ username: "dave" }, { $set: { status: "locked" } });
    expect((await legacyLogin(h, "dave", DAVE_PASSWORD)).status).toBe(401);
    await users(h).updateOne({ username: "dave" }, { $set: { status: "active" } });
    expect((await legacyLogin(h, "DAVE", DAVE_PASSWORD)).status).toBe(200);

    // Malformed bodies are 400.
    for (const bad of [{ username: "carol" }, { username: "carol", password: null }, { username: "", password: "x" }, ["carol", "x"]]) {
      expect((await h.post("/legacy/login", bad)).status).toBe(400);
    }
    expect(JSON.stringify(h.logs)).not.toContain(CAROL_PASSWORD);
  });

  it("is counted and rate limited like login/finish, with its own per-IP bucket", async () => {
    const h = await legacyHarness({ rateLimit: { ip: { capacity: 8, periodSecs: 60 } } });
    for (let i = 0; i < 5; i++) {
      expect((await legacyLogin(h, "carol", "wrong")).status).toBe(401);
    }
    // Backoff: refused without checking, even with the right password.
    const limited = await legacyLogin(h, "carol", CAROL_PASSWORD);
    expect(limited.status).toBe(429);
    expect(limited.headers["retry-after"]).toBe("1");
    // The bucket of 8 per minute: 6 used; 2 left, then 429 for any name.
    h.clock.t += 1_000;
    expect((await legacyLogin(h, "carol", CAROL_PASSWORD)).status).toBe(200);
    expect((await legacyLogin(h, "nobody", "x")).status).toBe(401);
    const ip = await legacyLogin(h, "nobody2", "x");
    expect(ip.status).toBe(429);
    // Another address, and login/start, have buckets of their own.
    expect((await legacyLogin(h, "nobody2", "x", "198.51.100.9")).status).toBe(401);
    expect((await h.start("carol")).mode).toBe("legacy-bcrypt");
  });

  it("asks the second-factor hook; a second factor means no cookie, but the token comes along (R3 I3)", async () => {
    const h = await legacyHarness({ onPrimaryAuthSuccess: async () => "require_second_factor" });
    const r = await legacyLogin(h, "carol", CAROL_PASSWORD);
    expect(r.status).toBe(200);
    expect(sessionCookieOf(r)).toBeUndefined();
    const body = r.body as { status: string; upgrade: LegacyOffer };
    expect(Object.keys(body).sort()).toEqual(["status", "upgrade"]);
    expect(body.status).toBe("second_factor_required");
    expect(Object.keys(body.upgrade).sort()).toEqual(["expires_at", "kdf", "mode", "upgrade_token"]);
    expect(body.upgrade.mode).toBe("schnorr-v1");
    const stored = await users(h).findOne({ username: "carol" });
    expect(stored?.["upgrade_token_hash"]).toBe(createHash("sha256").update(Buffer.from(body.upgrade.upgrade_token, "base64url")).digest("base64url"));
    const up = { upgrade_token: body.upgrade.upgrade_token, new: carolNew() };

    // The token alone grants nothing: without a session, or with another user's, it is the 401.
    expect((await h.post("/upgrade", up)).status).toBe(401);
    const dave = await h.post("/legacy/login", { username: "dave", password: DAVE_PASSWORD });
    expect(dave.status).toBe(200);
    expect((await h.post("/upgrade", up, { cookie: sessionCookieOf(dave) ?? "" })).status).toBe(401);
    expect((await users(h).findOne({ username: "carol" }))?.["mode"]).toBe("legacy-bcrypt");

    // Once the second factor has created Carol's session (OQ-18; here, written to the store as
    // the app's second-factor step would), the token migrates the account within its lifetime.
    const t = newSessionToken();
    await h.stores.sessions.create({
      tokenHash: t.hash,
      userId: String(stored?.["user_id"]),
      createdAt: h.clock.t,
      absoluteExpiresAt: h.clock.t + 3_600_000,
      idleExpiresAt: h.clock.t + 3_600_000,
    });
    h.clock.t += TOKEN_TTL_MS - 1000;
    const ok = await h.post("/upgrade", up, { cookie: `__Host-unsaid_session=${t.value}` });
    expect(ok.status).toBe(200);
    const after = await users(h).findOne({ username: "carol" });
    expect(after?.["mode"]).toBe("schnorr-v1");
    expect(after).not.toHaveProperty("legacy_hash");
    expect(after).not.toHaveProperty("upgrade_token_hash");
  });

  it("a reset drops the legacy hash and any upgrade token", async () => {
    const h = await legacyHarness();
    const { cookie, offer } = await legacyOk(h);
    expect((await h.post("/password/reset/request", { email: "carol@example.com" })).status).toBe(202);
    const mail = (await h.flushMail()).find((m) => m.kind === "reset_password");
    if (mail?.kind !== "reset_password") throw new Error("no reset mail");
    const token = new URLSearchParams(mail.link.split("#")[1]).get("t") ?? "";
    const done = await h.post("/password/reset/complete", { token, new: carolNew() });
    expect(done.status).toBe(200);
    const after = await users(h).findOne({ username: "carol" });
    expect(after?.["mode"]).toBe("schnorr-v1");
    expect(after).not.toHaveProperty("legacy_hash");
    expect(after).not.toHaveProperty("upgrade_token_hash");
    // The reset ended the session; the token is dead either way.
    const up = await h.post("/upgrade", { upgrade_token: offer.upgrade_token, new: carolNew() }, { cookie });
    expect(up.status).toBe(401);
  });

  it("checks the legacy option", async () => {
    const h = await harness();
    const base = { realm: "example.com", expectedOrigin: "https://example.com", serverSecret: "A".repeat(43), stores: h.stores };
    const mail = { verifyUrl: "https://example.com/v", resetUrl: "https://example.com/r", send: async () => undefined };
    for (const legacy of [
      { enabled: true, dummyCost: 3 },
      { enabled: true, dummyCost: 17 },
      { enabled: true, dummyCost: 4.5 },
      { enabled: true, dummyCost: "12" },
      { enabled: true, cost: 12 },
      { enabled: "yes" },
      // A cost without the route is a misconfiguration (D-060).
      { dummyCost: 10 },
      { enabled: false, dummyCost: 10 },
    ]) {
      expect(() => unsaidRouter({ ...base, mail, legacy } as unknown as UnsaidRouterOptions)).toThrow();
    }
    expect(() => unsaidRouter({ ...base, mail, legacy: { enabled: true, dummyCost: 10 } })).not.toThrow();
    expect(() => unsaidRouter({ ...base, mail, legacy: { enabled: false } })).not.toThrow();
  });
});

describe("the legacy route is opt-in and its bcrypt checks are capped (R3 I5, D-060)", () => {
  for (const [name, opts] of [
    ["without the legacy option", {}],
    ["with legacy.enabled: false", { legacy: { enabled: false } }],
  ] as const) {
    it(`${name}, /legacy/login is a plain 404 and the token form of /upgrade is the uniform 401`, async () => {
      const h = await harness(opts);
      await importLegacy(h, "carol", CAROL_HASH, "AwMDAwMDAwMDAwMDAwMDAw");
      const known = await legacyLogin(h, "carol", CAROL_PASSWORD);
      const unknown = await legacyLogin(h, "nobody", "x");
      expect(known.status).toBe(404);
      expect(unknown.status).toBe(404);
      // The same answer for a known and an unknown name, and no bcrypt or log line at all.
      expect(known.text).toBe(unknown.text);
      expect(h.logs.filter((e) => e.event === "legacy_login")).toHaveLength(0);

      // A session (Alice) cannot use the token form either.
      expect((await h.register("alice")).status).toBe(202);
      await h.activate("alice");
      const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
      const up = await h.post("/upgrade", { upgrade_token: "A".repeat(43), new: carolNew() }, { cookie });
      expect(up.status).toBe(401);
      expect(up.text).toBe(UNIFORM_401);
      expect(h.logs.at(-1)?.reason).toBe("legacy migration not enabled");
    });
  }

  it("answers the uniform 429 with Retry-After when 2 checks are in flight, for every username", async () => {
    let parked = 0;
    const entered: (() => void)[] = [];
    const release: (() => void)[] = [];
    const h = await harness({ legacy: { enabled: true, dummyCost: 4 } }, (s) => ({
      ...s,
      users: new Proxy(s.users, {
        get(t, prop) {
          if (prop === "findByUsername") {
            return async (username: string) => {
              const r = await t.findByUsername(username);
              if (parked < 2) {
                parked++;
                entered.shift()?.();
                await new Promise<void>((resolve) => release.push(resolve));
              }
              return r;
            };
          }
          const v: unknown = Reflect.get(t, prop, t);
          return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
        },
      }),
    }));
    await importLegacy(h, "carol", CAROL_HASH, "AwMDAwMDAwMDAwMDAwMDAw");
    await importLegacy(h, "dave", DAVE_HASH, "BAQEBAQEBAQEBAQEBAQEBA");
    // Two legacy logins hold both slots (parked inside the check, before bcrypt).
    const inside = [new Promise<void>((r) => entered.push(r)), new Promise<void>((r) => entered.push(r))];
    const a = legacyLogin(h, "carol", CAROL_PASSWORD, "198.51.100.1").then((r) => r);
    const b = legacyLogin(h, "dave", DAVE_PASSWORD, "198.51.100.2").then((r) => r);
    await Promise.all(inside);
    // A third, for a known or an unknown name, is refused at once, identically.
    for (const [u, p] of [
      ["carol", CAROL_PASSWORD],
      ["nobody", "x"],
    ] as const) {
      const r = await legacyLogin(h, u, p, "198.51.100.3");
      expect(r.status).toBe(429);
      expect(r.text).toBe('{"error":"rate_limited"}');
      expect(r.headers["retry-after"]).toBe("1");
    }
    expect(h.logs.at(-1)?.reason).toBe("legacy checks at capacity");
    for (const r of release) r();
    expect((await a).status).toBe(200);
    expect((await b).status).toBe(200);
    // The slots are free again.
    expect((await legacyLogin(h, "nobody", "x", "198.51.100.3")).status).toBe(401);
  });
});
