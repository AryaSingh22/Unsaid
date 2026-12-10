// The upgrade flow on the deployed path (SPEC §9.5, S16): an offer in `login/finish` for a record
// older than the router's default KDF, then `POST /upgrade` with purpose `upgrade`, with real
// proofs, MongoDB stores and sessions.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { prove, type KeyPair } from "@unsaid/wasm/node";

import {
  KDF,
  PASSWORD,
  REALM,
  SALT,
  WRONG,
  harness,
  key,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";
import type { UnsaidRouterOptions } from "../src/index.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
/** The raised default: one more Argon2 pass than `kdf_v1`. */
const KDF_V2 = { alg: "argon2id", m_kib: 19456, t: 3, p: 1 } as const;
const NEW_SALT = "BQUFBQUFBQUFBQUFBQUFBQ";

interface Offer {
  kdf: unknown;
  mode: string;
  challenge_id: string;
  nonce: string;
  expires_at: string;
}

interface NewRecord {
  salt: string;
  kdf: unknown;
  public_key: string;
}

/** Alice's password under a fresh salt and `KDF_V2`: the upgraded record. */
function upgraded(): NewRecord {
  return { salt: NEW_SALT, kdf: KDF_V2, public_key: key(PASSWORD, "alice", NEW_SALT, KDF_V2).publicKey };
}

/** An `upgrade` body proving with `k` over `offer` for `purpose`, carrying `wire` as `new`. */
function upgradeBody(
  k: KeyPair,
  offer: Offer,
  wire: NewRecord,
  purpose: "upgrade" | "change-password" | "login" = "upgrade",
): Record<string, unknown> {
  const signed = purpose === "login" ? undefined : JSON.stringify(wire);
  const p = prove(k, purpose, signed, REALM, "alice", "schnorr-v1", undefined, offer.challenge_id, offer.nonce);
  try {
    return { challenge_id: offer.challenge_id, commitment: p.commitment, response: p.response, new: wire };
  } finally {
    p.free();
  }
}

/** A router whose default KDF is `KDF_V2`, with Alice registered (kdf_v1) and active. */
async function raised(opts: Partial<UnsaidRouterOptions> = {}): Promise<Harness> {
  const h = await harness({ kdf: { default: KDF_V2 }, ...opts });
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  return h;
}

/** Logs Alice in with her password; returns the session cookie and the offer. */
async function login(h: Harness): Promise<{ cookie: string; offer: Offer }> {
  const r = await h.login("alice", PASSWORD);
  expect(r.status).toBe(200);
  const cookie = sessionCookieOf(r) ?? "";
  expect(cookie).not.toBe("");
  const body = r.body as { status: string; upgrade?: Offer };
  expect(body.status).toBe("ok");
  if (body.upgrade === undefined) throw new Error("no upgrade offer");
  return { cookie, offer: body.upgrade };
}

async function aliceRecord(h: Harness): Promise<Record<string, unknown>> {
  const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
  if (rec === null) throw new Error("no record");
  return rec;
}

describe("upgrade (SPEC §9.5)", () => {
  it("upgrades a record with older KDF params on login; the next login uses the new params", async () => {
    const h = await raised();
    const before = await aliceRecord(h);
    expect(before["kdf"]).toEqual(KDF);

    const { cookie, offer } = await login(h);
    expect(Object.keys(offer)).toEqual(["kdf", "mode", "challenge_id", "nonce", "expires_at"]);
    expect(offer).toMatchObject({ kdf: KDF_V2, mode: "schnorr-v1" });
    expect(offer.challenge_id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(offer.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(offer.expires_at).toBe("2027-01-15T08:01:00Z");

    const next = upgraded();
    const r = await h.post("/upgrade", upgradeBody(key(PASSWORD, "alice", SALT), offer, next), { cookie });
    expect(r.status).toBe(200);
    expect(r.text).toBe('{"status":"ok"}');
    // Sessions are kept: the password did not change.
    expect(sessionCookieOf(r)).toBeUndefined();
    expect((await h.get("/me", cookie)).status).toBe(200);

    expect(await aliceRecord(h)).toMatchObject({
      salt: NEW_SALT,
      kdf: KDF_V2,
      public_key: next.public_key,
      mode: "schnorr-v1",
      record_version: 1,
      status: "active",
      record_rev: (before["record_rev"] as number) + 1,
      user_id: before["user_id"],
      email: before["email"],
    });

    // The next login uses the new parameters and is offered nothing.
    const s = await h.start("alice");
    expect(s).toMatchObject({ salt: NEW_SALT, kdf: KDF_V2 });
    const again = await h.login("alice", PASSWORD);
    expect(again.status).toBe(200);
    expect(again.text).toBe('{"status":"ok"}');

    expect(h.logs.filter((e) => e.event === "upgrade").map((e) => [e.result, e.user_id])).toEqual([
      ["ok", before["user_id"]],
    ]);
    const logText = JSON.stringify(h.logs);
    for (const secret of [cookie.split("=")[1] ?? "", PASSWORD]) expect(logText).not.toContain(secret);
  });

  it("offers nothing for a current record, and nothing with second_factor_required", async () => {
    const h = await harness();
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");
    expect((await h.login("alice", PASSWORD)).text).toBe('{"status":"ok"}');
    expect(await h.db.collection("unsaid_challenges").countDocuments({})).toBe(0);

    const h2 = await raised({ onPrimaryAuthSuccess: async () => "require_second_factor" });
    expect((await h2.login("alice", PASSWORD)).text).toBe('{"status":"second_factor_required"}');
    expect(await h2.db.collection("unsaid_challenges").countDocuments({ purpose: "upgrade" })).toBe(0);
  });

  it("requires the session, before the challenge is consumed (OQ-10)", async () => {
    const h = await raised();
    const { cookie, offer } = await login(h);
    const body = upgradeBody(key(PASSWORD, "alice", SALT), offer, upgraded());
    expect((await h.post("/upgrade", body)).text).toBe(UNIFORM_401);
    expect((await h.post("/upgrade", body, { cookie: "__Host-unsaid_session=" + "A".repeat(43) })).status).toBe(401);
    // Bob's session cannot use Alice's offer.
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    const bob = sessionCookieOf(await h.login("bob", PASSWORD)) ?? "";
    expect((await h.post("/upgrade", body, { cookie: bob })).text).toBe(UNIFORM_401);
    // That consumed it; a fresh offer with Alice's session works.
    expect((await h.post("/upgrade", body, { cookie })).text).toBe(UNIFORM_401);
    const fresh = await login(h);
    const ok = await h.post("/upgrade", upgradeBody(key(PASSWORD, "alice", SALT), fresh.offer, upgraded()), {
      cookie: fresh.cookie,
    });
    expect(ok.status).toBe(200);
  });

  it("validates new first: below the default or the window is 400 and consumes nothing", async () => {
    const h = await raised();
    const { cookie, offer } = await login(h);
    const old = key(PASSWORD, "alice", SALT);
    const low = { salt: NEW_SALT, kdf: KDF, public_key: key(PASSWORD, "alice", NEW_SALT).publicKey };
    expect((await h.post("/upgrade", upgradeBody(old, offer, low), { cookie })).text).toBe(
      '{"error":"invalid_request"}',
    );
    const tooLow = { ...upgraded(), kdf: { ...KDF_V2, m_kib: 1024 } };
    expect((await h.post("/upgrade", upgradeBody(old, offer, tooLow), { cookie })).status).toBe(400);
    const withToken = { ...upgradeBody(old, offer, upgraded()), upgrade_token: "t" };
    expect((await h.post("/upgrade", withToken, { cookie })).status).toBe(400);
    // The challenge is still there.
    expect((await h.post("/upgrade", upgradeBody(old, offer, upgraded()), { cookie })).status).toBe(200);
  });

  it("only an upgrade proof of the old key over an upgrade challenge is accepted", async () => {
    const h = await raised();
    const old = key(PASSWORD, "alice", SALT);
    const before = await aliceRecord(h);

    // Purpose labels do not cross (SPEC §8.1).
    for (const purpose of ["login", "change-password"] as const) {
      const { cookie, offer } = await login(h);
      expect((await h.post("/upgrade", upgradeBody(old, offer, upgraded(), purpose), { cookie })).text).toBe(
        UNIFORM_401,
      );
    }
    // A wrong old password: the uniform 401, counted.
    {
      const { cookie, offer } = await login(h);
      const r = await h.post("/upgrade", upgradeBody(key(WRONG, "alice", SALT), offer, upgraded()), { cookie });
      expect(r.text).toBe(UNIFORM_401);
      expect(await h.db.collection("unsaid_attempts").findOne({ _id: "alice" as never })).toMatchObject({ failures: 1 });
    }
    // A login challenge or a change-password challenge is no upgrade challenge.
    {
      const { cookie } = await login(h);
      const s = await h.start("alice");
      const asOffer: Offer = { ...s, kdf: KDF_V2, mode: "schnorr-v1" };
      expect((await h.post("/upgrade", upgradeBody(old, asOffer, upgraded()), { cookie })).text).toBe(UNIFORM_401);
      const cs = (await h.post("/password/change/start", {}, { cookie })).body as Offer;
      expect((await h.post("/upgrade", upgradeBody(old, cs, upgraded()), { cookie })).text).toBe(UNIFORM_401);
    }
    // An upgrade challenge is no login challenge.
    {
      const { offer } = await login(h);
      const p = prove(old, "login", undefined, REALM, "alice", "schnorr-v1", undefined, offer.challenge_id, offer.nonce);
      const body = { challenge_id: offer.challenge_id, username: "alice", commitment: p.commitment, response: p.response };
      p.free();
      expect((await h.post("/login/finish", body)).text).toBe(UNIFORM_401);
    }

    const after = await aliceRecord(h);
    expect([after["public_key"], after["record_rev"]]).toEqual([before["public_key"], before["record_rev"]]);
    const reasons = h.logs.filter((e) => e.event === "upgrade").map((e) => e.result);
    expect(reasons.every((r) => r === "invalid_credentials")).toBe(true);
  });

  it("checks the kdf option", async () => {
    await expect(harness({ kdf: { default: { ...KDF_V2, x: 1 } as never } })).rejects.toThrow(
      "unknown option kdf.default.x",
    );
    await expect(harness({ kdf: { other: 1 } as never })).rejects.toThrow("unknown option kdf.other");
    // Outside the window (above the default ceiling).
    await expect(harness({ kdf: { default: { ...KDF_V2, t: 11 } } })).rejects.toThrow();
  });
});
