// Wrapped legacy records on the router (SPEC §9.6 instant wrapping, D-055, S18): `login/start`
// adds `bcrypt`, the proof is in the wrap transcript, the upgrade swap deletes `bcrypt`, a reset
// does too, and `wrap.maxAgeDays` ends the upgrade period. The tool itself, with the real client,
// is tested end to end in `tools/migrate-bcrypt/test/migrate.test.ts`.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { decodeUserRecord, deriveWrappedKeypair, prove, wrapLegacyRecord, type KeyPair } from "@unsaid/wasm/node";

import { KDF, REALM, T0, harness, key, sessionCookieOf, startMongo, stopMongo, type Harness, type LoginStart } from "./harness.js";
import { unsaidRouter, type UnsaidRouterOptions } from "../src/index.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const CAROL_PASSWORD = "correctbatteryhorsestapler";
const CAROL_HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const NEW_SALT = "BwcHBwcHBwcHBwcHBwcHBw";
const WRAP = "schnorr-bcrypt-wrap-v1";

interface WrapStart extends LoginStart {
  bcrypt?: { cost: number; salt: string };
}

/** Carol imported and wrapped, as `tools/migrate-bcrypt` leaves her. */
async function wrapHarness(opts: Partial<UnsaidRouterOptions> = {}): Promise<Harness> {
  const h = await harness(opts);
  const at = "2026-01-01T00:00:00Z";
  const legacy = {
    record_version: 1,
    mode: "legacy-bcrypt",
    username: "carol",
    user_id: "AwMDAwMDAwMDAwMDAwMDAw",
    legacy_hash: CAROL_HASH,
    email: "carol@example.com",
    status: "active",
    record_rev: 0,
    created_at: at,
    updated_at: at,
  };
  const wrapped = JSON.parse(wrapLegacyRecord(JSON.stringify(legacy), REALM, undefined, Math.floor(T0 / 1000))) as object;
  await h.db.collection("unsaid_users").insertOne(wrapped);
  return h;
}

function users(h: Harness) {
  return h.db.collection<Record<string, unknown>>("unsaid_users");
}

/** The client's wrap key: bcrypt of the password as typed, then the record's salt and kdf. */
function wrapKey(st: WrapStart, password = CAROL_PASSWORD): KeyPair {
  const b = st.bcrypt;
  if (b === undefined) throw new Error("no bcrypt in login/start");
  return deriveWrappedKeypair(password, b.cost, b.salt, REALM, "carol", st.salt, JSON.stringify(st.kdf));
}

function proof(k: KeyPair, purpose: "login" | "upgrade", st: { challenge_id: string; nonce: string }, record?: string, mode = WRAP) {
  const p = prove(k, purpose, record, REALM, "carol", mode, undefined, st.challenge_id, st.nonce);
  try {
    return { commitment: p.commitment, response: p.response };
  } finally {
    p.free();
  }
}

async function wrapLogin(h: Harness, password = CAROL_PASSWORD, mode = WRAP) {
  const st = (await h.start("carol")) as WrapStart;
  const k = wrapKey(st, password);
  try {
    return await h.post("/login/finish", { challenge_id: st.challenge_id, username: "carol", ...proof(k, "login", st, undefined, mode) });
  } finally {
    k.free();
  }
}

describe("wrapped records on the router (SPEC §9.6)", () => {
  it("login/start adds bcrypt; the wrap proof logs in; the upgrade swap deletes bcrypt", async () => {
    const h = await wrapHarness();
    const st = (await h.start("carol")) as WrapStart;
    expect(Object.keys(st).sort()).toEqual(["bcrypt", "challenge_id", "expires_at", "kdf", "mode", "nonce", "salt"]);
    const stored = await users(h).findOne({ username: "carol" });
    expect(st).toMatchObject({ mode: WRAP, salt: stored?.["salt"], kdf: KDF });
    expect(st.bcrypt).toEqual({ cost: 4, salt: (stored?.["bcrypt"] as { salt: string }).salt });
    // An unknown name and a schnorr-v1 account never carry bcrypt.
    expect(await h.start("nobody")).not.toHaveProperty("bcrypt");

    // The right password through bcrypt logs in, with an upgrade offer.
    const k = wrapKey(st);
    const ok = await h.post("/login/finish", { challenge_id: st.challenge_id, username: "carol", ...proof(k, "login", st) });
    expect(ok.status).toBe(200);
    const offer = (ok.body as { upgrade: { kdf: unknown; mode: string; challenge_id: string; nonce: string } }).upgrade;
    expect(offer).toMatchObject({ kdf: KDF, mode: "schnorr-v1" });
    const cookie = sessionCookieOf(ok) ?? "";

    // The upgrade proves the wrap key over the new schnorr-v1 record.
    const next = { salt: NEW_SALT, kdf: KDF, public_key: key(CAROL_PASSWORD, "carol", NEW_SALT).publicKey };
    const record = JSON.stringify(next);
    const up = await h.post("/upgrade", { challenge_id: offer.challenge_id, ...proof(k, "upgrade", offer, record), new: next }, { cookie });
    k.free();
    expect(up.status).toBe(200);
    const after = await users(h).findOne({ username: "carol" }, { projection: { _id: 0 } });
    expect(after).toMatchObject({ mode: "schnorr-v1", record_rev: 2, ...next });
    expect(after).not.toHaveProperty("bcrypt");
    expect(JSON.parse(decodeUserRecord(JSON.stringify(after)))).toEqual(after);
    // Plain schnorr-v1 from now on.
    const st2 = (await h.start("carol")) as WrapStart;
    expect(st2).not.toHaveProperty("bcrypt");
    expect((await h.login("carol", CAROL_PASSWORD)).status).toBe(200);
  });

  it("a wrong password, or the wrap key in the schnorr-v1 transcript, is the uniform 401", async () => {
    const h = await wrapHarness();
    for (const r of [await wrapLogin(h, "correctbatteryhorsestaple"), await wrapLogin(h, CAROL_PASSWORD, "schnorr-v1")]) {
      expect(r.status).toBe(401);
      expect(r.text).toBe(UNIFORM_401);
      expect(sessionCookieOf(r)).toBeUndefined();
    }
    expect((await users(h).findOne({ username: "carol" }))?.["mode"]).toBe(WRAP);
  });

  it("wrap.maxAgeDays ends the upgrade period; a reset then replaces the record", async () => {
    const h = await wrapHarness({ wrap: { maxAgeDays: 30 } });
    h.clock.t = T0 + 30 * 86_400_000 - 1_000;
    expect((await wrapLogin(h)).status).toBe(200);
    h.clock.t = T0 + 30 * 86_400_000;
    const late = await wrapLogin(h);
    expect(late.status).toBe(401);
    expect(late.text).toBe(UNIFORM_401);

    expect((await h.post("/password/reset/request", { email: "carol@example.com" })).status).toBe(202);
    const mail = (await h.flushMail()).find((m) => m.kind === "reset_password");
    if (mail?.kind !== "reset_password") throw new Error("no reset mail");
    const token = new URLSearchParams(mail.link.split("#")[1]).get("t") ?? "";
    const next = { salt: NEW_SALT, kdf: KDF, public_key: key(CAROL_PASSWORD, "carol", NEW_SALT).publicKey };
    expect((await h.post("/password/reset/complete", { token, new: next })).status).toBe(200);
    const after = await users(h).findOne({ username: "carol" });
    expect(after?.["mode"]).toBe("schnorr-v1");
    expect(after).not.toHaveProperty("bcrypt");
    expect((await h.login("carol", CAROL_PASSWORD)).status).toBe(200);
  });

  it("password/change/start answers a wrapped record with its bcrypt too", async () => {
    const h = await wrapHarness();
    const ok = await wrapLogin(h);
    const cookie = sessionCookieOf(ok) ?? "";
    const st = await h.post("/password/change/start", {}, { cookie });
    expect(st.status).toBe(200);
    expect(st.body).toMatchObject({ mode: WRAP, bcrypt: { cost: 4 } });
  });

  it("checks the wrap option", async () => {
    const h = await harness();
    const base = { realm: "example.com", expectedOrigin: "https://example.com", serverSecret: "A".repeat(43), stores: h.stores };
    const mail = { verifyUrl: "https://example.com/v", resetUrl: "https://example.com/r", send: async () => undefined };
    for (const wrap of [{ maxAgeDays: 0 }, { maxAgeDays: 1.5 }, { maxAgeDays: -1 }, { maxAgeDays: "180" }, { days: 180 }]) {
      expect(() => unsaidRouter({ ...base, mail, wrap } as unknown as UnsaidRouterOptions)).toThrow();
    }
    expect(() => unsaidRouter({ ...base, mail, wrap: { maxAgeDays: 1 } })).not.toThrow();
  });
});
