// S33a "Done when" for the operator tool (SPEC §10.2, §9.6, D-061, D-090): on a MongoDB written
// by the real `@unsaid/server` router, the tool lists exactly the records on an old `kdf` or mode
// and the wrapped records past their period; a dry run writes nothing; `--apply` locks exactly
// those records, ends their sessions, and the router then refuses their logins.
//
// The router harness of `packages/server/test` is reused (real proofs, a manual clock).

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as wasm from "unsaid-wasm";
import type { Collection, Db } from "mongodb";

import {
  PASSWORD,
  REALM,
  T0,
  harness,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
} from "../../../packages/server/test/harness.js";
import {
  DEFAULT_WRAP_MAX_AGE_DAYS,
  USAGE,
  forceReset,
  parseArgs,
  type Criteria,
  type UsersCollection,
} from "../force-reset.mjs";

beforeAll(startMongo);
afterAll(stopMongo);

const DAY_MS = 86_400_000;
const KDF_V1 = { alg: "argon2id", m_kib: 19456, t: 2, p: 1 } as const;
/** A raised default: every `kdf_v1` record is now older than it. */
const KDF_STRONG = { alg: "argon2id", m_kib: 65536, t: 3, p: 1 } as const;
/** Any valid point (the Ristretto255 base point): these records never log in. */
const PK = Buffer.from("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76", "hex").toString("base64url");
const SALT = "AQIDBAUGBwgJCgsMDQ4PEA";
const OPAQUE_SETUP = Buffer.from(wasm.generateOpaqueServerSetup()).toString("base64url");

/** RFC 3339 in whole seconds. */
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const uid = (i: number) => Buffer.alloc(16, i).toString("base64url");

/** A record inserted as an importer or an older router would have left it. */
function doc(i: number, username: string, fields: Record<string, unknown>): Record<string, unknown> {
  return {
    record_version: 1,
    mode: "schnorr-v1",
    username,
    user_id: uid(i),
    salt: SALT,
    kdf: KDF_STRONG,
    public_key: PK,
    email: `${username}@example.com`,
    status: "active",
    record_rev: 0,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...fields,
  };
}

function wrap(i: number, username: string, wrappedAtMs: number, kdf: unknown = KDF_STRONG): Record<string, unknown> {
  return doc(i, username, {
    mode: "schnorr-bcrypt-wrap-v1",
    kdf,
    bcrypt: { variant: "2b", cost: 4, salt: "EGdrhbKUv8Oc9vGiXX0HQA", wrapped_at: at(wrappedAtMs) },
  });
}

async function opaqueRegister(h: Harness, username: string): Promise<void> {
  const pw = wasm.normalizePassword(PASSWORD);
  try {
    const reg = wasm.opaqueRegisterStart(pw);
    const r = await h.post("/opaque/register/start", { username, request: reg.message });
    expect(r.status).toBe(200);
    const upload = wasm.opaqueRegisterFinish(reg, pw, REALM, username, (r.body as { response: string }).response);
    expect((await h.post("/opaque/register/finish", { username, email: `${username}@example.com`, upload })).status).toBe(202);
  } finally {
    pw.free();
  }
}

/** Every value stored anywhere in the database, as one JSON text. */
async function wholeDb(db: Db): Promise<string> {
  const out: unknown[] = [];
  for (const c of (await db.listCollections().toArray()).sort((a, b) => a.name.localeCompare(b.name))) {
    out.push(await db.collection(c.name).find({}, { sort: { _id: 1 } }).toArray());
  }
  return JSON.stringify(out);
}

interface World {
  h: Harness;
  users: Collection;
  sessions: Collection;
  aliceCookie: string;
}

/**
 * The router's database with: alice (`kdf_v1`, registered and logged in through the router),
 * bob (strong `kdf`), carol (wrapped 200 days ago), dave (wrapped 10 days ago), edge180 and
 * edge179 (wrapped exactly 180 days and 180 days minus one second ago), erin (`legacy-bcrypt`),
 * frank (`opaque-v1`, through the router), gina (pending, `kdf_v1`), hank (locked, `kdf_v1`) and
 * ivan (a record that does not decode).
 */
async function world(): Promise<World> {
  const h = await harness({ opaqueServerSetup: OPAQUE_SETUP });
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  const login = await h.login("alice", PASSWORD);
  expect(login.status).toBe(200);
  const aliceCookie = sessionCookieOf(login);
  if (aliceCookie === undefined) throw new Error("no session cookie");
  await opaqueRegister(h, "frank");
  await h.activate("frank");

  const users = h.db.collection("unsaid_users");
  await users.insertMany([
    doc(2, "bob", {}),
    wrap(3, "carol", T0 - 200 * DAY_MS),
    wrap(4, "dave", T0 - 10 * DAY_MS),
    wrap(5, "edge180", T0 - DEFAULT_WRAP_MAX_AGE_DAYS * DAY_MS),
    wrap(6, "edge179", T0 - DEFAULT_WRAP_MAX_AGE_DAYS * DAY_MS + 1000),
    doc(7, "erin", {
      mode: "legacy-bcrypt",
      salt: undefined,
      kdf: undefined,
      public_key: undefined,
      legacy_hash: "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie",
    }),
    doc(8, "gina", { kdf: KDF_V1, status: "pending_verification" }),
    doc(9, "hank", { kdf: KDF_V1, status: "locked" }),
    doc(10, "ivan", { kdf: { alg: "argon2id", m_kib: "lots", t: 2, p: 1 } }),
  ].map((d) => Object.fromEntries(Object.entries(d).filter(([, v]) => v !== undefined))));
  // Bob has a session too (never selected, so it must survive).
  await h.stores.sessions.create({
    tokenHash: Buffer.alloc(32, 7).toString("base64url"),
    userId: uid(2),
    createdAt: T0,
    absoluteExpiresAt: T0 + DAY_MS,
    idleExpiresAt: T0 + DAY_MS,
  });
  const sessions = h.db.collection("unsaid_sessions");
  return { h, users, sessions, aliceCookie };
}

const criteria = (c: Partial<Criteria> = {}): Criteria => ({
  kdfBelow: KDF_STRONG,
  modes: ["legacy-bcrypt"],
  olderThanDays: undefined,
  wrapMaxAgeDays: DEFAULT_WRAP_MAX_AGE_DAYS,
  ...c,
});

const run = (w: World, apply: boolean, c: Criteria = criteria(), now = T0) =>
  forceReset({ users: w.users, sessions: w.sessions, decodeUserRecord: wasm.decodeUserRecord, criteria: c, apply, now: () => now });

const ids = (r: { selected: { userId: string }[] }) => r.selected.map((s) => s.userId).sort();

describe("tools/force-reset (SPEC §10.2, §9.6)", () => {
  it("parses strictly", () => {
    const base = ["--uri", "mongodb://x", "--db", "app"];
    for (const bad of [
      [] as string[],
      ["--db", "app"], // no uri
      [...base, "--apply", "--apply"], // repeated
      [...base, "--force"], // unknown
      [...base, "--kdf-below", '{"alg":"argon2id","m_kib":65536,"t":3}'], // a cost missing
      [...base, "--kdf-below", '{"alg":"argon2i","m_kib":65536,"t":3,"p":1}'],
      [...base, "--kdf-below", '{"alg":"argon2id","m_kib":0,"t":3,"p":1}'],
      [...base, "--kdf-below", '{"alg":"argon2id","m_kib":1.5,"t":3,"p":1,"x":1}'],
      [...base, "--kdf-below", "not json"],
      [...base, "--mode", "schnorr-v2"],
      [...base, "--mode", "legacy-bcrypt,legacy-bcrypt"],
      [...base, "--mode", ""],
      [...base, "--older-than-days", "30"], // an age filter with nothing to filter
      [...base, "--mode", "legacy-bcrypt", "--older-than-days", "030"],
      [...base, "--mode", "legacy-bcrypt", "--older-than-days", "-1"],
      [...base, "--wrap-max-age-days", "0"],
      [...base, "--wrap-max-age-days", "36501"],
    ]) {
      expect(parseArgs(bad), JSON.stringify(bad)).toEqual({ ok: false, message: USAGE });
    }
    expect(parseArgs(base)).toEqual({
      ok: true,
      options: {
        apply: false,
        uri: "mongodb://x",
        db: "app",
        prefix: "unsaid_",
        criteria: { kdfBelow: undefined, modes: [], olderThanDays: undefined, wrapMaxAgeDays: 180 },
      },
    });
    expect(
      parseArgs([
        ...base,
        "--apply",
        "--prefix",
        "p_",
        "--kdf-below",
        JSON.stringify(KDF_STRONG),
        "--mode",
        "legacy-bcrypt,schnorr-bcrypt-wrap-v1",
        "--older-than-days",
        "0",
        "--wrap-max-age-days",
        "90",
      ]),
    ).toEqual({
      ok: true,
      options: {
        apply: true,
        uri: "mongodb://x",
        db: "app",
        prefix: "p_",
        criteria: { kdfBelow: KDF_STRONG, modes: ["legacy-bcrypt", "schnorr-bcrypt-wrap-v1"], olderThanDays: 0, wrapMaxAgeDays: 90 },
      },
    });
  });

  it("lists the right records and writes nothing (dry run)", async () => {
    const w = await world();
    const before = await wholeDb(w.h.db);

    const r = await run(w, false);
    expect(r.scanned).toBe(9); // alice bob carol dave edge180 edge179 erin frank ivan (not gina, hank)
    expect(r.selected).toEqual(
      expect.arrayContaining([
        { userId: expect.any(String), mode: "schnorr-v1", reasons: ["kdf"] }, // alice
        { userId: uid(3), mode: "schnorr-bcrypt-wrap-v1", reasons: ["wrap_expired"] },
        { userId: uid(5), mode: "schnorr-bcrypt-wrap-v1", reasons: ["wrap_expired"] },
        { userId: uid(7), mode: "legacy-bcrypt", reasons: ["mode"] },
      ]),
    );
    expect(r.selected).toHaveLength(4);
    expect(r.byMode).toEqual({ "schnorr-v1": 1, "schnorr-bcrypt-wrap-v1": 2, "legacy-bcrypt": 1 });
    expect(r.byReason).toEqual({ kdf: 1, mode: 1, wrap_expired: 2 });
    expect(r.failed).toEqual([{ userId: uid(10), code: "internal_error" }]);
    expect(r.sessions).toBe(1); // alice's
    expect(r).toMatchObject({ locked: 0, conflicts: 0 });
    expect(await wholeDb(w.h.db)).toBe(before);

    // A raised kdf selects dave's kdf_v1 wrap too; the wrap period is the operator's.
    const more = await run(w, false, criteria({ modes: ["schnorr-bcrypt-wrap-v1"], wrapMaxAgeDays: 5 }));
    expect(more.selected.find((s) => s.userId === uid(4))).toEqual({
      userId: uid(4),
      mode: "schnorr-bcrypt-wrap-v1",
      reasons: ["mode", "wrap_expired"],
    });
    expect(more.selected).toHaveLength(5); // alice, carol, dave, edge180, edge179 (not erin)
    // An age filter keeps only records not written for that long (alice registered at T0;
    // erin was imported long before); the wrap period is not filtered by it.
    const aged = await run(w, false, criteria({ olderThanDays: 30 }));
    expect(ids(aged)).toEqual([uid(3), uid(5), uid(7)].sort());
    const later = await run(w, false, criteria({ olderThanDays: 30 }), T0 + 30 * DAY_MS);
    expect(later.selected.map((s) => s.reasons.join())).toContain("kdf");
    expect(later.selected).toHaveLength(5); // + alice, + edge179 now past 180 days
    // No criteria but the wrap period: only the expired wraps.
    expect(ids(await run(w, false, criteria({ kdfBelow: undefined, modes: [] })))).toEqual([uid(3), uid(5)].sort());
    expect(await wholeDb(w.h.db)).toBe(before);
  });

  it("--apply locks exactly the selected records, ends their sessions, and the router refuses them", async () => {
    const w = await world();
    const unselected = ["bob", "dave", "edge179", "frank", "gina", "hank", "ivan"];
    const keep = await w.users.find({ username: { $in: unselected } }, { projection: { _id: 0 } }).toArray();
    const aliceBefore = await w.users.findOne({ username: "alice" });
    expect(aliceBefore).toMatchObject({ status: "active" });

    const now = T0; // edge179 is one second short of its period at T0
    const r = await run(w, true, criteria(), now);
    expect(r).toMatchObject({ scanned: 9, locked: 4, conflicts: 0, sessions: 1 });
    expect(ids(r)).toEqual([aliceBefore?.["user_id"] as string, uid(3), uid(5), uid(7)].sort());

    for (const name of ["alice", "carol", "edge180", "erin"]) {
      // Without the router's bookkeeping fields, which are not part of the SPEC §7 record.
      const rec = await w.users.findOne({ username: name }, { projection: { _id: 0, last_register_attempt: 0 } });
      const rev = name === "alice" ? (aliceBefore?.["record_rev"] as number) + 1 : 1;
      expect(rec, name).toMatchObject({ status: "locked", record_rev: rev, updated_at: at(now) });
      // Still a valid record for the strict decoder (MongoDB appends `$set` fields).
      expect(JSON.parse(wasm.decodeUserRecord(JSON.stringify(rec)))).toEqual(rec);
    }
    expect(await w.users.find({ username: { $in: unselected } }, { projection: { _id: 0 } }).toArray()).toEqual(keep);
    expect(await w.sessions.countDocuments({ user_id: aliceBefore?.["user_id"] })).toBe(0);
    expect(await w.sessions.countDocuments({ user_id: uid(2) })).toBe(1); // bob's survives

    // The router: alice's old cookie is dead, her correct password is the uniform 401, and a
    // reset (the only way back, SPEC §9.4) still mails her.
    expect((await w.h.get("/me", w.aliceCookie)).status).toBe(401);
    w.h.clock.t = now;
    const login = await w.h.login("alice", PASSWORD);
    expect(login.status).toBe(401);
    expect(login.text).toBe('{"error":"invalid_credentials"}');
    expect((await w.h.post("/password/reset/request", { email: "alice@example.com" })).status).toBe(202);
    expect((await w.h.flushMail()).filter((m) => m.kind === "reset_password" && m.to === "alice@example.com")).toHaveLength(1);

    // A second run finds nothing left to do.
    const again = await run(w, true, criteria(), now);
    expect(again).toMatchObject({ scanned: 5, locked: 0, selected: [], sessions: 0 });
  });

  it("a record that changes during the run is skipped and keeps its sessions", async () => {
    const w = await world();
    const alice = await w.users.findOne({ username: "alice" });
    const aliceId = alice?.["user_id"] as string;
    // Between the read and the write, alice changes her password (simulated: a revision bump).
    const racing: UsersCollection = {
      find: (f, o) => w.users.find(f, o),
      updateOne: async (filter, update) => {
        if ((filter as { user_id?: string }).user_id === aliceId) {
          await w.users.updateOne({ user_id: aliceId }, { $inc: { record_rev: 1 } });
        }
        return w.users.updateOne(filter, update);
      },
    };
    const r = await forceReset({
      users: racing,
      sessions: w.sessions,
      decodeUserRecord: wasm.decodeUserRecord,
      criteria: criteria(),
      apply: true,
      now: () => T0,
    });
    expect(r).toMatchObject({ locked: 3, conflicts: 1, sessions: 0 });
    expect(ids(r)).not.toContain(aliceId);
    expect(await w.users.findOne({ user_id: aliceId })).toMatchObject({ status: "active" });
    expect(await w.sessions.countDocuments({ user_id: aliceId })).toBe(1);
  });
});
