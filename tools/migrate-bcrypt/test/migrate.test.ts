// S18 "Done when" on the deployed path (SPEC §9.6 instant wrapping, D-055): a MongoDB of imported
// bcrypt users is migrated by this tool; every bcrypt hash is gone; each user logs in with their
// old password through the real `@unsaid/server` router and the real `@unsaid/client`; after one
// login every record is `schnorr-v1`.

import express, { type Express } from "express";
import { MongoClient, type Collection, type Db } from "mongodb";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, inject, it } from "vitest";
import * as wasm from "unsaid-wasm";

import { createUnsaidClient, type UnsaidClient, type WorkerLike } from "@unsaid/client";
import { mongoStores, unsaidRouter } from "@unsaid/server";
import { createEngine } from "../../../packages/client/src/engine";
import { serveEngine } from "../../../packages/client/src/rpc";
import { ACK_FLAG, REFUSAL, USAGE, migrateBcrypt, parseArgs, type UsersCollection } from "../migrate.mjs";

const REALM = "example.com";
const ORIGIN = "https://example.com";
const T0 = 1_800_000_000_000;

/** Imported users: published bcrypt vectors (cost 4) under all three accepted prefixes. */
const LEGACY = [
  { username: "carol", password: "correctbatteryhorsestapler", hash: "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie" },
  { username: "dave", password: "password", hash: "$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96" },
  { username: "erin", password: "correctbatteryhorsestapler", hash: "$2y$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie" },
] as const;
/**
 * A `$2x$` hash (crypt_blowfish's sign bug): refused by the strict decoder, so never wrapped.
 * Its body shares nothing with the others, so their digests can be searched for in the database.
 */
const FRANK_HASH = "$2x$04$" + "F".repeat(53);

let mongo: MongoClient;
let dbCounter = 0;

beforeAll(async () => {
  mongo = await MongoClient.connect(inject("mongoUri"));
});
afterAll(async () => {
  await mongo.close();
});

function userId(i: number): string {
  return Buffer.alloc(16, i).toString("base64url");
}

/** An Express app with the router on a fresh database holding the imported accounts. */
/** A user document as the tests read and write it. */
type UserDoc = Record<string, unknown>;

async function setup(): Promise<{ app: Express; db: Db; users: Collection<UserDoc>; clock: { t: number } }> {
  const db = mongo.db(`migrate_bcrypt_${process.pid}_${dbCounter++}`);
  const stores = mongoStores(db);
  await stores.ready;
  const clock = { t: T0 };
  const app = express();
  app.set("trust proxy", "loopback");
  app.use(
    "/unsaid",
    unsaidRouter({
      realm: REALM,
      expectedOrigin: ORIGIN,
      serverSecret: Buffer.alloc(32, 0x42).toString("base64url"),
      stores,
      mail: { verifyUrl: `${ORIGIN}/verify`, resetUrl: `${ORIGIN}/reset`, send: async () => undefined },
      legacy: { enabled: true, dummyCost: 4 },
      log: () => undefined,
      now: () => clock.t,
    }),
  );
  const users = db.collection<UserDoc>("unsaid_users");
  const at = "2026-01-01T00:00:00Z";
  const docs = [...LEGACY.map((u) => ({ ...u })), { username: "frank", password: "", hash: FRANK_HASH }].map((u, i) => ({
    record_version: 1,
    mode: "legacy-bcrypt",
    username: u.username,
    user_id: userId(i + 1),
    legacy_hash: u.hash,
    email: `${u.username}@example.com`,
    status: "active",
    record_rev: 0,
    created_at: at,
    updated_at: at,
  }));
  await users.insertMany(docs);
  return { app, db, users, clock };
}

/** Every value stored anywhere in the database, as one JSON text. */
async function wholeDb(db: Db): Promise<string> {
  const out: unknown[] = [];
  for (const c of await db.listCollections().toArray()) out.push(await db.collection(c.name).find({}).toArray());
  return JSON.stringify(out);
}

/** The engine (nodejs build) behind a real `MessageChannel`, as in a Web Worker. */
class InProcessWorker implements WorkerLike {
  readonly #main: MessagePort;
  readonly #inner: MessagePort;
  constructor() {
    const channel = new MessageChannel();
    this.#main = channel.port1;
    this.#inner = channel.port2;
    serveEngine(Promise.resolve(createEngine(wasm)), this.#inner);
    this.#inner.start();
    this.#main.start();
  }
  postMessage(message: unknown): void {
    this.#main.postMessage(message);
  }
  addEventListener(type: "message" | "error" | "messageerror", listener: (event: Event) => void): void {
    if (type === "message") this.#main.addEventListener("message", listener);
  }
  terminate(): void {
    this.#main.close();
    this.#inner.close();
  }
}

/** A real client whose `fetch` goes to the app through supertest, keeping the session cookie. */
function browser(app: Express): { client: UnsaidClient; paths: string[] } {
  let cookie: string | undefined;
  const paths: string[] = [];
  const fetch = async (input: string, init: RequestInit): Promise<Response> => {
    paths.push(input);
    const t = request(app).post(input).set("Origin", ORIGIN).set("Content-Type", "application/json");
    if (cookie !== undefined) t.set("Cookie", cookie);
    const r = await t.send(typeof init.body === "string" ? init.body : "");
    const raw = r.headers["set-cookie"] as unknown;
    const set = (Array.isArray(raw) ? (raw as string[]) : []).find((c) => c.startsWith("__Host-unsaid_session="));
    if (set !== undefined) cookie = set.split(";")[0];
    return new Response(r.text, { status: r.status, headers: { "Content-Type": "application/json" } });
  };
  const worker = new InProcessWorker();
  return { client: createUnsaidClient({ realm: REALM, fetch, worker: () => worker }), paths };
}

const run = (users: UsersCollection, apply: boolean, now = T0) =>
  migrateBcrypt({ users, wrapLegacyRecord: wasm.wrapLegacyRecord, realm: REALM, apply, now: () => now });

describe("tools/migrate-bcrypt (SPEC §9.6 instant wrapping)", () => {
  it("refuses to run without the acknowledgement, and parses strictly", () => {
    const base = ["--realm", REALM, "--uri", "mongodb://x", "--db", "app"];
    expect(parseArgs(["--apply", ...base])).toEqual({ ok: false, message: REFUSAL });
    expect(parseArgs(["--dry-run", ...base])).toEqual({ ok: false, message: REFUSAL });
    for (const bad of [
      [ACK_FLAG, ...base], // neither mode
      ["--apply", "--dry-run", ACK_FLAG, ...base], // both
      ["--apply", ACK_FLAG, "--uri", "mongodb://x", "--db", "app"], // no realm
      ["--apply", ACK_FLAG, ...base, "--realm", "other"], // repeated
      ["--apply", ACK_FLAG, ...base, "--force"], // unknown
      ["--apply", ACK_FLAG, "--realm", "--db", "app", "--uri", "x"], // missing value
    ]) {
      expect(parseArgs(bad)).toEqual({ ok: false, message: USAGE });
    }
    expect(parseArgs(["--apply", ACK_FLAG, ...base, "--prefix", "p_"])).toEqual({
      ok: true,
      options: { apply: true, realm: REALM, uri: "mongodb://x", db: "app", prefix: "p_", kdf: undefined },
    });
    expect(REFUSAL).toContain("lazy path");
  });

  it("migrates a database of bcrypt users; each logs in with the old password; hashes gone; schnorr-v1 after one login", async () => {
    const { app, db, users } = await setup();
    const before = await wholeDb(db);

    // Dry run: reports, writes nothing.
    const dry = await run(users, false);
    expect(dry).toEqual({
      scanned: 4,
      wrapped: 3,
      conflicts: 0,
      failed: [{ userId: userId(4), code: "internal_error" }],
      remainingHashes: 4,
    });
    expect(await wholeDb(db)).toBe(before);

    // Apply: three wrapped in place, the $2x$ record left for a reset.
    const done = await run(users, true);
    expect(done).toEqual({
      scanned: 4,
      wrapped: 3,
      conflicts: 0,
      failed: [{ userId: userId(4), code: "internal_error" }],
      remainingHashes: 1,
    });
    const all = await wholeDb(db);
    for (const u of LEGACY) {
      expect(all).not.toContain(u.hash);
      expect(all).not.toContain(u.hash.slice(29)); // not even the 31-character digest
      const r = await users.findOne({ username: u.username }, { projection: { _id: 0 } });
      expect(r).toMatchObject({ mode: "schnorr-bcrypt-wrap-v1", record_rev: 1, updated_at: "2027-01-15T08:00:00Z" });
      expect(r).toMatchObject({ bcrypt: { variant: u.hash.slice(1, 3), cost: 4, wrapped_at: "2027-01-15T08:00:00Z" } });
      expect(r).not.toHaveProperty("legacy_hash");
      // A valid record for the strict decoder (compare values: MongoDB appends `$set` fields).
      expect(JSON.parse(wasm.decodeUserRecord(JSON.stringify(r)))).toEqual(r);
    }
    expect(await users.findOne({ username: "frank" })).toMatchObject({ mode: "legacy-bcrypt", legacy_hash: FRANK_HASH });

    // A second run finds only the record it cannot wrap.
    expect(await run(users, true)).toMatchObject({ scanned: 1, wrapped: 0, remainingHashes: 1 });

    // Each user logs in with the old password: a wrap proof, then the transparent upgrade.
    for (const u of LEGACY) {
      const { client, paths } = browser(app);
      try {
        await expect(client.login({ username: u.username, password: u.password })).resolves.toEqual({ status: "ok" });
        expect(paths).toEqual(["/unsaid/login/start", "/unsaid/login/finish", "/unsaid/upgrade"]);
        const r = await users.findOne({ username: u.username }, { projection: { _id: 0 } });
        expect(r).toMatchObject({ mode: "schnorr-v1", record_rev: 2 });
        expect(r).not.toHaveProperty("bcrypt");
        // The next login is a plain schnorr-v1 proof, no offer.
        paths.length = 0;
        await expect(client.login({ username: u.username, password: u.password })).resolves.toEqual({ status: "ok" });
        expect(paths).toEqual(["/unsaid/login/start", "/unsaid/login/finish"]);
        // A wrong password is still refused.
        await expect(client.login({ username: u.username, password: "wrong" })).rejects.toMatchObject({
          code: "invalid_credentials",
        });
      } finally {
        client.close();
      }
    }
    // No trace of any migrated hash anywhere, and every migrated record is schnorr-v1.
    const end = await wholeDb(db);
    for (const u of LEGACY) expect(end).not.toContain(u.hash.slice(29));
    expect(await users.countDocuments({ mode: "schnorr-v1" })).toBe(3);
    expect(await users.countDocuments({ bcrypt: { $exists: true } })).toBe(0);
  });

  it("a record that changes during the run is skipped, not overwritten", async () => {
    const { users } = await setup();
    // Between the read and the write, a legacy login upgrades Carol (simulated).
    const racing: UsersCollection = {
      find: (f, o) => users.find(f, o),
      countDocuments: (f) => users.countDocuments(f),
      updateOne: async (filter, update) => {
        if ((filter as { user_id?: string }).user_id === userId(1)) {
          await users.updateOne({ user_id: userId(1) }, { $set: { record_rev: 1 } });
        }
        return users.updateOne(filter, update);
      },
    };
    const r = await run(racing, true);
    expect(r).toMatchObject({ wrapped: 2, conflicts: 1, remainingHashes: 2 });
    expect(await users.findOne({ user_id: userId(1) })).toMatchObject({ mode: "legacy-bcrypt", record_rev: 1 });
  });

  it("a wrapped account not upgraded in time no longer logs in", async () => {
    const { app, users, clock } = await setup();
    await run(users, true);
    clock.t = T0 + 180 * 86_400_000; // the router's default period, to the second
    const { client } = browser(app);
    try {
      await expect(
        client.login({ username: "carol", password: "correctbatteryhorsestapler" }),
      ).rejects.toMatchObject({ code: "invalid_credentials" });
      expect(await users.findOne({ username: "carol" })).toMatchObject({ mode: "schnorr-bcrypt-wrap-v1" });
    } finally {
      client.close();
    }
  });
});
