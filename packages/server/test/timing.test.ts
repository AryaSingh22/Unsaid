// Equal-work timing smoke test on the deployed path (SPEC §10.2, §10.3, R2 I1): the router over
// MongoDB, mirroring `crates/unsaid-server/tests/timing.rs`. Real and unknown users (and free vs
// taken email, free vs taken username and under vs over the mail cap for `register`, D-050,
// D-059, and an account's address vs an
// unknown one for `password/reset/request`, D-052) run interleaved; their medians must be within
// 10%. `login/finish` also compares a correct proof for a locked account (which issues an unlock
// token and queues the unlock mail) with a wrong one for a locked and for an active account
// (S33d, D-093). OPAQUE (SPEC §11, R4 M3, D-075, S33a): `/opaque/login/start` for an active, an unknown and
// a locked account (D-063: unknown and locked get opaque-ke's dummy record), and
// `/opaque/register/start` for a free and a taken name (R4 C1, D-066: a taken name gets a fake
// OPRF key).
//
// Runs in its own vitest pass (`vitest.timing.config.ts`), after the other files, so Argon2id
// work in parallel test files does not skew it.

import type { Server } from "node:http";
import { performance } from "node:perf_hooks";

import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  generateOpaqueServerSetup,
  normalizePassword,
  opaqueLoginStart,
  opaqueRegisterFinish,
  opaqueRegisterStart,
} from "@unsaid/wasm/node";

import {
  KDF,
  ORIGIN,
  PASSWORD,
  REALM,
  SALT,
  WRONG,
  finishBody,
  harness,
  key,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const RUNS = 400;
const WARMUP = 40;
const TOLERANCE = 0.1;

function median(xs: number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 === 1 ? (s[mid] ?? 0) : ((s[mid - 1] ?? 0) + (s[mid] ?? 0)) / 2;
}

/** Runs `a` and `b` interleaved (alternating which goes first) and returns both medians. */
async function compare(
  a: (i: number) => Promise<number>,
  b: (i: number) => Promise<number>,
): Promise<{ a: number; b: number; ratio: number }> {
  const ta: number[] = [];
  const tb: number[] = [];
  for (let i = 0; i < WARMUP + RUNS; i++) {
    const pair = i % 2 === 0 ? [a, b] : [b, a];
    const first = await pair[0]!(i);
    const second = await pair[1]!(i);
    if (i < WARMUP) continue;
    (pair[0] === a ? ta : tb).push(first);
    (pair[0] === a ? tb : ta).push(second);
  }
  const ma = median(ta);
  const mb = median(tb);
  return { a: ma, b: mb, ratio: Math.max(ma, mb) / Math.min(ma, mb) };
}

let h: Harness;
let server: Server;

/** Times one POST against a listening server; asserts the status outside the timed window. */
async function timed(path: string, body: unknown, status: number): Promise<number> {
  const t = request(server)
    .post(`/unsaid${path}`)
    .set("Origin", ORIGIN)
    .set("Content-Type", "application/json")
    .set("X-Forwarded-For", "203.0.113.7");
  const payload = JSON.stringify(body);
  const t0 = performance.now();
  const r = await t.send(payload);
  const dt = performance.now() - t0;
  expect(r.status).toBe(status);
  return dt;
}

describe("equal work on the deployed path (SPEC §10.2, §10.3)", () => {
  beforeAll(async () => {
    h = await harness({ rateLimit: { ip: { capacity: 1_000_000, periodSecs: 1 } } });
    server = h.app.listen(0);
    expect((await h.register("taken")).status).toBe(202);
    await h.activate("taken");
  });
  afterAll(() => new Promise<void>((done) => server.close(() => done())));

  // "taken" is a verified account (beforeAll), so the same name and address is "email taken" and
  // the same name with a fresh address is "username taken" (D-050). Free runs use a fresh name
  // and address each time; names and addresses have the same lengths on every path.
  const pk = () => key(WRONG, "taken", SALT).publicKey;
  const reg = (username: string, email: string) => ({ username, email, salt: SALT, kdf: KDF, public_key: pk() });
  const free = (i: number) => reg(`f${String(i).padStart(4, "0")}`, `f${String(i).padStart(4, "0")}@example.com`);

  it("register: free vs taken email", async () => {
    const r = await compare(
      (i) => timed("/register", free(i), 202),
      () => timed("/register", reg("taken", "taken@example.com"), 202),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("register: free vs taken username", async () => {
    const r = await compare(
      (i) => timed("/register", reg(`g${String(i).padStart(4, "0")}`, `g${String(i).padStart(4, "0")}@example.com`), 202),
      () => timed("/register", reg("taken", "other@example.com"), 202),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("register: under vs over the per-address mail cap (R3 I4, D-059)", async () => {
    // Both paths create a pending record; the capped one always uses the same address, so after
    // its first 3 runs (warmup) it replaces its own pending record and queues no mail. (The
    // taken paths above are over the cap too after their first 3 runs.)
    const r = await compare(
      (i) => timed("/register", reg(`h${String(i).padStart(4, "0")}`, `h${String(i).padStart(4, "0")}@example.com`), 202),
      (i) => timed("/register", reg(`c${String(i).padStart(4, "0")}`, "c0000@example.com"), 202),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("password/reset/request: known vs unknown address", async () => {
    // A new mail window per run (untimed), so the known address is never capped and always
    // issues a token (and queues a mail).
    const run = async (email: string) => {
      h.clock.t += 60 * 60 * 1000;
      return timed("/password/reset/request", { email }, 202);
    };
    const r = await compare(
      () => run("taken@example.com"),
      () => run("ghost@example.com"),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
    const mails = (await h.flushMail()).filter((m) => m.kind === "reset_password");
    expect(mails.length).toBe(WARMUP + RUNS);
  });

  it("login/start: real vs unknown user", async () => {
    const r = await compare(
      () => timed("/login/start", { username: "taken" }, 200),
      () => timed("/login/start", { username: "ghost" }, 200),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("login/finish: real vs unknown user (wrong proof, uniform 401)", async () => {
    const attempts = h.db.collection("unsaid_attempts");
    const finish = async (username: string) => {
      // Untimed: a fresh challenge, a proof from the wrong password, a cleared counter (so the
      // backoff never answers 429 instead of verifying).
      const s = await h.start(username);
      const body = finishBody(key(WRONG, username, s.salt, s.kdf), username, s);
      await attempts.deleteMany({});
      return timed("/login/finish", body, 401);
    };
    const r = await compare(
      () => finish("taken"),
      () => finish("ghost"),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("login/finish: locked + correct vs locked + wrong vs active + wrong (S33d, D-093)", async () => {
    // A locked account with the same name length as "taken" (untimed setup).
    expect((await h.register("lockd")).status).toBe(202);
    await h.activate("lockd");
    await h.db
      .collection("unsaid_users")
      .updateOne({ username: "lockd" }, { $set: { status: "locked" }, $inc: { record_rev: 1 } });
    const attempts = h.db.collection("unsaid_attempts");
    const finish = async (username: string, password: string) => {
      // Untimed: a new reset mail window (so the correct proof for the locked account always
      // issues a token and queues the unlock mail), a fresh challenge, a cleared counter.
      h.clock.t += 60 * 60 * 1000;
      const s = await h.start(username);
      const body = finishBody(key(password, username, s.salt, s.kdf), username, s);
      await attempts.deleteMany({});
      return timed("/login/finish", body, 401);
    };
    const unlockMails = async () => (await h.flushMail()).filter((m) => m.kind === "unlock_account").length;
    const before = await unlockMails();
    const lockedCorrect = () => finish("lockd", PASSWORD);
    const vsLockedWrong = await compare(lockedCorrect, () => finish("lockd", WRONG));
    expect(vsLockedWrong.ratio, `locked + correct vs locked + wrong: ${JSON.stringify(vsLockedWrong)}`).toBeLessThan(
      1 + TOLERANCE,
    );
    const vsActiveWrong = await compare(lockedCorrect, () => finish("taken", WRONG));
    expect(vsActiveWrong.ratio, `locked + correct vs active + wrong: ${JSON.stringify(vsActiveWrong)}`).toBeLessThan(
      1 + TOLERANCE,
    );
    // Every correct locked run really took the issuing path.
    expect((await unlockMails()) - before).toBe(2 * (WARMUP + RUNS));
  });
});

describe("equal work on the OPAQUE start routes (SPEC §11, R4 M3, D-075)", () => {
  // Names of one length on every path. The request messages do not depend on the name, so one
  // of each kind is reused for every run.
  const ACTIVE = "oactive";
  const LOCKED = "olocked";
  const UNKNOWN = "oghost1";
  const FREE = "ofree00";
  let loginRequest: string;
  let registerRequest: string;

  beforeAll(async () => {
    const setup = Buffer.from(generateOpaqueServerSetup()).toString("base64url");
    h = await harness({ rateLimit: { ip: { capacity: 1_000_000, periodSecs: 1 } }, opaqueServerSetup: setup });
    server = h.app.listen(0);
    const pw = normalizePassword(PASSWORD);
    try {
      for (const username of [ACTIVE, LOCKED]) {
        const reg = opaqueRegisterStart(pw);
        const r = await h.post("/opaque/register/start", { username, request: reg.message });
        expect(r.status).toBe(200);
        const upload = opaqueRegisterFinish(reg, pw, REALM, username, (r.body as { response: string }).response);
        const fin = await h.post("/opaque/register/finish", { username, email: `${username}@example.com`, upload });
        expect(fin.status).toBe(202);
        await h.activate(username);
      }
      loginRequest = opaqueLoginStart(pw).message;
      registerRequest = opaqueRegisterStart(pw).message;
    } finally {
      pw.free();
    }
    // Locked as the router locks (SPEC §10.4): status and revision, nothing else.
    await h.db
      .collection("unsaid_users")
      .updateOne({ username: LOCKED }, { $set: { status: "locked" }, $inc: { record_rev: 1 } });
  });
  afterAll(() => new Promise<void>((done) => server.close(() => done())));

  /** One timed `opaque/login/start`; the counter is cleared first (untimed), as for `login/finish`. */
  const loginStart = async (username: string) => {
    await h.db.collection("unsaid_attempts").deleteMany({});
    return timed("/opaque/login/start", { username, request: loginRequest }, 200);
  };

  it("opaque/login/start: active vs unknown user", async () => {
    const r = await compare(
      () => loginStart(ACTIVE),
      () => loginStart(UNKNOWN),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });

  it("opaque/login/start: active vs locked user", async () => {
    const r = await compare(
      () => loginStart(ACTIVE),
      () => loginStart(LOCKED),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
    // The locked account stayed locked and was never unlocked by a start.
    expect(await h.db.collection("unsaid_users").findOne({ username: LOCKED })).toMatchObject({ status: "locked" });
  });

  it("opaque/register/start: free vs taken name", async () => {
    const r = await compare(
      () => timed("/opaque/register/start", { username: FREE, request: registerRequest }, 200),
      () => timed("/opaque/register/start", { username: ACTIVE, request: registerRequest }, 200),
    );
    expect(r.ratio, JSON.stringify(r)).toBeLessThan(1 + TOLERANCE);
  });
});
