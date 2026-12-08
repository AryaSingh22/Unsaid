// Equal-work timing smoke test on the deployed path (SPEC §10.2, §10.3, R2 I1): the router over
// MongoDB, mirroring `crates/unsaid-server/tests/timing.rs`. Real and unknown users (and free vs
// taken email, free vs taken username and under vs over the mail cap for `register`, D-050,
// D-059, and an account's address vs an
// unknown one for `password/reset/request`, D-052) run interleaved; their medians must be within
// 10%.
//
// Runs in its own vitest pass (`vitest.timing.config.ts`), after the other files, so Argon2id
// work in parallel test files does not skew it.

import type { Server } from "node:http";
import { performance } from "node:perf_hooks";

import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { KDF, ORIGIN, SALT, WRONG, finishBody, harness, key, startMongo, stopMongo, type Harness } from "./harness.js";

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
});
