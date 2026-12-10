// Test harness: an in-memory MongoDB, an Express app with the router mounted, a manual clock,
// a log collector, and a real client (the WASM client functions) that makes real proofs.

import express, { type Express } from "express";
import { MongoClient, type Db } from "mongodb";
import request from "supertest";
import { inject } from "vitest";
import { deriveKeypair, normalizePassword, prove, type KeyPair } from "@unsaid/wasm/node";

import {
  mongoStores,
  requireSession,
  unsaidRouter,
  type MongoStores,
  type UnsaidLogEvent,
  type UnsaidStores,
  type UnsaidMail,
  type UnsaidRouter,
  type UnsaidRouterOptions,
} from "../src/index.js";

export const REALM = "example.com";
export const ORIGIN = "https://example.com";
export const SECRET_BYTES = Buffer.alloc(32, 0x42);
export const SECRET = SECRET_BYTES.toString("base64url");
export const KDF = { alg: "argon2id", m_kib: 19456, t: 2, p: 1 };
export const SALT = "AQIDBAUGBwgJCgsMDQ4PEA";
export const PASSWORD = "correct horse battery staple";
export const WRONG = "incorrect horse battery staple";
export const T0 = 1_800_000_000_000;
export const VERIFY_URL = `${ORIGIN}/verify`;
export const RESET_URL = `${ORIGIN}/reset`;

let client: MongoClient | undefined;
let dbCounter = 0;

/** Connects to the MongoDB that `global-setup.ts` started. */
export async function startMongo(): Promise<void> {
  client = await MongoClient.connect(inject("mongoUri"));
}

export async function stopMongo(): Promise<void> {
  await client?.close();
}

/** Keys by (password, salt): Argon2id is slow, so each is derived once. */
const keys = new Map<string, KeyPair>();
export function key(password: string, username: string, salt: string, kdf: unknown = KDF): KeyPair {
  const id = `${password}|${username}|${salt}|${JSON.stringify(kdf)}`;
  let k = keys.get(id);
  if (k === undefined) {
    const pw = normalizePassword(password);
    try {
      k = deriveKeypair(pw, REALM, username, salt, JSON.stringify(kdf));
    } finally {
      pw.free();
    }
    keys.set(id, k);
  }
  return k;
}

export interface LoginStart {
  challenge_id: string;
  nonce: string;
  salt: string;
  kdf: unknown;
  mode: string;
  expires_at: string;
}

/** A `login/finish` body with a real proof; also returns the proof's `response`. */
export function finishBody(k: KeyPair, username: string, start: LoginStart): Record<string, string> {
  const p = prove(k, "login", undefined, REALM, username, "schnorr-v1", undefined, start.challenge_id, start.nonce);
  try {
    return { challenge_id: start.challenge_id, username, commitment: p.commitment, response: p.response };
  } finally {
    p.free();
  }
}

export interface Harness {
  app: Express;
  unsaid: UnsaidRouter;
  db: Db;
  stores: MongoStores;
  logs: UnsaidLogEvent[];
  /** Every mail handed to `mail.send`, in order. Call `flushMail()` first. */
  mails: UnsaidMail[];
  flushMail(): Promise<UnsaidMail[]>;
  /** Unix ms; tests move it. */
  clock: { t: number };
  post(path: string, body: unknown, opts?: { ip?: string; cookie?: string }): request.Test;
  get(path: string, cookie?: string): request.Test;
  register(username: string, password?: string, salt?: string, email?: string): Promise<request.Response>;
  /** The token of the newest verification mail for `username`. */
  tokenFor(username: string): Promise<string>;
  /** Verifies `username` through `POST /verify` with its newest mailed token. */
  activate(username: string): Promise<void>;
  start(username: string, ip?: string): Promise<LoginStart>;
  login(username: string, password: string, opts?: { cookie?: string }): Promise<request.Response>;
}

/**
 * `wrapStores` lets a test interpose on the Mongo stores the router gets (race tests park a store
 * call; failure tests make one throw). `stores` on the harness stays the unwrapped Mongo stores.
 */
export async function harness(
  opts: Partial<UnsaidRouterOptions> = {},
  wrapStores?: (stores: MongoStores) => UnsaidStores,
): Promise<Harness> {
  if (client === undefined) throw new Error("startMongo() first");
  const db = client.db(`unsaid_test_${process.pid}_${dbCounter++}`);
  const stores = mongoStores(db);
  await stores.ready;
  const logs: UnsaidLogEvent[] = [];
  const mails: UnsaidMail[] = [];
  const clock = { t: T0 };
  const unsaid = unsaidRouter({
    realm: REALM,
    expectedOrigin: ORIGIN,
    serverSecret: SECRET,
    stores: wrapStores === undefined ? stores : wrapStores(stores),
    mail: {
      verifyUrl: VERIFY_URL,
      resetUrl: RESET_URL,
      send: async (m) => {
        mails.push(m);
      },
    },
    log: (e) => logs.push(e),
    now: () => clock.t,
    ...opts,
  });
  const app = express();
  app.set("trust proxy", "loopback");
  app.use("/unsaid", unsaid);
  app.get("/me", requireSession(), (req, res) => {
    res.json({ userId: req.unsaidSession?.userId });
  });
  app.post("/logout", async (req, res) => {
    await unsaid.revokeSession(req, res);
    res.status(204).end();
  });

  const post = (path: string, body: unknown, o: { ip?: string; cookie?: string } = {}) => {
    const t = request(app)
      .post(`/unsaid${path}`)
      .set("Origin", ORIGIN)
      .set("Content-Type", "application/json")
      .set("X-Forwarded-For", o.ip ?? "203.0.113.7");
    if (o.cookie !== undefined) t.set("Cookie", o.cookie);
    return t.send(typeof body === "string" ? body : JSON.stringify(body));
  };
  const get = (path: string, cookie?: string) => {
    const t = request(app).get(path);
    if (cookie !== undefined) t.set("Cookie", cookie);
    return t;
  };
  const register = async (username: string, password = PASSWORD, salt = SALT, email = `${username}@example.com`) => {
    const k = key(password, username, salt);
    return post("/register", {
      username,
      email,
      salt,
      kdf: KDF,
      public_key: k.publicKey,
    });
  };
  const flushMail = async () => {
    await unsaid.mailIdle();
    return mails;
  };
  const tokenFor = async (username: string) => {
    await flushMail();
    const m = mails.filter((x) => x.kind === "verify_email" && x.username === username).at(-1);
    if (m?.kind !== "verify_email") throw new Error("tokenFor: no verification mail");
    const prefix = `${VERIFY_URL}#t=`;
    if (!m.link.startsWith(prefix)) throw new Error("tokenFor: unexpected link");
    return m.link.slice(prefix.length);
  };
  const activate = async (username: string) => {
    const r = await post("/verify", { token: await tokenFor(username) });
    if (r.status !== 200) throw new Error(`activate: verify answered ${r.status}`);
  };
  const start = async (username: string, ip?: string) => {
    const r = await post("/login/start", { username }, ip === undefined ? {} : { ip });
    if (r.status !== 200) throw new Error(`login/start answered ${r.status}`);
    return r.body as LoginStart;
  };
  const login = async (username: string, password: string, o: { cookie?: string } = {}) => {
    const s = await start(username);
    return post("/login/finish", finishBody(key(password, username, s.salt, s.kdf), username, s), o);
  };
  return { app, unsaid, db, stores, logs, mails, flushMail, clock, post, get, register, tokenFor, activate, start, login };
}

/** The `name=value` of the session `Set-Cookie`, or `undefined`. */
export function sessionCookieOf(res: request.Response): string | undefined {
  const raw = res.headers["set-cookie"] as unknown;
  const list = Array.isArray(raw) ? (raw as string[]) : typeof raw === "string" ? [raw] : [];
  const c = list.find((x) => x.startsWith("__Host-unsaid_session="));
  return c?.split(";")[0];
}
