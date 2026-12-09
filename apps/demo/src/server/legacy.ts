/**
 * The attack lab's "legacy" site (SPEC §14, S22, D-070): the usual way of doing password login,
 * here so the lab can show it next to Unsaid. The browser POSTs `{username, password}` in plain
 * JSON, and the server checks the password against a bcrypt hash. The password reaches the server,
 * and anything on the way that can read request bodies, every time the user logs in. Showing that
 * is the reason this file exists.
 *
 * - `POST <LEGACY_BASE>/register {username, password}` → `200 {"status":"ok"}`, or `409
 *   {"error":"username_taken"}` (a typical legacy site says so).
 * - `POST <LEGACY_BASE>/login {username, password}` → `200 {"status":"ok"}`, or the same `401
 *   {"error":"invalid_credentials"}` for an unknown user and a wrong password. An unknown user
 *   costs a comparison against a dummy hash, so timing gives nothing away either. No session is
 *   made: the lab only needs the request on the wire.
 *
 * Records live in their own collection (`lab_legacy_users`), apart from every Unsaid record.
 * bcrypt runs on the server only (`bcryptjs`), so nothing here reaches the browser's WASM bundle.
 *
 * Nothing in this file logs. The router's error handler answers malformed JSON with a 400 and
 * prints nothing, because Express's default handler would print the parser's message, and that
 * message quotes part of the body, i.e. maybe the password (CLAUDE.md rule 3).
 */

import bcrypt from "bcryptjs";
import express, { type NextFunction, type Request, type Response, type Router } from "express";
import type { Db } from "mongodb";

/** bcrypt cost of new legacy records: the common library default. */
export const LEGACY_BCRYPT_COST = 10;

/** bcrypt checks allowed to run at once; past that a request gets `429` (cf. D-060). */
const MAX_CONCURRENT_BCRYPT = 2;

/** Longest accepted username, in UTF-16 code units. */
const MAX_USERNAME = 64;

/** A stored legacy account. */
interface LegacyUser {
  /** The username, exactly as sent (a typical legacy site does not normalize it). */
  _id: string;
  /** `$2b$…` bcrypt hash of the password. */
  hash: string;
  created_at: Date;
}

/** The two fields of every request body, if both are acceptable strings. */
function credentials(body: unknown): { username: string; password: string } | null {
  if (typeof body !== "object" || body === null) return null;
  const { username, password } = body as Record<string, unknown>;
  if (typeof username !== "string" || typeof password !== "string") return null;
  if (username.length === 0 || username.length > MAX_USERNAME) return null;
  // bcrypt reads at most 72 bytes; refuse a longer password instead of quietly cutting it.
  if (password.length === 0 || bcrypt.truncates(password)) return null;
  return { username, password };
}

function send(res: Response, status: number, body: Record<string, string>): void {
  res.status(status).json(body);
}

/**
 * The legacy router, to mount at `LEGACY_BASE`. `origin` is the demo's own origin: like the Unsaid
 * POSTs (SPEC §10.5), a request from any other `Origin` gets `403`.
 */
export async function legacyRouter(db: Db, origin: string): Promise<Router> {
  const users = db.collection<LegacyUser>("lab_legacy_users");
  // Unknown users are compared against this, so they take as long as known ones.
  const dummyHash = await bcrypt.hash("unsaid lab: no such user", LEGACY_BCRYPT_COST);
  let running = 0;

  /** Runs `work` if a bcrypt slot is free; otherwise answers `429` and returns `undefined`. */
  async function withSlot<T>(res: Response, work: () => Promise<T>): Promise<T | undefined> {
    if (running >= MAX_CONCURRENT_BCRYPT) {
      res.setHeader("Retry-After", "1");
      send(res, 429, { error: "rate_limited" });
      return undefined;
    }
    running++;
    try {
      return await work();
    } finally {
      running--;
    }
  }

  const router = express.Router();
  router.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader("Cache-Control", "no-store");
    if (req.method !== "POST") {
      send(res, 405, { error: "method_not_allowed" });
      return;
    }
    if (req.headers.origin !== origin) {
      send(res, 403, { error: "forbidden_origin" });
      return;
    }
    next();
  });
  router.use(express.json({ limit: "4kb", strict: true }));

  router.post("/register", async (req: Request, res: Response) => {
    const c = credentials(req.body);
    if (c === null) {
      send(res, 400, { error: "invalid_request" });
      return;
    }
    const hash = await withSlot(res, () => bcrypt.hash(c.password, LEGACY_BCRYPT_COST));
    if (hash === undefined) return;
    try {
      await users.insertOne({ _id: c.username, hash, created_at: new Date() });
    } catch (e) {
      if (typeof e === "object" && e !== null && "code" in e && e.code === 11000) {
        send(res, 409, { error: "username_taken" });
        return;
      }
      throw e;
    }
    send(res, 200, { status: "ok" });
  });

  router.post("/login", async (req: Request, res: Response) => {
    const c = credentials(req.body);
    if (c === null) {
      send(res, 400, { error: "invalid_request" });
      return;
    }
    const user = await users.findOne({ _id: c.username });
    const ok = await withSlot(res, () => bcrypt.compare(c.password, user?.hash ?? dummyHash));
    if (ok === undefined) return;
    if (ok && user !== null) send(res, 200, { status: "ok" });
    else send(res, 401, { error: "invalid_credentials" });
  });

  router.use((_req: Request, res: Response) => send(res, 404, { error: "not_found" }));

  // Four parameters make this Express's error handler. It never prints the error (see above).
  router.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return;
    const status =
      typeof err === "object" && err !== null && "status" in err && typeof err.status === "number" ? err.status : 500;
    if (status === 413) send(res, 413, { error: "payload_too_large" });
    else if (status >= 400 && status < 500) send(res, 400, { error: "invalid_request" });
    else send(res, 500, { error: "internal_error" });
  });

  return router;
}
