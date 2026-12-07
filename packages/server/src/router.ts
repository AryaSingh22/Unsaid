// `unsaidRouter()` and `requireSession()` (SPEC §8.4, §8.5, §10.1, §10.4–10.7, §15.2).
//
// Protocol work happens in WASM (`unsaid-wasm`'s stateless server helpers, D-042), storage here.
// `login/finish` follows D-040 (6) / D-042: decode → consume → challenge checks → count the
// attempt → load the record → verify with equal work → lock on a counted 401 at the threshold.

import { randomBytes } from "node:crypto";

import express, {
  type ErrorRequestHandler,
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from "express";
import {
  ServerContext,
  StoredChallenge,
  decodeLoginFinishRequest,
  decodeLoginStartRequest,
  decodeUserRecord,
} from "unsaid-wasm";

import {
  coarseIp,
  defaultLog,
  ipRateKey,
  type UnsaidLogEvent,
  type UnsaidLogEventType,
  type UnsaidLogResult,
} from "./log.js";
import {
  clearedSessionCookie,
  newSessionToken,
  readSessionCookie,
  sessionCookie,
  sessionTokenHash,
} from "./session.js";
import type { IpEndpoint, IpRate, SessionStore, UnsaidStores, UserRecordDoc } from "./stores.js";

/** The user handed to `onPrimaryAuthSuccess`. */
export interface AuthenticatedUser {
  /** base64url `user_id` (SPEC §7). */
  userId: string;
  /** The normalized username. */
  username: string;
}

/** `onPrimaryAuthSuccess`'s answer (SPEC §10.5). */
export type PrimaryAuthDecision = "done" | "require_second_factor";

/** Options of {@link unsaidRouter} (SPEC §15.2). */
export interface UnsaidRouterOptions {
  /** The deployment's permanent `REALM` (SPEC §8.1). */
  realm: string;
  /** The site origin, e.g. `https://example.com` (SPEC §13.3): the `origin:` binding. */
  expectedOrigin: string;
  /** Origins allowed to `POST` (SPEC §10.5 CSRF check). Default: `[expectedOrigin]`. */
  allowedOrigins?: readonly string[];
  /**
   * `server_secret` (SPEC §7.2): 32 bytes, or their base64url (43 chars). Copied into WASM; the
   * router wipes its own copy. Wipe a `Uint8Array` you pass once this returns.
   */
  serverSecret: string | Uint8Array;
  /** Storage, e.g. `mongoStores(db)`. */
  stores: UnsaidStores;
  /** Refuse `web-unbound` proofs (SPEC §13.3). Default `false`. */
  requireOriginBinding?: boolean;
  /** Per-IP buckets on `register` and `login/start` (SPEC §10.4). Default 30 per 60 s. */
  rateLimit?: { ip?: IpRate };
  /** Session lifetimes (SPEC §10.5). Defaults: absolute 24 h, idle 2 h. */
  sessions?: { absoluteSecs?: number; idleSecs?: number };
  /** Second-factor hook (SPEC §10.5). Default: always `"done"`. */
  onPrimaryAuthSuccess?: (user: AuthenticatedUser) => Promise<PrimaryAuthDecision>;
  /** Log sink (SPEC §10.6). Default: JSON lines on stdout. */
  log?: (event: UnsaidLogEvent) => void;
  /** Clock in unix milliseconds (tests). Default `Date.now`. */
  now?: () => number;
}

/** The authenticated session `requireSession()` attaches to the request. */
export interface UnsaidSession {
  userId: string;
}

declare global {
  namespace Express {
    interface Request {
      /** Set by `requireSession()`. */
      unsaidSession?: UnsaidSession;
    }
  }
}

/** The mountable Unsaid app plus the revocation API (SPEC §10.5). */
export interface UnsaidRouter extends Express {
  /** Revokes the request's session (if any) and clears its cookie (logout). */
  revokeSession(req: Request, res: Response): Promise<void>;
  /** Revokes every session of `userId`; resolves how many. */
  revokeAllSessions(userId: string): Promise<number>;
}

/** Challenge lifetime (SPEC §8.4, `DEFAULT_CHALLENGE_TTL_SECS`). */
const CHALLENGE_TTL_SECS = 60;
/** Request bodies (SPEC §8.5). `policy_proof`'s 256 KiB arrives with the circuit (Phase 7). */
const BODY_LIMIT_BYTES = 64 * 1024;
const DEFAULT_IP_RATE: IpRate = { capacity: 30, periodSecs: 60 };
const DEFAULT_ABSOLUTE_SECS = 24 * 60 * 60;
const DEFAULT_IDLE_SECS = 2 * 60 * 60;
/** Bounds that keep the bucket arithmetic exact in a double (capacity · period < 2^53). */
const MAX_RATE_FIELD = 1_000_000;
const MAX_SESSION_SECS = 366 * 24 * 60 * 60;

/** What `requireSession()` needs from a router. */
interface SessionHandle {
  sessions: SessionStore;
  idleMs: number;
  now: () => number;
}

/** Routers by the apps they are mounted on (and by themselves), for `requireSession()`. */
const handles = new WeakMap<object, SessionHandle>();

/** A failure the router raises itself (not from WASM). */
class Fault extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly reason: string,
    readonly retryAfterSecs?: number,
  ) {
    super(code);
  }
}

/** The shape of a thrown `UnsaidError` (D-042). */
interface WasmFault {
  code: string;
  status: number | undefined;
  reason: string;
}

function asWasmFault(e: unknown): WasmFault | null {
  if (!(e instanceof Error) || e.name !== "UnsaidError") return null;
  const { code, status, reason } = e as Error & { code?: unknown; status?: unknown; reason?: unknown };
  if (typeof code !== "string") return null;
  return {
    code,
    status: typeof status === "number" ? status : undefined,
    reason: typeof reason === "string" ? reason : code,
  };
}

/** The response and log result of any thrown value. Never echoes the reason (SPEC §8.5). */
function classify(e: unknown): Fault {
  if (e instanceof Fault) return e;
  const w = asWasmFault(e);
  if (w !== null && w.status !== undefined && w.status !== 500) {
    return new Fault(w.status, w.code, w.reason);
  }
  if (w !== null) return new Fault(500, "internal_error", w.reason);
  // Backend errors may quote stored values (a duplicate key names the username): log none of
  // it (SPEC §10.6).
  return new Fault(500, "internal_error", "backend failure");
}

function logResult(status: number): UnsaidLogResult {
  switch (status) {
    case 400:
      return "invalid_request";
    case 401:
      return "invalid_credentials";
    case 403:
      return "forbidden_origin";
    case 429:
      return "rate_limited";
    default:
      return "internal_error";
  }
}

/** RFC 3339 UTC at second precision (SPEC §8.5). */
function rfc3339(secs: number): string {
  return new Date(secs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function randomB64(n: number): string {
  return randomBytes(n).toString("base64url");
}

function decodeSecret(secret: string | Uint8Array): Uint8Array {
  if (typeof secret !== "string") return Uint8Array.from(secret);
  const bytes = Buffer.from(secret, "base64url");
  if (bytes.length !== 32 || bytes.toString("base64url") !== secret) {
    bytes.fill(0);
    throw new TypeError("unsaidRouter: serverSecret must be 32 bytes or their base64url");
  }
  const out = Uint8Array.from(bytes);
  bytes.fill(0);
  return out;
}

function checkOrigin(origin: string, what: string): string {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new TypeError(`unsaidRouter: ${what} is not an origin`);
  }
  if (parsed.origin !== origin) throw new TypeError(`unsaidRouter: ${what} is not an origin`);
  return origin;
}

function positiveInt(n: number, what: string, max: number): number {
  if (!Number.isSafeInteger(n) || n <= 0 || n > max) {
    throw new TypeError(`unsaidRouter: ${what} must be an integer in 1..${max}`);
  }
  return n;
}

/** Per-request state for the log line. */
interface Ctx {
  event: UnsaidLogEventType;
  ip: string | undefined;
  userRef?: string;
}

/**
 * The Unsaid endpoints of SPEC §8.4 that exist so far (`register`, `login/start`,
 * `login/finish`), as an Express sub-app: `app.use("/unsaid", unsaidRouter({...}))`.
 * Mounting it also lets `requireSession()` (no argument) find its session store.
 */
export function unsaidRouter(options: UnsaidRouterOptions): UnsaidRouter {
  const expectedOrigin = checkOrigin(options.expectedOrigin, "expectedOrigin");
  const allowedOrigins = new Set(
    (options.allowedOrigins ?? [expectedOrigin]).map((o) => checkOrigin(o, "allowedOrigins")),
  );
  const ipRate = options.rateLimit?.ip ?? DEFAULT_IP_RATE;
  positiveInt(ipRate.capacity, "rateLimit.ip.capacity", MAX_RATE_FIELD);
  positiveInt(ipRate.periodSecs, "rateLimit.ip.periodSecs", MAX_RATE_FIELD);
  const absoluteSecs = positiveInt(
    options.sessions?.absoluteSecs ?? DEFAULT_ABSOLUTE_SECS,
    "sessions.absoluteSecs",
    MAX_SESSION_SECS,
  );
  const idleSecs = positiveInt(
    options.sessions?.idleSecs ?? DEFAULT_IDLE_SECS,
    "sessions.idleSecs",
    MAX_SESSION_SECS,
  );
  const { users, challenges, sessions, limits } = options.stores;
  const now = options.now ?? Date.now;
  const log = options.log ?? defaultLog;
  const onPrimaryAuthSuccess = options.onPrimaryAuthSuccess ?? (async () => "done" as const);

  const secret = decodeSecret(options.serverSecret);
  let ctx: ServerContext;
  try {
    ctx = new ServerContext(
      options.realm,
      expectedOrigin,
      options.requireOriginBinding ?? false,
      secret,
    );
  } finally {
    secret.fill(0);
  }

  const nowSecs = (): number => Math.floor(now() / 1000);

  const emit = (c: Ctx, result: UnsaidLogResult, extra: { userId?: string; reason?: string } = {}) => {
    const event: UnsaidLogEvent = { event: c.event, result, at: rfc3339(nowSecs()), ip: coarseIp(c.ip) };
    if (extra.userId !== undefined) event.user_id = extra.userId;
    else if (c.userRef !== undefined) event.user_ref = c.userRef;
    if (extra.reason !== undefined) event.reason = extra.reason;
    try {
      log(event);
    } catch {
      // A failing log sink must not change the response.
    }
  };

  const fail = (res: Response, c: Ctx, e: unknown): void => {
    const f = classify(e);
    if (f.status === 429 && f.retryAfterSecs !== undefined) {
      res.setHeader("Retry-After", String(f.retryAfterSecs));
    }
    emit(c, logResult(f.status), { reason: f.reason });
    res.status(f.status).json({ error: f.code });
  };

  const takeIpToken = async (endpoint: IpEndpoint, c: Ctx): Promise<void> => {
    const a = await limits.takeIpToken(endpoint, ipRateKey(c.ip), nowSecs(), ipRate);
    if (a.kind === "limited") {
      throw new Fault(429, "rate_limited", "per-IP bucket empty", a.retryAfterSecs);
    }
  };

  const app = express() as UnsaidRouter;
  app.disable("x-powered-by");
  app.set("etag", false);
  app.on("mount", (parent: object) => {
    handles.set(parent, handle);
  });

  const handle: SessionHandle = { sessions, idleMs: idleSecs * 1000, now };
  handles.set(app, handle);

  // CSRF and shape guard for every POST (SPEC §10.5, §8.5): Origin, then Content-Type.
  const guard =
    (event: UnsaidLogEventType): RequestHandler =>
    (req, res, next) => {
      res.setHeader("Cache-Control", "no-store");
      res.locals["unsaidCtx"] = { event, ip: req.ip } satisfies Ctx;
      const c = res.locals["unsaidCtx"] as Ctx;
      const origin = req.headers.origin;
      if (origin === undefined || !allowedOrigins.has(origin)) {
        fail(res, c, new Fault(403, "forbidden_origin", "missing or foreign Origin"));
        return;
      }
      const type = req.headers["content-type"];
      if (type === undefined || type.toLowerCase() !== "application/json") {
        fail(res, c, new Fault(400, "invalid_request", "Content-Type is not application/json"));
        return;
      }
      next();
    };
  const rawBody = express.raw({ type: () => true, limit: BODY_LIMIT_BYTES, inflate: false });

  const post = (
    path: string,
    event: UnsaidLogEventType,
    handler: (body: Uint8Array, c: Ctx, req: Request, res: Response) => Promise<void>,
  ): void => {
    app.post(path, guard(event), rawBody, async (req: Request, res: Response) => {
      const c = res.locals["unsaidCtx"] as Ctx;
      const body: unknown = req.body;
      const bytes = Buffer.isBuffer(body) ? new Uint8Array(body) : new Uint8Array(0);
      try {
        await handler(bytes, c, req, res);
      } catch (e) {
        fail(res, c, e);
      }
    });
  };

  // POST /register (SPEC §8.4, §10.3): always 202 check_email; one upsert on both paths.
  post("/register", "register", async (body, c, _req, res) => {
    await takeIpToken("register", c);
    const reg = JSON.parse(ctx.decodeRegisterRequest(body)) as Pick<
      UserRecordDoc,
      "username" | "email" | "salt" | "kdf" | "public_key"
    >;
    c.userRef = ctx.logUserRef(reg.username);
    const at = rfc3339(nowSecs());
    const record: UserRecordDoc = {
      record_version: 1,
      mode: "schnorr-v1",
      username: reg.username,
      user_id: randomB64(16),
      salt: reg.salt,
      kdf: reg.kdf,
      public_key: reg.public_key,
      email: reg.email,
      status: "pending_verification",
      record_rev: 0,
      created_at: at,
      updated_at: at,
    };
    decodeUserRecord(JSON.stringify(record));
    const created = await users.insertIfAbsent(record);
    await limits.recordRegistration(reg.username, created);
    // `created` goes to the mail queue in S13; it never changes the answer or the log.
    emit(c, "check_email");
    res.status(202).json({ status: "check_email" });
  });

  // POST /login/start (SPEC §8.4, §10.2): the record's parameters or the fake template.
  post("/login/start", "login_start", async (body, c, _req, res) => {
    await takeIpToken("login_start", c);
    const username = decodeLoginStartRequest(body);
    c.userRef = ctx.logUserRef(username);
    // Equal work (SPEC §10.2): the fake salt on every start.
    const fakeSalt = ctx.fakeSalt(username);
    const stored = await users.findByUsername(username);
    let salt = fakeSalt;
    let kdf: unknown = JSON.parse(ctx.defaultKdf) as unknown;
    let mode = "schnorr-v1";
    if (stored !== null) {
      const rec = JSON.parse(decodeUserRecord(JSON.stringify(stored))) as UserRecordDoc;
      if (rec.username !== username) throw new Fault(500, "internal_error", "record key mismatch");
      ({ salt, kdf, mode } = rec);
    }
    const expiresAt = nowSecs() + CHALLENGE_TTL_SECS;
    const challenge = { id: randomB64(16), nonce: randomB64(32), username, purpose: "login" as const, expiresAt };
    await challenges.put(challenge);
    emit(c, "ok");
    res.status(200).json({
      challenge_id: challenge.id,
      nonce: challenge.nonce,
      salt,
      kdf,
      mode,
      expires_at: rfc3339(expiresAt),
    });
  });

  // POST /login/finish (SPEC §8.3, §8.4, §10.1, §10.4).
  post("/login/finish", "login_finish", async (body, c, req, res) => {
    const finish = decodeLoginFinishRequest(body);
    let challenge: StoredChallenge | undefined;
    try {
      const username = finish.username;
      c.userRef = ctx.logUserRef(username);
      const stored = await challenges.consume(finish.challengeId);
      if (stored === null) throw new Fault(401, "invalid_credentials", "unknown challenge");
      challenge = new StoredChallenge(
        stored.id,
        stored.nonce,
        stored.username,
        stored.purpose,
        stored.expiresAt,
      );
      ctx.checkLoginChallenge(finish, challenge, nowSecs());
      const attempt = await limits.beginAttempt(username, nowSecs());
      if (attempt.kind === "limited") {
        throw new Fault(429, "rate_limited", "account backoff", attempt.retryAfterSecs);
      }
      let userId: string;
      try {
        const record = await users.findByUsername(username);
        userId = ctx.verifyLoginProof(
          finish,
          challenge,
          record === null ? undefined : JSON.stringify(record),
        );
      } catch (e) {
        // A counted rejection at the threshold locks the record, known name or not (D-041).
        if (attempt.lockIfRejected && classify(e).status === 401) {
          await users.lock(username, rfc3339(nowSecs()));
        }
        throw e;
      }
      await limits.recordSuccess(username);

      const decision = await onPrimaryAuthSuccess({ userId, username });
      if (decision === "require_second_factor") {
        emit(c, "second_factor_required", { userId });
        res.status(200).json({ status: "second_factor_required" });
        return;
      }
      if (decision !== "done") throw new Fault(500, "internal_error", "bad onPrimaryAuthSuccess result");

      // A fresh token on every login; a session the browser already had is revoked.
      const previous = sessionTokenHash(readSessionCookie(req.headers.cookie) ?? "");
      if (previous !== null) await sessions.revoke(previous);
      const token = newSessionToken();
      const t = now();
      await sessions.create({
        tokenHash: token.hash,
        userId,
        createdAt: t,
        absoluteExpiresAt: t + absoluteSecs * 1000,
        idleExpiresAt: t + idleSecs * 1000,
      });
      emit(c, "ok", { userId });
      res.setHeader("Set-Cookie", sessionCookie(token.value, absoluteSecs));
      res.status(200).json({ status: "ok" });
    } finally {
      challenge?.free();
      finish.free();
    }
  });

  // Body-reader failures (size, encoding, aborted): the request is malformed (SPEC §8.5).
  const onError: ErrorRequestHandler = (err: unknown, _req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const c = (res.locals["unsaidCtx"] as Ctx | undefined) ?? { event: "register", ip: undefined };
    const status = (err as { status?: unknown }).status;
    const isClient = typeof status === "number" && status >= 400 && status < 500;
    fail(res, c, isClient ? new Fault(400, "invalid_request", "unreadable body") : err);
  };
  app.use(onError);

  app.revokeSession = async (req: Request, res: Response): Promise<void> => {
    const hash = sessionTokenHash(readSessionCookie(req.headers.cookie) ?? "");
    if (hash !== null) await sessions.revoke(hash);
    res.append("Set-Cookie", clearedSessionCookie());
  };
  app.revokeAllSessions = (userId: string): Promise<number> => sessions.revokeAllForUser(userId);

  return app;
}

/**
 * Express middleware that admits only requests with a live session (SPEC §10.5) and sets
 * `req.unsaidSession`. Anything else is the uniform `401 {"error":"invalid_credentials"}`.
 * Without an argument it uses the router mounted on the same app.
 */
export function requireSession(router?: UnsaidRouter): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const h = handles.get(router ?? req.app);
    if (h === undefined) {
      next(new Error("requireSession(): no unsaidRouter is mounted on this app"));
      return;
    }
    const hash = sessionTokenHash(readSessionCookie(req.headers.cookie) ?? "");
    const userId = hash === null ? null : await h.sessions.touch(hash, h.now(), h.idleMs);
    if (userId === null) {
      res.setHeader("Cache-Control", "no-store");
      res.status(401).json({ error: "invalid_credentials" });
      return;
    }
    req.unsaidSession = { userId };
    next();
  };
}
