/**
 * `passport-unsaid`: a Passport strategy for Unsaid sessions (SPEC §10.5, §15; S34).
 *
 * Unsaid logs users in on its own routes: the browser proves knowledge of the password to
 * `unsaidRouter()` (`@unsaid/server`), which sets the `__Host-unsaid_session` cookie. Passport
 * never sees a password or a proof. This strategy authenticates a request by that session
 * cookie, so the rest of a Passport app (`req.user`, `req.isAuthenticated()`, other strategies)
 * works unchanged.
 *
 * ```ts
 * import passport from "passport";
 * import { UnsaidStrategy, unsaidAuthenticate } from "passport-unsaid";
 *
 * app.use("/unsaid", unsaidRouter({ ... }));
 * passport.use(new UnsaidStrategy({}, async ({ userId }) => (await users.byId(userId)) ?? false));
 * app.get("/api/me", unsaidAuthenticate(passport), (req, res) => res.json(req.user));
 * ```
 *
 * `unsaidAuthenticate()` answers every failure with the uniform `401
 * {"error":"invalid_credentials"}` (SPEC §10.1). Plain `passport.authenticate("unsaid", {
 * session: false })` also works; its failure is Passport's own plain-text 401, the same for
 * every reason. `session: false` is right in both: the Unsaid cookie already is the session,
 * and it is checked (and its idle deadline extended) on every request.
 */

import type { NextFunction, Request, RequestHandler, Response } from "express";
import { Strategy } from "passport-strategy";
import { readSession, type UnsaidRouter, type UnsaidSession } from "@unsaid/server";

/** The name the strategy registers under by default. */
export const UNSAID_STRATEGY = "unsaid";

/**
 * Maps a live Unsaid session to the application's user, e.g. by loading it from the app's own
 * database. Resolve `false` (or `null`) to refuse the request, for instance for a user the app
 * has deleted: that is the same 401 as no session. A rejection is an internal error (Passport
 * passes it to `next`), not a 401.
 */
export type UnsaidVerify = (session: UnsaidSession, req: Request) => Promise<Express.User | false | null>;

/** Options of {@link UnsaidStrategy}. */
export interface UnsaidStrategyOptions {
  /**
   * The router whose sessions count. Default: the `unsaidRouter()` mounted on the request's app
   * (as `requireSession()` finds it); pass it when Passport runs on another app or when several
   * routers are mounted on the app (the default lookup then throws, R8 M6).
   */
  readonly router?: UnsaidRouter;
  /** The name to register under. Default {@link UNSAID_STRATEGY}. */
  readonly name?: string;
}

/** The default {@link UnsaidVerify}: the user is `{ userId }` (base64url `user_id`, SPEC §7). */
const sessionAsUser: UnsaidVerify = async (session) => ({ userId: session.userId });

/**
 * Authenticates a request by its Unsaid session cookie (SPEC §10.5).
 *
 * - A live session: `verify` maps it to a user, and `success(user)`.
 * - No cookie, or a malformed, expired or revoked one, or `verify` resolving `false`: `fail(401)`,
 *   with no challenge and no reason, so other strategies in the same `authenticate` call still
 *   run. A dead cookie is cleared on the response and `Cache-Control: no-store` is set, exactly
 *   as `requireSession()` does.
 * - No router mounted, a store failure, or a `verify` rejection: `error(err)`.
 *
 * It reads only the session cookie, never a request body, and logs nothing.
 */
export class UnsaidStrategy extends Strategy {
  /** The registered name (Passport reads it). */
  readonly name: string;
  // Ordinary properties, not `#private`: Passport calls `authenticate` on `Object.create(this)`
  // per request, and private fields are not reachable through the prototype chain.
  private readonly router: UnsaidRouter | undefined;
  private readonly verify: UnsaidVerify;

  /** Throws a `TypeError` for options or a `verify` of the wrong type. */
  constructor(options: UnsaidStrategyOptions = {}, verify: UnsaidVerify = sessionAsUser) {
    super();
    if (typeof options !== "object" || options === null) {
      throw new TypeError("passport-unsaid: options must be an object");
    }
    for (const key of Object.keys(options)) {
      if (key !== "router" && key !== "name") throw new TypeError(`passport-unsaid: unknown option "${key}"`);
    }
    if (options.name !== undefined && (typeof options.name !== "string" || options.name.length === 0)) {
      throw new TypeError("passport-unsaid: name must be a non-empty string");
    }
    if (typeof verify !== "function") {
      throw new TypeError("passport-unsaid: verify must be a function");
    }
    this.name = options.name ?? UNSAID_STRATEGY;
    this.router = options.router;
    this.verify = verify;
  }

  /** Called by Passport; see the class documentation. */
  override authenticate(req: Request): void {
    const res = req.res;
    if (res === undefined) {
      this.error(new Error("passport-unsaid: the request has no response (not an Express request)"));
      return;
    }
    void this.check(req, res);
  }

  private async check(req: Request, res: Response): Promise<void> {
    let user: Express.User | false | null;
    try {
      const session = await readSession(req, res, this.router);
      if (session === null) {
        this.fail(401);
        return;
      }
      user = await this.verify(session, req);
    } catch (e) {
      this.error(e instanceof Error ? e : new Error("passport-unsaid: verify rejected"));
      return;
    }
    if (user === false || user === null || user === undefined) {
      res.setHeader("Cache-Control", "no-store");
      this.fail(401);
      return;
    }
    this.success(user);
  }
}

/**
 * The part of a Passport instance {@link unsaidAuthenticate} uses (the `passport` default
 * export, or a `new Passport()`).
 */
export interface PassportLike {
  authenticate(
    strategy: string | string[],
    options: { session: boolean },
    callback: (err: unknown, user?: Express.User | false | null) => void,
  ): unknown;
}

/**
 * Middleware that runs `passport.authenticate(strategy, { session: false })` and answers any
 * failure with the uniform `401 {"error":"invalid_credentials"}` and `Cache-Control: no-store`
 * (SPEC §10.1), whichever strategy failed and why. On success `req.user` is set (through
 * `req.login(user, { session: false })`) and the next handler runs; errors go to `next`.
 *
 * `strategy` may list several names; Passport tries them in order.
 */
export function unsaidAuthenticate(
  passport: PassportLike,
  strategy: string | string[] = UNSAID_STRATEGY,
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const done = (err: unknown, user?: Express.User | false | null): void => {
      if (err !== null && err !== undefined) {
        next(err);
        return;
      }
      if (user === false || user === null || user === undefined) {
        res.setHeader("Cache-Control", "no-store");
        res.status(401).json({ error: "invalid_credentials" });
        return;
      }
      req.login(user, { session: false }, (loginErr: unknown) => {
        if (loginErr !== null && loginErr !== undefined) {
          next(loginErr);
          return;
        }
        next();
      });
    };
    (passport.authenticate(strategy, { session: false }, done) as RequestHandler)(req, res, next);
  };
}

export type { UnsaidSession };
