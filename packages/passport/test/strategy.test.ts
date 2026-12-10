// passport-unsaid against a real `unsaidRouter()` on an in-memory MongoDB, with real proofs
// (S34). The example app is the fixture, so these tests also run the example.

import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import express, { type ErrorRequestHandler } from "express";
import { MongoClient } from "mongodb";
import { Passport } from "passport";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { inject } from "vitest";

import { createExampleApp, type Example } from "../example/app.js";
import { logIn, post, signUp, type Target } from "../example/node-client.js";
import { UNSAID_STRATEGY, UnsaidStrategy, unsaidAuthenticate } from "../src/index.js";

const ORIGIN = "https://example.com";
const REALM = "example.com";
const PASSWORD = "correct horse battery staple";
const UNIFORM = { error: "invalid_credentials" };

let mongo: MongoClient;
let example: Example;
let server: Server;
let t: Target;
let cookie: string;
let dbs = 0;

async function build(): Promise<Example> {
  return createExampleApp({
    db: mongo.db(`passport_unsaid_${process.pid}_${dbs++}`),
    origin: ORIGIN,
    realm: REALM,
    serverSecret: new Uint8Array(32).fill(7),
  });
}

beforeAll(async () => {
  mongo = await MongoClient.connect(inject("mongoUri"));
  example = await build();
  server = example.app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  t = { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, origin: ORIGIN, realm: REALM };
  await signUp(t, "alice", PASSWORD);
  cookie = await logIn(t, "alice", PASSWORD);
});

afterAll(async () => {
  server?.close();
  await example?.close();
  await mongo?.close();
});

/** A cookie value of the right shape (43 base64url chars, 32 bytes) that no session has. */
const UNKNOWN_COOKIE = `__Host-unsaid_session=${Buffer.alloc(32, 9).toString("base64url")}`;

describe("example app with unsaidAuthenticate()", () => {
  it("admits a live session and sets req.user to { userId }", async () => {
    const res = await request(example.app).get("/api/me").set("Cookie", cookie);
    expect(res.status).toBe(200);
    expect(res.body.user).toEqual({ userId: expect.stringMatching(/^[A-Za-z0-9_-]+$/) });
  });

  it("answers the uniform 401 for no, malformed and unknown cookies, the same every time", async () => {
    const answers = [];
    for (const c of [undefined, "__Host-unsaid_session=short", "__Host-unsaid_session=" + "A".repeat(43), UNKNOWN_COOKIE]) {
      const r = request(example.app).get("/api/me");
      if (c !== undefined) r.set("Cookie", c);
      const res = await r;
      expect(res.status).toBe(401);
      expect(res.body).toEqual(UNIFORM);
      expect(res.headers["cache-control"]).toBe("no-store");
      expect(res.headers["www-authenticate"]).toBeUndefined();
      answers.push({ body: res.text, type: res.headers["content-type"] });
      // A dead cookie is cleared; with none, nothing is set.
      const set = res.headers["set-cookie"] as unknown as string[] | undefined;
      if (c === undefined) expect(set).toBeUndefined();
      else expect(set?.[0]).toMatch(/^__Host-unsaid_session=; Path=\/; Max-Age=0;/);
    }
    expect(new Set(answers.map((a) => JSON.stringify(a))).size).toBe(1);
  });

  it("refuses the cookie after logout (revoked session)", async () => {
    await signUp(t, "bob", PASSWORD);
    const c = await logIn(t, "bob", PASSWORD);
    expect((await request(example.app).get("/api/me").set("Cookie", c)).status).toBe(200);
    expect((await post(t, "/api/logout", {}, c)).status).toBe(204);
    const res = await request(example.app).get("/api/me").set("Cookie", c);
    expect(res.status).toBe(401);
    expect(res.body).toEqual(UNIFORM);
  });

  it("refuses logout from a foreign origin", async () => {
    const res = await request(example.app).post("/api/logout").set("Origin", "https://evil.example").set("Cookie", cookie);
    expect(res.status).toBe(403);
    expect((await request(example.app).get("/api/me").set("Cookie", cookie)).status).toBe(200);
  });
});

/** Mounts the example's Unsaid router on a fresh app with the given Passport setup. */
function appWith(setup: (app: express.Express, passport: InstanceType<typeof Passport>) => void): express.Express {
  const app = express();
  app.use("/unsaid", example.unsaid);
  const passport = new Passport();
  app.use(passport.initialize());
  setup(app, passport);
  const onError: ErrorRequestHandler = (_err, _req, res, _next) => {
    res.status(500).json({ error: "server_error" });
  };
  app.use(onError);
  return app;
}

describe("UnsaidStrategy", () => {
  it("works with plain passport.authenticate(): success sets req.user, failure is Passport's 401", async () => {
    const app = appWith((a, p) => {
      p.use(new UnsaidStrategy());
      a.get("/x", p.authenticate("unsaid", { session: false }), (req, res) => {
        res.json({ user: req.user, authenticated: req.isAuthenticated() });
      });
    });
    const ok = await request(app).get("/x").set("Cookie", cookie);
    expect(ok.status).toBe(200);
    expect(ok.body.authenticated).toBe(true);
    expect(typeof ok.body.user.userId).toBe("string");
    const no = await request(app).get("/x").set("Cookie", UNKNOWN_COOKIE);
    expect(no.status).toBe(401);
    expect(no.headers["www-authenticate"]).toBeUndefined();
  });

  it("passes the session to verify and uses its user", async () => {
    const seen: string[] = [];
    const app = appWith((a, p) => {
      p.use(
        new UnsaidStrategy({}, async (s) => {
          seen.push(s.userId);
          return { id: `app-${s.userId}` };
        }),
      );
      a.get("/x", unsaidAuthenticate(p), (req, res) => res.json(req.user));
    });
    const res = await request(app).get("/x").set("Cookie", cookie);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ id: `app-${seen[0]}` });
    expect(seen).toHaveLength(1);
  });

  it("verify resolving false is the same uniform 401 as no session", async () => {
    const app = appWith((a, p) => {
      p.use(new UnsaidStrategy({}, async () => false));
      a.get("/x", unsaidAuthenticate(p), (_req, res) => res.json({}));
    });
    const refused = await request(app).get("/x").set("Cookie", cookie);
    const none = await request(app).get("/x");
    expect(refused.status).toBe(401);
    expect(refused.body).toEqual(UNIFORM);
    expect(refused.headers["cache-control"]).toBe("no-store");
    expect([refused.text, refused.headers["content-type"]]).toEqual([none.text, none.headers["content-type"]]);
    // The session is live, so its cookie is not cleared.
    expect(refused.headers["set-cookie"]).toBeUndefined();
  });

  it("a verify rejection is an internal error, not a 401", async () => {
    const app = appWith((a, p) => {
      p.use(
        new UnsaidStrategy({}, async () => {
          throw new Error("user directory down");
        }),
      );
      a.get("/x", unsaidAuthenticate(p), (_req, res) => res.json({}));
    });
    expect((await request(app).get("/x").set("Cookie", cookie)).status).toBe(500);
  });

  it("errors when no unsaidRouter is mounted, unless one is passed", async () => {
    const make = (router?: Example["unsaid"]) => {
      const app = express();
      const passport = new Passport();
      passport.use(new UnsaidStrategy(router === undefined ? {} : { router }));
      app.get("/x", unsaidAuthenticate(passport), (req, res) => res.json(req.user));
      app.use(((_e, _q, res, _n) => res.status(500).json({ error: "server_error" })) as ErrorRequestHandler);
      return app;
    };
    expect((await request(make()).get("/x").set("Cookie", cookie)).status).toBe(500);
    expect((await request(make(example.unsaid)).get("/x").set("Cookie", cookie)).status).toBe(200);
  });

  it("falls through to the next strategy on failure, and a custom name registers", async () => {
    const app = appWith((a, p) => {
      p.use(new UnsaidStrategy({ name: "zk" }));
      p.use("guest", {
        authenticate(this: { success(u: unknown): void }) {
          this.success({ guest: true });
        },
      } as never);
      a.get("/x", unsaidAuthenticate(p, ["zk", "guest"]), (req, res) => res.json(req.user));
    });
    expect((await request(app).get("/x")).body).toEqual({ guest: true });
    expect((await request(app).get("/x").set("Cookie", cookie)).body.userId).toEqual(expect.any(String));
  });

  it("rejects bad options and verify functions", () => {
    expect(new UnsaidStrategy().name).toBe(UNSAID_STRATEGY);
    expect(() => new UnsaidStrategy({ routr: 1 } as never)).toThrow(TypeError);
    expect(() => new UnsaidStrategy({ name: "" })).toThrow(TypeError);
    expect(() => new UnsaidStrategy(null as never)).toThrow(TypeError);
    expect(() => new UnsaidStrategy({}, "nope" as never)).toThrow(TypeError);
  });

  it("resolves the same user as another app on the same router (shared session lookup)", async () => {
    const app = appWith((a, p) => {
      p.use(new UnsaidStrategy());
      a.get("/x", unsaidAuthenticate(p), (req, res) => res.json(req.user));
    });
    const a = await request(app).get("/x").set("Cookie", cookie);
    const b = await request(example.app).get("/api/me").set("Cookie", cookie);
    expect(a.body.userId).toBe(b.body.user.userId);
  });
});
