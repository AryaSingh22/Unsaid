// Example app (S34): `unsaidRouter()` for the Unsaid routes, Passport with `UnsaidStrategy` for
// the app's own API. The React example (`packages/react/example`) is its front end.
//
// FOR LOCAL DEVELOPMENT ONLY. The "mail" goes into an in-memory dev inbox that `GET /dev/inbox`
// hands to anyone who asks, links (and so verification and reset tokens) included. A real
// deployment sends mail to the address and never exposes it over HTTP (CLAUDE.md rule 3).

import express, { type Express } from "express";
import type { Db } from "mongodb";
import { Passport } from "passport";

import { mongoStores, unsaidRouter, type UnsaidMail, type UnsaidRouter } from "@unsaid/server";
import { UnsaidStrategy, unsaidAuthenticate } from "../src/index.js";

/** Options of {@link createExampleApp}. */
export interface ExampleOptions {
  /** The database (the example's own; it creates the Unsaid collections). */
  db: Db;
  /** The page origin, e.g. the Vite dev server `http://localhost:5173`. */
  origin: string;
  /** `REALM` (SPEC §8.1); must match the React example's. */
  realm: string;
  /** 32 bytes. */
  serverSecret: Uint8Array;
  /** Log sink; default: discard (the example keeps its console for its own messages). */
  log?: (event: unknown) => void;
}

/** One mail in the dev inbox: what `mail.send` received, minus nothing. Example only. */
export type InboxMail = UnsaidMail;

/** The example app, its Unsaid router and the dev inbox. */
export interface Example {
  app: Express;
  unsaid: UnsaidRouter;
  inbox: InboxMail[];
  close(): Promise<void>;
}

/** Builds the example app. */
export async function createExampleApp(o: ExampleOptions): Promise<Example> {
  const stores = mongoStores(o.db);
  await stores.ready;
  const inbox: InboxMail[] = [];

  const unsaid = unsaidRouter({
    realm: o.realm,
    expectedOrigin: o.origin,
    serverSecret: o.serverSecret,
    stores,
    mail: {
      verifyUrl: `${o.origin}/verify`,
      resetUrl: `${o.origin}/reset`,
      send: async (mail) => {
        inbox.push(mail);
        if (inbox.length > 50) inbox.shift();
      },
    },
    log: o.log ?? (() => {}),
  });

  // A Passport instance of its own (not the global singleton), so tests can build several apps.
  const passport = new Passport();
  passport.use(
    new UnsaidStrategy({}, async ({ userId }) => {
      // A real app loads its own user here and resolves `false` for one it no longer knows.
      return { userId };
    }),
  );

  const app = express();
  app.disable("x-powered-by");
  app.use("/unsaid", unsaid);
  app.use(passport.initialize());

  app.get("/api/me", unsaidAuthenticate(passport), (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.json({ user: req.user });
  });

  app.post("/api/logout", async (req, res) => {
    // Same CSRF rule as the Unsaid routes (SPEC §10.5): only the page's own origin may log out.
    if (req.headers.origin !== o.origin) {
      res.status(403).json({ error: "forbidden_origin" });
      return;
    }
    await unsaid.revokeSession(req, res);
    res.status(204).end();
  });

  // Dev inbox: the newest mail first. Example only (see the header).
  app.get("/dev/inbox", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.json([...inbox].reverse());
  });

  return { app, unsaid, inbox, close: () => unsaid.close() };
}
