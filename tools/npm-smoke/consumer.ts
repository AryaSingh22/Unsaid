// Typechecked by tools/npm-smoke/run.mjs against the installed packages' .d.ts (S35b, D-097): every
// public entry point resolves through the published `exports`, with the types an app uses.

import type { Db } from "mongodb";
import express from "express";
import { Passport } from "passport";

import { BlocklistHasher } from "@unsaid/blocklist/hash";
import { createUnsaidClient, isUnsaidClientError, type UnsaidClient, type UnsaidClientOptions } from "@unsaid/client";
import { extensionWorker } from "@unsaid/client/extension";
import { createEngine, serveEngine, type Engine } from "@unsaid/client/host";
import { BlocklistTree, PolicyCrs, provePolicy } from "@unsaid/policy-circuit";
import { BLOCKLIST_ROOT } from "@unsaid/policy-circuit/blocklist";
import { PolicyVerifier } from "@unsaid/policy-circuit/verifier";
import { UnsaidProvider, useUnsaid } from "@unsaid/react";
import { mongoStores, readSession, requireSession, unsaidRouter, type UnsaidRouter } from "@unsaid/server";
import * as wasmNode from "@unsaid/wasm/node";
import initWeb, { normalizeUsername } from "@unsaid/wasm/web";
import { UnsaidStrategy, unsaidAuthenticate } from "passport-unsaid";

export function serverSide(db: Db): UnsaidRouter {
  const router = unsaidRouter({
    realm: "example.com",
    expectedOrigin: "https://example.com",
    serverSecret: new Uint8Array(32),
    stores: mongoStores(db),
    mail: { verifyUrl: "https://example.com/verify", resetUrl: "https://example.com/reset", send: async () => {} },
  });
  const passport = new Passport();
  passport.use(new UnsaidStrategy({}, async ({ userId }) => ({ userId })));
  const app = express();
  app.use("/unsaid", router);
  app.get("/me", requireSession(), (_req, res) => res.end());
  app.get("/api/me", unsaidAuthenticate(passport), (req, res) => res.json(req.user));
  app.get("/s", async (req, res) => res.json(await readSession(req, res, router)));
  const setup: Uint8Array = wasmNode.generateOpaqueServerSetup();
  void setup;
  return router;
}

export function clientSide(options: UnsaidClientOptions): UnsaidClient {
  const engine: Engine = createEngine(wasmNode);
  void [serveEngine, engine, extensionWorker, initWeb, normalizeUsername, isUnsaidClientError];
  void [BlocklistHasher, BlocklistTree, PolicyCrs, provePolicy, PolicyVerifier, BLOCKLIST_ROOT satisfies bigint];
  void [UnsaidProvider, useUnsaid];
  return createUnsaidClient(options);
}
