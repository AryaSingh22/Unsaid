/**
 * The demo server: one Express app on one origin that serves
 *
 * - the Unsaid endpoints (`@unsaid/server`) under `/unsaid`, with `policy.requireProof` (SPEC
 *   §12.3, S33c): the register page's Schnorr registrations carry a ZK policy proof,
 * - two lab routers sharing a separate collection prefix and cookie. Only the strict lab
 *   router requires origin binding. Lab registrations omit the policy proof.
 * - the policy proof's assets (`policy.json`, `tree.bin`, `policy.crs`) under `/policy`, so a
 *   registration contacts no third party (`policy-assets.ts`, D-086). The server refuses to start
 *   without a `tools/blocklist/out/tree.bin` that matches `root.json`
 *   (`pnpm --filter @unsaid/blocklist build-list`),
 * - the attack lab's legacy login (bcrypt, password sent; `legacy.ts`) under `/lab/legacy`,
 * - the attack lab's "dump DB" of the lab's own records (`breach.ts`) under `/lab/breach`,
 * - `GET /api/me` (needs a session) and `POST /api/logout`,
 * - `GET /lab/config`: the real origin and the lab's phishing origin (below, or `null`),
 * - the React pages: through Vite's middleware in development, from `dist/` in production.
 *
 * Page, API and WASM share one origin, so the router's `Origin` check (SPEC §10.5) and the
 * `__Host-` session cookie work without a proxy. Browsers treat `http://localhost` as a secure
 * context, so the `Secure` cookie is stored there; any other host needs HTTPS.
 *
 * Environment (all optional):
 * - `PORT` (default 5173), `HOST` (default `localhost`; `0.0.0.0` to reach `/bench` from a phone).
 *   In development `0.0.0.0` also exposes Vite's dev server, which may serve any file under the
 *   repository root (`server.fs.allow`), to the whole LAN: use it only on a network you trust.
 * - `UNSAID_ORIGIN`: the origin browsers use (default `http://localhost:<PORT>`).
 * - `MONGO_URL`: a MongoDB to use. Without it an in-memory MongoDB starts (data is lost on exit).
 * - `UNSAID_SERVER_SECRET`: base64url of 32 bytes. Required with `MONGO_URL`; otherwise a fresh
 *   random secret per run.
 * - `UNSAID_OPAQUE_SERVER_SETUP`: base64url of a 128-byte OPAQUE server setup (SPEC §7.2, §11;
 *   `generateOpaqueServerSetup()` of `@unsaid/server` makes one). Required with `MONGO_URL`;
 *   otherwise a fresh setup per run.
 * - `UNSAID_DEMO_AUTO_ACTIVATE`: which new records are activated at once instead of staying
 *   `pending_verification` until the emailed link is used (D-045, D-050, D-073): `1` every record,
 *   `lab` only the attack lab's own accounts (separate collections), `0` none
 *   (the lab's Unsaid side then cannot log in). Default: `1` only for the throwaway in-memory
 *   database in development (R2 M3); `lab` with `MONGO_URL` or `NODE_ENV=production` (R5 I3).
 * - `MAILPIT_URL`: a Mailpit web/API address, e.g. `http://localhost:8025` (`docker compose up`
 *   at the repository root starts one). Account mail is delivered there through Mailpit's
 *   HTTP send API; open the UI to click the verification or reset link. Without it mail is
 *   dropped with a fixed notice: links carry tokens and are never logged (CLAUDE.md
 *   rule 3).
 * - `UNSAID_LAB_PHISH_PORT`: a second port, on `127.0.0.1`, that serves the same pages under
 *   another origin (`http://127.0.0.1:<port>`): the attack lab's "phishing site" for extension
 *   mode (S27, D-078). Its POSTs to the Unsaid routers fail the `Origin` check like any foreign
 *   site's. Default `PORT + 1` in development; off in production unless set (`0` turns it off).
 */

import { randomBytes } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { fileURLToPath } from "node:url";

import express, { type Request, type Response } from "express";
import { MongoClient } from "mongodb";
import {
  generateOpaqueServerSetup,
  mongoStores,
  requireSession,
  unsaidRouter,
  type UnsaidMail,
} from "@unsaid/server";

import {
  BREACH_BASE,
  DEFAULT_PORT,
  DEMO_POLICY,
  DEMO_REALM,
  LAB_COLLECTION_PREFIX,
  LEGACY_BASE,
  UNSAID_BASE,
  UNSAID_LAB_BASE,
  UNSAID_STRICT_BASE,
  type DemoConfig,
} from "../shared/config.js";
import { autoActivate, autoActivatePolicy } from "./auto-activate.js";
import { breachRouter } from "./breach.js";
import { legacyRouter } from "./legacy.js";
import { loadPolicyAssets, PolicyAssetError, policyAssetsRouter, type PolicyAssets } from "./policy-assets.js";

const env = process.env;
const production = env["NODE_ENV"] === "production";
const port = Number(env["PORT"] ?? DEFAULT_PORT);
const host = env["HOST"] ?? "localhost";
const origin = env["UNSAID_ORIGIN"] ?? `http://localhost:${port}`;
const phishPort = Number(env["UNSAID_LAB_PHISH_PORT"] ?? (production ? 0 : port + 1));
const phishOrigin = phishPort === 0 ? null : `http://127.0.0.1:${phishPort}`;
const appRoot = fileURLToPath(new URL("../../", import.meta.url));

if (!Number.isSafeInteger(port) || port <= 0 || port > 65535) {
  throw new Error("PORT must be a TCP port number");
}
if (!Number.isSafeInteger(phishPort) || phishPort < 0 || phishPort > 65535 || phishPort === port) {
  throw new Error("UNSAID_LAB_PHISH_PORT must be 0 or a TCP port other than PORT");
}

/** Connects to `MONGO_URL`, or starts an in-memory MongoDB. Returns the client and a stop hook. */
async function connectMongo(): Promise<{ client: MongoClient; stop: () => Promise<void> }> {
  const url = env["MONGO_URL"];
  if (url !== undefined) {
    const client = await MongoClient.connect(url);
    return { client, stop: () => client.close() };
  }
  const { MongoMemoryServer } = await import("mongodb-memory-server");
  const mongod = await MongoMemoryServer.create({ instance: { launchTimeout: 120_000 } });
  const client = await MongoClient.connect(mongod.getUri());
  return {
    client,
    stop: async () => {
      await client.close();
      await mongod.stop();
    },
  };
}

/** `server_secret` (SPEC §7.2): from the environment, or random for a throwaway database. */
function serverSecret(): string | Uint8Array {
  const configured = env["UNSAID_SERVER_SECRET"];
  if (configured !== undefined) return configured;
  if (env["MONGO_URL"] !== undefined) {
    // A new secret per restart would change every unknown user's fake salt (SPEC §10.2).
    throw new Error("UNSAID_SERVER_SECRET is required when MONGO_URL is set");
  }
  return new Uint8Array(randomBytes(32));
}

/**
 * `opaque_server_setup` (SPEC §7.2, §11): from the environment, or fresh for a throwaway database.
 * A new setup per restart would make every stored OPAQUE record unusable.
 */
function opaqueServerSetup(): string | Uint8Array {
  const configured = env["UNSAID_OPAQUE_SERVER_SETUP"];
  if (configured !== undefined) return configured;
  if (env["MONGO_URL"] !== undefined) {
    throw new Error("UNSAID_OPAQUE_SERVER_SETUP is required when MONGO_URL is set");
  }
  return generateOpaqueServerSetup();
}

/** The policy proof's files, checked before anything starts (S33c). */
function policyAssets(): PolicyAssets {
  try {
    return loadPolicyAssets();
  } catch (e) {
    if (e instanceof PolicyAssetError) {
      process.stderr.write(`demo: ${e.message}\n`);
      process.exit(1);
    }
    throw e;
  }
}
const assets = policyAssets();

const mongo = await connectMongo();
const db = mongo.client.db(env["MONGO_DB"] ?? "unsaid_demo");
const stores = mongoStores(db);
const labStores = mongoStores(db, { collectionPrefix: LAB_COLLECTION_PREFIX });
await Promise.all([stores.ready, labStores.ready]);

/** Auto-activation (D-045, D-073): every record only where the data is thrown away anyway (R2 M3). */
const activation = autoActivatePolicy(env);
const users = autoActivate(stores.users, activation);
if (activation === "all") {
  process.stdout.write("demo: new registrations are activated at once, without email verification (D-045)\n");
} else if (activation === "lab") {
  process.stdout.write("demo: attack-lab accounts are activated at once; other registrations verify by mail (D-073)\n");
}

/** The text of an account mail (D-050, D-052). The link is the only secret in it. */
function render(mail: UnsaidMail): { subject: string; text: string } {
  switch (mail.kind) {
    case "verify_email":
      return {
        subject: "Confirm your email for the Unsaid demo",
        text: [
          `Someone registered the username "${mail.username}" with this address.`,
          "",
          `If it was you, open this link before ${mail.expiresAt} and press the button:`,
          mail.link,
          "",
          "If it was not you, ignore this mail.",
        ].join("\n"),
      };
    case "account_exists":
      return {
        subject: "Someone tried to register with your address",
        text: [
          "Someone tried to register a new Unsaid demo account with this address, which already has one.",
          "If it was you, log in instead. Otherwise ignore this mail.",
        ].join("\n"),
      };
    case "username_taken":
      return {
        subject: "That username is not available",
        text: [
          `Someone tried to register the username "${mail.username}" with this address, but it is taken.`,
          "If it was you, register again with another username.",
        ].join("\n"),
      };
    case "reset_password":
      return {
        subject: "Reset your Unsaid demo password",
        text: [
          `Someone asked to reset the password of the account "${mail.username}".`,
          "",
          `If it was you, open this link before ${mail.expiresAt} and choose a new password:`,
          mail.link,
          "",
          "If it was not you, ignore this mail: your password stays as it is.",
        ].join("\n"),
      };
    case "unlock_account":
      return {
        subject: "Your Unsaid demo account is locked",
        text: [
          `Someone signed in to the account "${mail.username}" with the right password, but the account is locked after too many failed attempts, so the sign-in failed.`,
          "",
          `If it was you, open this link before ${mail.expiresAt} and choose a new password to unlock it:`,
          mail.link,
          "",
          "If it was not you, someone knows your password: open the link and choose a new one.",
        ].join("\n"),
      };
  }
}

/**
 * Delivers to Mailpit's HTTP send API, or drops the mail with a fixed line. The line never names
 * the mail's kind: next to the request log line, `account_exists` or `username_taken` would tell
 * a log reader which addresses and names are taken (SPEC §9.1, §10.6; R3 M7).
 */
async function sendMail(mail: UnsaidMail, signal: AbortSignal): Promise<void> {
  if (activation === "all" && mail.kind === "verify_email") return;
  const mailpit = env["MAILPIT_URL"];
  if (mailpit === undefined) {
    process.stdout.write("demo: mail dropped (set MAILPIT_URL to deliver it to Mailpit)\n");
    return;
  }
  const { subject, text } = render(mail);
  const res = await fetch(new URL("/api/v1/send", mailpit), {
    method: "POST",
    signal,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      From: { Email: "noreply@demo.unsaid.localhost", Name: "Unsaid demo" },
      To: [{ Email: mail.to }],
      Subject: subject,
      Text: text,
    }),
  });
  if (!res.ok) throw new Error("Mailpit refused the mail");
}

const secret = serverSecret();
const opaqueSetup = opaqueServerSetup();
const routerOptions = {
  realm: DEMO_REALM,
  expectedOrigin: origin,
  serverSecret: secret,
  stores: { ...stores, users },
  mail: { verifyUrl: `${origin}/verify`, resetUrl: `${origin}/reset`, send: sendMail },
  // Mode 3 next to Mode 1 (SPEC §3, §11): the register page picks the mode of a new account.
  opaqueServerSetup: opaqueSetup,
};
/**
 * The register page's deployment: a Schnorr registration needs a ZK policy proof for the page's
 * policy (SPEC §9.1, §12.3; `DEMO_POLICY`). It checks an honest client, not a cheating one
 * (SPEC §12.4), and covers `register` only (D-085): OPAQUE registration, password change, reset
 * and upgrade set passwords without one.
 */
const unsaid = unsaidRouter({
  ...routerOptions,
  policy: { requireProof: true, minLength: DEMO_POLICY.minLength, blocklistRoot: DEMO_POLICY.blocklistRoot },
});
// Lab addresses are fictional. Never deliver lab mail to the ordinary inbox.
const labOptions = {
  ...routerOptions,
  sessions: { cookieName: "__Host-unsaid_lab" },
  stores: { ...labStores, users: autoActivate(labStores.users, activation, true) },
  mail: { ...routerOptions.mail, send: async () => {} },
};
const unsaidStrict = unsaidRouter({ ...labOptions, requireOriginBinding: true });
const unsaidLab = unsaidRouter(labOptions);
if (secret instanceof Uint8Array) secret.fill(0);
if (opaqueSetup instanceof Uint8Array) opaqueSetup.fill(0);

const app = express();
app.disable("x-powered-by");
app.set("etag", false);

app.use(policyAssetsRouter(assets));
app.use(UNSAID_BASE, unsaid);
app.use(UNSAID_STRICT_BASE, unsaidStrict);
app.use(UNSAID_LAB_BASE, unsaidLab);
app.use(LEGACY_BASE, await legacyRouter(db, origin));
app.use(BREACH_BASE, breachRouter(db, origin));

app.get("/api/config", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ mail: Boolean(env["MAILPIT_URL"]), autoActivate: activation === "all", temporary: !env["MONGO_URL"] } satisfies DemoConfig);
});

app.get("/lab/config", (_req: Request, res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ realOrigin: origin, phishOrigin });
});

for (const [prefix, router] of [["/api", unsaid], ["/lab/api", unsaidLab]] as const) {
  app.get(prefix + "/me", requireSession(router), (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    res.json({ userId: req.unsaidSession?.userId });
  });

  // Logout changes state, so it gets the same CSRF guard as the Unsaid POSTs (SPEC §10.5, D-044).
  app.post(prefix + "/logout", async (req: Request, res: Response) => {
    res.setHeader("Cache-Control", "no-store");
    if (req.headers.origin !== origin) {
      res.status(403).json({ error: "forbidden_origin" });
      return;
    }
    await router.revokeSession(req, res);
    res.status(204).end();
  });
}

const server = createHttpServer(app);
/** The lab's "phishing site": the same app under another origin (S27). */
const phishServer = phishOrigin === null ? null : createHttpServer(app);

if (production) {
  const dist = `${appRoot}dist`;
  app.use(express.static(dist, { index: false }));
  // Client-side routes (`/login`, `/me`, `/bench`, …) all load the SPA.
  app.use((req: Request, res: Response, next) => {
    if (req.method !== "GET") {
      next();
      return;
    }
    res.sendFile(`${dist}/index.html`);
  });
} else {
  const { createServer: createVite } = await import("vite");
  const vite = await createVite({
    root: appRoot,
    configFile: `${appRoot}vite.config.ts`,
    appType: "spa",
    // The HMR websocket shares the HTTP server, so two dev servers never fight over a port.
    server: { middlewareMode: true, ws: { server } },
  });
  app.use(vite.middlewares);
}

server.listen(port, host, () => {
  process.stdout.write(`demo: listening on ${origin} (${production ? "production" : "development"})\n`);
});

phishServer?.listen(phishPort, "127.0.0.1", () => {
  process.stdout.write(`demo: attack-lab phishing origin on ${phishOrigin ?? ""}\n`);
});

let stopping = false;
async function shutdown(): Promise<void> {
  if (stopping) return;
  stopping = true;
  // Wait for active requests before draining their mail and releasing the stores.
  const stopHttp = (http: typeof server) => new Promise<void>((resolve) => http.close(() => resolve()));
  await Promise.all([stopHttp(server), phishServer && stopHttp(phishServer)]);
  const routers = [unsaid, unsaidStrict, unsaidLab];
  await Promise.all(routers.map((router) => router.mailIdle()));
  await Promise.all(routers.map((router) => router.close()));
  await mongo.stop();
  process.exit(0);
}
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
