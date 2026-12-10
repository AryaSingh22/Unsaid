// Runs the example app (S34): `pnpm --filter passport-unsaid example`.
//
// FOR LOCAL DEVELOPMENT ONLY (see app.ts). MongoDB: `MONGO_URL`, or an in-memory one from
// mongodb-memory-server. The server secret is random per run, so every restart starts over.
//
//   EXAMPLE_PORT    default 3034
//   EXAMPLE_ORIGIN  default http://localhost:5173 (the React example's Vite dev server, which
//                   proxies /unsaid, /api and /dev here)
//   EXAMPLE_REALM   default localhost

import { randomBytes } from "node:crypto";
import { MongoClient } from "mongodb";
import { MongoMemoryServer } from "mongodb-memory-server";

import { createExampleApp } from "./app.js";

if (process.env["NODE_ENV"] === "production") {
  console.error("The passport-unsaid example exposes its mail over HTTP and must not run in production.");
  process.exit(1);
}

const port = Number(process.env["EXAMPLE_PORT"] ?? 3034);
const origin = process.env["EXAMPLE_ORIGIN"] ?? "http://localhost:5173";
const realm = process.env["EXAMPLE_REALM"] ?? "localhost";

const memory = process.env["MONGO_URL"] === undefined ? await MongoMemoryServer.create() : undefined;
const mongo = await MongoClient.connect(process.env["MONGO_URL"] ?? memory?.getUri() ?? "");
const secret = randomBytes(32);
const example = await createExampleApp({ db: mongo.db("unsaid_example"), origin, realm, serverSecret: secret });
secret.fill(0);

const server = example.app.listen(port, "127.0.0.1", () => {
  console.log(`passport-unsaid example on http://127.0.0.1:${port} (origin ${origin}, realm ${realm})`);
});

const shutdown = async (): Promise<void> => {
  server.close();
  await example.close();
  await mongo.close();
  await memory?.stop();
  process.exit(0);
};
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());
