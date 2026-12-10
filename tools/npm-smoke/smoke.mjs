// The consumer side of tools/npm-smoke/run.mjs (S35b, D-097). Runs in a clean directory outside the
// workspace, where the seven packed tarballs were installed with npm, as an app would use them:
//
//   1. the policy assets ship and agree: @unsaid/blocklist's tree.bin and root.json,
//      @unsaid/policy-circuit's artifacts and BLOCKLIST_ROOT;
//   2. an Express app with @unsaid/server (MongoDB in memory, policy proof required) and
//      passport-unsaid;
//   3. @unsaid/client (in-process engine from @unsaid/client/host on @unsaid/wasm/node, policy
//      prover from @unsaid/policy-circuit over the shipped assets) registers with a ZK policy
//      proof, verifies the mailed link, logs in, and reaches /api/me through Passport; a wrong
//      password is refused;
//   4. @unsaid/react renders UnsaidProvider + useUnsaid() around that client.
//
// Prints steps and statuses only, never a password, token or key. Exits 1 on the first failure.

import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import express from "express";
import { MongoClient } from "mongodb";
import { MongoMemoryServer } from "mongodb-memory-server";
import { Passport } from "passport";
import { createElement } from "react";
import { renderToString } from "react-dom/server";

import { BlocklistHasher } from "@unsaid/blocklist/hash";
import { createUnsaidClient, isUnsaidClientError } from "@unsaid/client";
import { createEngine, serveEngine } from "@unsaid/client/host";
import { BlocklistTree, PolicyCrs, provePolicy } from "@unsaid/policy-circuit";
import { BLOCKLIST_ROOT, BLOCKLIST_TREE_SHA256 } from "@unsaid/policy-circuit/blocklist";
import { UnsaidProvider, useUnsaid } from "@unsaid/react";
import { mongoStores, unsaidRouter } from "@unsaid/server";
import * as wasm from "@unsaid/wasm/node";
import { UnsaidStrategy, unsaidAuthenticate } from "passport-unsaid";

const ORIGIN = "http://localhost:5173";
const REALM = "localhost";
const MIN_LENGTH = 15;

const step = (s) => console.log(`ok  ${s}`);
function check(cond, what) {
  if (!cond) throw new Error(`smoke: ${what}`);
}

// 1. Assets, resolved through the packages' exports as a bundler or server would.
const urls = {
  tree: import.meta.resolve("@unsaid/blocklist/tree.bin"),
  rootJson: import.meta.resolve("@unsaid/blocklist/root.json"),
  circuit: import.meta.resolve("@unsaid/policy-circuit/artifacts/policy.json"),
  vk: import.meta.resolve("@unsaid/policy-circuit/artifacts/policy.vk"),
  crs: import.meta.resolve("@unsaid/policy-circuit/artifacts/policy.crs"),
  wasm: import.meta.resolve("@unsaid/wasm/web/unsaid_wasm_bg.wasm"),
};
const bytes = (url) => new Uint8Array(readFileSync(fileURLToPath(url)));
for (const [name, url] of Object.entries(urls)) {
  check(url.includes("/node_modules/"), `${name} resolved outside node_modules`);
  check(bytes(url).length > 0, `${name} is empty`);
}
const rootJson = JSON.parse(new TextDecoder().decode(bytes(urls.rootJson)));
const treeSha = createHash("sha256").update(bytes(urls.tree)).digest("hex");
check(treeSha === rootJson.treeSha256 && treeSha === BLOCKLIST_TREE_SHA256, "tree.bin does not match root.json");
check(BigInt(rootJson.root) === BLOCKLIST_ROOT, "BLOCKLIST_ROOT differs from root.json");
const rootHex = `0x${BLOCKLIST_ROOT.toString(16).padStart(64, "0")}`;
(await BlocklistHasher.create()).destroy();
step(`assets: tree.bin = root.json (${treeSha.slice(0, 16)}...), policy.json/.vk/.crs, web .wasm`);

// 2. Server.
// The first start of a freshly downloaded mongod can exceed the default 10 s (seen on WSL).
const mongod = await MongoMemoryServer.create({ instance: { launchTimeout: 60_000 } });
const mongo = await MongoClient.connect(mongod.getUri());
const stores = mongoStores(mongo.db("unsaid-npm-smoke"));
await stores.ready;
/** Mail the router would send; the smoke reads the verification link from it. */
const outbox = [];
const unsaid = unsaidRouter({
  realm: REALM,
  expectedOrigin: ORIGIN,
  serverSecret: randomBytes(32),
  stores,
  policy: { minLength: MIN_LENGTH, requireProof: true },
  mail: {
    verifyUrl: `${ORIGIN}/verify`,
    resetUrl: `${ORIGIN}/reset`,
    send: async (mail) => {
      outbox.push(mail);
    },
  },
  log: () => {},
});
const passport = new Passport();
passport.use(new UnsaidStrategy({}, async ({ userId }) => ({ userId })));
const app = express();
app.use("/unsaid", unsaid);
app.use(passport.initialize());
app.get("/api/me", unsaidAuthenticate(passport), (req, res) => res.json({ user: req.user }));
const server = app.listen(0, "127.0.0.1");
await once(server, "listening");
const base = `http://127.0.0.1:${server.address().port}`;
step("server: @unsaid/server router (policy proof required) + passport-unsaid on Express");

// 3. Client. The page's fetch: its Origin, and the session cookie a browser would keep.
const COOKIE = "__Host-unsaid_session=";
let cookie;
async function pageFetch(input, init = {}) {
  const headers = new Headers(init.headers);
  headers.set("Origin", ORIGIN);
  if (cookie !== undefined) headers.set("Cookie", cookie);
  const res = await fetch(input, { ...init, headers });
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0];
    if (pair.startsWith(COOKIE)) cookie = pair.length > COOKIE.length ? pair : undefined;
  }
  return res;
}

/** The policy prover the client's own worker loads lazily, over the shipped files. */
async function policyProver(password, req) {
  const circuit = JSON.parse(new TextDecoder().decode(bytes(req.circuitUrl)));
  const tree = await BlocklistTree.load(bytes(req.treeUrl), BigInt(req.blocklistRoot));
  const crs = await PolicyCrs.load(bytes(req.crsUrl));
  const pub = { minLen: req.minLen, blocklistRoot: BigInt(req.blocklistRoot), regBinding: BigInt(req.regBinding) };
  return (await provePolicy(circuit, tree, password, pub, { crs })).proof;
}

/** A WorkerLike: the engine behind a real MessageChannel, as in a Web Worker. */
class InProcessWorker {
  constructor() {
    const channel = new MessageChannel();
    this.main = channel.port1;
    this.inner = channel.port2;
    serveEngine(Promise.resolve(createEngine(wasm, { policyProver })), this.inner);
    this.inner.start();
    this.main.start();
  }
  postMessage(message) {
    this.main.postMessage(message);
  }
  addEventListener(type, listener) {
    if (type === "message") this.main.addEventListener("message", listener);
  }
  terminate() {
    this.main.close();
    this.inner.close();
  }
}

const client = createUnsaidClient({
  realm: REALM,
  baseUrl: `${base}/unsaid`,
  fetch: pageFetch,
  worker: () => new InProcessWorker(),
  policy: { minLength: MIN_LENGTH, blocklistRoot: rootHex, circuitUrl: urls.circuit, treeUrl: urls.tree, crsUrl: urls.crs },
});
const username = `smoke${Date.now()}`;
const password = `npm smoke ${randomBytes(12).toString("base64url")}`;

const started = performance.now();
const reg = await client.register({ username, email: `${username}@example.com`, password });
check(reg.status === "check_email", "register did not answer check_email");
step(`register with a ZK policy proof -> check_email (${((performance.now() - started) / 1000).toFixed(1)} s)`);

await unsaid.mailIdle();
const token = outbox.find((m) => m.kind === "verify_email" && m.username === username)?.link.split("#t=")[1];
check(token !== undefined, "no verification mail");
const verified = await pageFetch(`${base}/unsaid/verify`, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ token }),
});
check(verified.status === 200, `verify answered ${verified.status}`);
step("verify the mailed link -> 200");

const anon = await pageFetch(`${base}/api/me`);
check(anon.status === 401, `/api/me without a session answered ${anon.status}`);

const login = await client.login({ username, password });
check(login.status === "ok" && cookie !== undefined, "login did not open a session");
step("login with a Schnorr proof -> ok, session cookie");

const me = await pageFetch(`${base}/api/me`);
const body = await me.json();
check(me.status === 200 && typeof body.user?.userId === "string", `/api/me answered ${me.status}`);
step("GET /api/me through passport-unsaid -> 200 with req.user");

cookie = undefined;
let refused = false;
try {
  await client.login({ username, password: `${password}x` });
} catch (e) {
  refused = isUnsaidClientError(e) && e.code === "invalid_credentials";
}
check(refused && cookie === undefined, "a wrong password was not refused with invalid_credentials");
step("login with a wrong password -> invalid_credentials, no session");

// 4. React.
function Probe() {
  const u = useUnsaid();
  return createElement("span", null, `${typeof u.login}:${u.pending}:${u.error === null}`);
}
const html = renderToString(createElement(UnsaidProvider, { client }, createElement(Probe)));
check(html === "<span>function:false:true</span>", `useUnsaid() rendered ${html}`);
step("@unsaid/react: UnsaidProvider + useUnsaid() render with that client");

client.close();
server.close();
await mongo.close();
await mongod.stop();
console.log("npm smoke: all packages installed from their tarballs work together");
// bb.js keeps worker threads (the prover's and the tree hasher's) that would hold the process open.
process.exit(0);
