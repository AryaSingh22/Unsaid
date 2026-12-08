// S09 "Done when": a Node script verifies proofs created by the `web` build with the `nodejs`
// build, and both builds reproduce test-vectors/v1.json byte for byte (SPEC §16, D-007, D-042).
//
// Build first (from the repository root):
//   wasm-pack build crates/unsaid-wasm --target web --out-dir pkg/web
//   wasm-pack build crates/unsaid-wasm --target nodejs --out-dir pkg/node
// Then: node crates/unsaid-wasm/scripts/cross_check.mjs
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const crate = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(crate, "..", "..");

// The `web` build is the browser bundle (ES module + .wasm); in Node it is initialised from bytes.
const web = await import(pathToFileURL(join(crate, "pkg/web/unsaid_wasm.js")).href);
web.initSync({ module: readFileSync(join(crate, "pkg/web/unsaid_wasm_bg.wasm")) });
// The `nodejs` build is what the TypeScript server (S11) loads.
const node = createRequire(import.meta.url)(join(crate, "pkg/node/unsaid_wasm.js"));

const { vectors } = JSON.parse(readFileSync(join(root, "test-vectors/v1.json"), "utf8"));
const ORIGIN = "https://example.com";
const USER_ID = "AAECAwQFBgcICQoLDA0ODw";
const NOW = Math.floor(Date.now() / 1000);

const isUnsaidError = (status, code) => (e) =>
  e instanceof Error && e.name === "UnsaidError" && e.status === status && e.message === code;

function activeRecord(v) {
  return JSON.stringify({
    record_version: 1,
    mode: "schnorr-v1",
    username: v.username_norm,
    user_id: USER_ID,
    salt: v.salt,
    kdf: v.kdf,
    public_key: v.public_key,
    email: "user@example.com",
    status: "active",
    record_rev: 0,
    created_at: "2027-01-15T08:00:00Z",
    updated_at: "2027-01-15T08:00:00Z",
  });
}

// login/finish through the nodejs build's helpers, in the D-040 (6) order.
function serverLogin(ctx, v, proof, record) {
  const body = { challenge_id: v.challenge_id, username: v.username, ...proof };
  if (v.client_binding !== "web-unbound") body.client_binding = v.client_binding;
  const finish = node.decodeLoginFinishRequest(Buffer.from(JSON.stringify(body)));
  const challenge = new node.StoredChallenge(
    finish.challengeId, v.nonce, finish.username, "login", NOW + 60,
  );
  try {
    ctx.checkLoginChallenge(finish, challenge, NOW);
    return ctx.verifyLoginProof(finish, challenge, record, NOW);
  } finally {
    finish.free();
    challenge.free();
  }
}

const secret = randomBytes(32);
let checked = 0;
for (const v of vectors) {
  // Normalization: both builds give the vector's username_norm.
  assert.equal(web.normalizeUsername(v.username), v.username_norm, v.name);
  assert.equal(node.normalizeUsername(v.username), v.username_norm, v.name);

  // Derivation in the web build: same X as the vector (normalization + Argon2id + reduction).
  const pw = web.normalizePassword(v.password);
  const key = web.deriveKeypair(pw, v.realm, v.username, v.salt, JSON.stringify(v.kdf));
  pw.free();
  assert.equal(key.publicKey, v.public_key, `${v.name}: public key`);

  // A fresh proof from the web build (hedged nonce from crypto.getRandomValues).
  const newRecord = v.new_record ? JSON.stringify(v.new_record) : undefined;
  const p = web.prove(
    key, v.purpose, newRecord, v.realm, v.username, v.mode, v.client_binding,
    v.challenge_id, v.nonce,
  );
  const proof = { commitment: p.commitment, response: p.response };
  p.free();
  key.free();

  const ctx = new node.ServerContext(v.realm, ORIGIN, false, secret);
  const record = activeRecord(v);
  if (v.purpose === "login") {
    // The nodejs build accepts the web build's proof and the vector's own (R, s) bytes.
    assert.equal(serverLogin(ctx, v, proof, record), USER_ID, `${v.name}: web proof`);
    const vectorProof = { commitment: v.commitment, response: v.response };
    assert.equal(serverLogin(ctx, v, vectorProof, record), USER_ID, `${v.name}: vector proof`);
    // ... and rejects it for an unknown user, and with a tampered nonce.
    assert.throws(() => serverLogin(ctx, v, proof, undefined), isUnsaidError(401, "invalid_credentials"));
    const tampered = { ...v, nonce: Buffer.alloc(32, 7).toString("base64url") };
    assert.throws(() => serverLogin(ctx, tampered, proof, record), isUnsaidError(401, "invalid_credentials"));
  } else {
    // A change-password/upgrade proof is not a login proof (purpose and action are in the
    // transcript, SPEC §8.1).
    assert.throws(() => serverLogin(ctx, v, proof, record), isUnsaidError(401, "invalid_credentials"));
  }
  ctx.free();
  checked += 1;
  console.log(`ok  ${v.name}`);
}
assert.equal(checked, vectors.length);
console.log(`cross-check passed: ${checked} vectors, web build -> nodejs build`);
