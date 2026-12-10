// Server cost per login as `@unsaid/server` pays it (S21; SPEC §17): the nodejs build of
// `unsaid-wasm` (`ServerContext`), called in the router's order (D-042), timed in Node. The
// client's steps are done once, untimed. Run: `pnpm --filter @unsaid/client bench:server`.
//
// - mode1 login/finish: decode the body, rebuild the stored challenge, check it, verify the proof
//   against the record (and against no record: the unknown-user path, SPEC §10.2).
// - mode3 opaque/login/start: decode the body, OPAQUE login start (record / opaque-ke's dummy).
// - mode3 opaque/login/finish: decode the body, verify the client MAC from the stored state.
// - legacy/login dummy bcrypt (cost 10, 12): what a `legacy-bcrypt` login costs (SPEC §9.6 says
//   the dummy has the imported hashes' cost); stands for the classic bcrypt server in WASM.
//
// Inputs are public benchmark values. Nothing is printed but timings.

import wasm from "@unsaid/wasm/node";

const REALM = "example.com";
const ORIGIN = "https://example.com";
const USER = "alice";
const PASSWORD = "correct horse battery staple";
const SALT = "AQIDBAUGBwgJCgsMDQ4PEA";
const CHALLENGE_ID = "EBEREhMUFRYXGBkaGxwdHg";
const NONCE = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const USER_ID = "AAECAwQFBgcICQoLDA0ODw";
const KDF = { alg: "argon2id", m_kib: 19456, t: 2, p: 1 };
const NOW = Math.floor(Date.now() / 1000);
const CREATED = new Date(NOW * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const RUNS = Number(process.env.UNSAID_BENCH_RUNS ?? "2000");

const enc = new TextEncoder();
const body = (o) => enc.encode(JSON.stringify(o));

/** Median / min / max in ms of `runs` timed calls of `fn` after `runs / 10` warm-up calls. */
function time(name, fn, runs = RUNS) {
  for (let i = 0; i < Math.max(1, runs / 10); i++) fn();
  const t = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn();
    t.push(performance.now() - t0);
  }
  t.sort((a, b) => a - b);
  const median = t[Math.floor(t.length / 2)];
  const row = { name, runs, medianMs: +median.toFixed(4), minMs: +t[0].toFixed(4), maxMs: +t[t.length - 1].toFixed(4) };
  process.stdout.write(`${name.padEnd(44)} median ${row.medianMs.toFixed(3)} ms (min ${row.minMs.toFixed(3)}, max ${row.maxMs.toFixed(3)}) · ${runs} runs\n`);
  return row;
}

/** Runs `fn`, which must throw the uniform 401 (a failure path that is part of the measurement). */
function expect401(fn) {
  return () => {
    try {
      fn();
    } catch (e) {
      if (e?.status === 401) return;
      throw e;
    }
    throw new Error("expected the uniform 401");
  };
}

const ctx = new wasm.ServerContext(REALM, ORIGIN, false, crypto.getRandomValues(new Uint8Array(32)), undefined, JSON.stringify(KDF));
ctx.setOpaqueServerSetup(wasm.generateOpaqueServerSetup());
const record = (fields) =>
  wasm.decodeUserRecord(
    JSON.stringify({ record_version: 1, username: USER, user_id: USER_ID, email: "alice@example.com", status: "active", record_rev: 0, created_at: CREATED, updated_at: CREATED, ...fields }),
  );
const results = [];

// Mode 1: one key, one proof, one record.
{
  const pw = wasm.normalizePassword(PASSWORD);
  const key = wasm.deriveKeypair(pw, REALM, USER, SALT, JSON.stringify(KDF));
  pw.free();
  const proof = wasm.prove(key, "login", undefined, REALM, USER, "schnorr-v1", undefined, CHALLENGE_ID, NONCE);
  const rec = record({ mode: "schnorr-v1", salt: SALT, kdf: KDF, public_key: key.publicKey });
  key.free();
  const finishBody = body({ challenge_id: CHALLENGE_ID, username: USER, commitment: proof.commitment, response: proof.response });
  proof.free();
  const loginFinish = (r) => () => {
    const finish = wasm.decodeLoginFinishRequest(finishBody);
    const stored = new wasm.StoredChallenge(CHALLENGE_ID, NONCE, USER, "login", NOW + 60);
    try {
      ctx.checkLoginChallenge(finish, stored, NOW);
      ctx.verifyLoginProof(finish, stored, r, NOW);
    } finally {
      stored.free();
      finish.free();
    }
  };
  results.push(time("mode1 login/finish (known user)", loginFinish(rec)));
  results.push(time("mode1 login/finish (unknown user, 401)", expect401(loginFinish(undefined))));
}

// Mode 3: one registration, then the two server steps of a login.
{
  const pw = wasm.normalizePassword(PASSWORD);
  const reg = wasm.opaqueRegisterStart(pw);
  const regStart = wasm.decodeOpaqueRegisterStartRequest(body({ username: USER, request: reg.message }));
  const response = ctx.opaqueRegisterStart(regStart, undefined);
  regStart.free();
  const upload = wasm.opaqueRegisterFinish(reg, pw, REALM, USER, response);
  const { opaque_record } = JSON.parse(ctx.decodeOpaqueRegisterFinishRequest(body({ username: USER, email: "alice@example.com", upload })));
  const rec = record({ mode: "opaque-v1", opaque_record });

  const login = wasm.opaqueLoginStart(pw);
  const startBody = body({ username: USER, request: login.message });
  const loginStart = (r) => () => {
    const start = wasm.decodeOpaqueLoginStartRequest(startBody);
    try {
      ctx.opaqueLoginStart(start, r).free();
    } finally {
      start.free();
    }
  };
  results.push(time("mode3 opaque/login/start (known user)", loginStart(rec)));
  results.push(time("mode3 opaque/login/start (unknown user)", loginStart(undefined)));

  const start = wasm.decodeOpaqueLoginStartRequest(startBody);
  const started = ctx.opaqueLoginStart(start, rec);
  start.free();
  // The sealed state opens only under the id WASM made and the record's revision (R4 I1, D-067).
  const state = started.state;
  const challengeId = started.challengeId;
  const recordRev = JSON.parse(rec).record_rev;
  const finalization = wasm.opaqueLoginFinish(login, pw, REALM, USER, started.response);
  started.free();
  pw.free();
  const finishBody = body({ challenge_id: challengeId, username: USER, finalization });
  results.push(
    time("mode3 opaque/login/finish", () => {
      const finish = wasm.decodeOpaqueLoginFinishRequest(finishBody);
      try {
        ctx.verifyOpaqueLogin(finish, challengeId, USER, "opaque-login", NOW + 60, state, recordRev, rec, NOW);
      } finally {
        finish.free();
      }
    }),
  );
}

// bcrypt in WASM: the legacy/login dummy at the imported hashes' cost (always the 401 path).
for (const cost of [10, 12]) {
  ctx.setLegacyDummyCost(cost);
  const legacyBody = body({ username: USER, password: PASSWORD });
  results.push(
    time(
      `bcrypt legacy/login dummy (cost ${cost}, 401)`,
      expect401(() => {
        const login = wasm.decodeLegacyLoginRequest(legacyBody);
        try {
          ctx.verifyLegacyLogin(login, undefined);
        } finally {
          login.free();
        }
      }),
      cost === 10 ? 30 : 10,
    ),
  );
}

ctx.free();
if (process.env.UNSAID_BENCH_JSON === "1") process.stdout.write(`${JSON.stringify({ node: process.version, results })}\n`);
