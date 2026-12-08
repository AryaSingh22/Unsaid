/**
 * The client's secret work, timed (SPEC §17 "Client KDF + proof"; S21 adds the other modes):
 * exactly the WASM calls `@unsaid/client`'s engine makes for one login, with the `kdf_v1`
 * defaults, on fixed public test inputs. Runs in a Web Worker (like the client) or on the main
 * thread. Each sample has two phases, `kdfMs` (the step with the password hash) and `proofMs`
 * (the rest of the client's protocol work); see {@link PHASES}.
 *
 * - `schnorr-v1` (Mode 1): `normalizePassword` + `deriveKeypair`, then `prove`.
 * - `opaque-v1` (Mode 3): `normalizePassword` + `opaqueLoginStart` (OPRF blind), then
 *   `opaqueLoginFinish` (the `kdf_v1` Argon2id KSF, the envelope, the server's MAC check). The
 *   server's answer in between comes from an in-page `ServerContext` and is not timed.
 * - `bcrypt-wrap-10` / `bcrypt-wrap-12`: a `schnorr-bcrypt-wrap-v1` login (SPEC §9.6):
 *   `deriveWrappedKeypair` (bcrypt at that cost, then Argon2id), then `prove`.
 */

import init, {
  ServerContext,
  decodeOpaqueLoginStartRequest,
  decodeUserRecord,
  deriveKeypair,
  deriveWrappedKeypair,
  decodeOpaqueRegisterStartRequest,
  generateOpaqueServerSetup,
  normalizePassword,
  opaqueLoginFinish,
  opaqueLoginStart,
  opaqueRegisterFinish,
  opaqueRegisterStart,
  prove,
} from "unsaid-wasm";
import { DEFAULT_KDF } from "@unsaid/client";

import { DEMO_REALM } from "../shared/config";

/** What is benchmarked: the client side of one login of this kind. */
export type BenchMode = "schnorr-v1" | "opaque-v1" | "bcrypt-wrap-10" | "bcrypt-wrap-12";

export const BENCH_MODES: readonly BenchMode[] = ["schnorr-v1", "opaque-v1", "bcrypt-wrap-10", "bcrypt-wrap-12"];

/** Display names of each mode and of its two phases. */
export const PHASES: Readonly<Record<BenchMode, { readonly title: string; readonly kdf: string; readonly proof: string }>> = {
  "schnorr-v1": { title: "Mode 1 (Schnorr)", kdf: "KDF (normalize + Argon2id + key)", proof: "Proof" },
  "opaque-v1": {
    title: "Mode 3 (OPAQUE)",
    kdf: "Login finish (Argon2id KSF + envelope + server check)",
    proof: "Login start (normalize + OPRF blind)",
  },
  "bcrypt-wrap-10": { title: "bcrypt wrap, cost 10", kdf: "KDF (bcrypt + Argon2id + key)", proof: "Proof" },
  "bcrypt-wrap-12": { title: "bcrypt wrap, cost 12", kdf: "KDF (bcrypt + Argon2id + key)", proof: "Proof" },
};

/** Parses a mode name; anything else is `schnorr-v1`. */
export function benchMode(value: unknown): BenchMode {
  return BENCH_MODES.find((m) => m === value) ?? "schnorr-v1";
}

/** One timed login computation. */
export interface BenchSample {
  readonly kdfMs: number;
  readonly proofMs: number;
}

const USERNAME = "bench";
// Public test values, not secrets: a benchmark password, 16-byte salts and challenge id, a
// 32-byte nonce and a 16-byte user id, all base64url.
const BENCH_INPUT = "unsaid bench: correct horse battery staple";
const SALT = "AQIDBAUGBwgJCgsMDQ4PEA";
const BCRYPT_SALT = "CQkJCQkJCQkJCQkJCQkJCQ";
const CHALLENGE_ID = "EBEREhMUFRYXGBkaGxwdHg";
const NONCE = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const USER_ID = "AAECAwQFBgcICQoLDA0ODw";
const KDF_JSON = JSON.stringify({ alg: DEFAULT_KDF.alg, m_kib: DEFAULT_KDF.m_kib, t: DEFAULT_KDF.t, p: DEFAULT_KDF.p });

/** Loads the WASM module; resolves its load time in ms (0 if it was already loaded). */
export async function loadWasm(): Promise<number> {
  const t0 = performance.now();
  await init();
  return performance.now() - t0;
}

/** The in-page OPAQUE server for `opaque-v1` runs: a context and one registered record. */
interface OpaqueServer {
  readonly ctx: ServerContext;
  readonly record: string;
}

let opaqueServer: OpaqueServer | undefined;

const encoder = new TextEncoder();
const body = (o: unknown): Uint8Array => encoder.encode(JSON.stringify(o));

/** Registers the bench user once with an in-page server (untimed). `loadWasm()` first. */
function opaque(): OpaqueServer {
  if (opaqueServer !== undefined) return opaqueServer;
  const ctx = new ServerContext(DEMO_REALM, "https://bench.invalid", false, crypto.getRandomValues(new Uint8Array(32)), undefined, KDF_JSON);
  ctx.setOpaqueServerSetup(generateOpaqueServerSetup());
  const pw = normalizePassword(BENCH_INPUT);
  try {
    const reg = opaqueRegisterStart(pw);
    const regStart = decodeOpaqueRegisterStartRequest(body({ username: USERNAME, request: reg.message }));
    const response = ctx.opaqueRegisterStart(regStart, undefined);
    regStart.free();
    const upload = opaqueRegisterFinish(reg, pw, DEMO_REALM, USERNAME, response);
    const { opaque_record: opaqueRecord } = JSON.parse(
      ctx.decodeOpaqueRegisterFinishRequest(body({ username: USERNAME, email: "bench@bench.invalid", upload })),
    ) as { opaque_record: string };
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const record = decodeUserRecord(
      JSON.stringify({
        record_version: 1,
        mode: "opaque-v1",
        username: USERNAME,
        user_id: USER_ID,
        opaque_record: opaqueRecord,
        email: "bench@bench.invalid",
        status: "active",
        record_rev: 0,
        created_at: now,
        updated_at: now,
      }),
    );
    opaqueServer = { ctx, record };
    return opaqueServer;
  } finally {
    pw.free();
  }
}

/** Mode 1 and the wrap modes: key derivation, then the login proof. */
function runSchnorr(mode: BenchMode): BenchSample {
  const t0 = performance.now();
  let key;
  if (mode === "schnorr-v1") {
    const pw = normalizePassword(BENCH_INPUT);
    try {
      key = deriveKeypair(pw, DEMO_REALM, USERNAME, SALT, KDF_JSON);
    } finally {
      pw.free();
    }
  } else {
    const cost = mode === "bcrypt-wrap-10" ? 10 : 12;
    key = deriveWrappedKeypair(BENCH_INPUT, cost, BCRYPT_SALT, DEMO_REALM, USERNAME, SALT, KDF_JSON);
  }
  const t1 = performance.now();
  try {
    const wire = mode === "schnorr-v1" ? "schnorr-v1" : "schnorr-bcrypt-wrap-v1";
    const proof = prove(key, "login", undefined, DEMO_REALM, USERNAME, wire, undefined, CHALLENGE_ID, NONCE);
    proof.free();
  } finally {
    key.free();
  }
  const t2 = performance.now();
  return { kdfMs: t1 - t0, proofMs: t2 - t1 };
}

/** Mode 3: login start, the server's answer (untimed), login finish (throws if the server fails). */
function runOpaque(): BenchSample {
  const server = opaque();
  const t0 = performance.now();
  const pw = normalizePassword(BENCH_INPUT);
  try {
    const login = opaqueLoginStart(pw);
    const t1 = performance.now();
    const start = decodeOpaqueLoginStartRequest(body({ username: USERNAME, request: login.message }));
    let response: string;
    try {
      const started = server.ctx.opaqueLoginStart(start, server.record);
      response = started.response;
      started.free();
    } finally {
      start.free();
    }
    const t2 = performance.now();
    opaqueLoginFinish(login, pw, DEMO_REALM, USERNAME, response);
    const t3 = performance.now();
    return { kdfMs: t3 - t2, proofMs: t1 - t0 };
  } finally {
    pw.free();
  }
}

/** Runs one client login computation of `mode`. `loadWasm()` first. */
export function runOnce(mode: BenchMode = "schnorr-v1"): BenchSample {
  return mode === "opaque-v1" ? runOpaque() : runSchnorr(mode);
}
