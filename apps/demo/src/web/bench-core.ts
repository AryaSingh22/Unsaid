/**
 * The client's secret work, timed (SPEC §17 "Client KDF + proof"): exactly the WASM calls
 * `@unsaid/client`'s engine makes for a login, with the `kdf_v1` defaults, on fixed public test
 * inputs. Runs in a Web Worker (like the client) or on the main thread.
 *
 * - `kdfMs`: `normalizePassword` + `deriveKeypair` (Argon2id, then the scalar and `X`).
 * - `proofMs`: `prove` (transcript + Schnorr).
 */

import init, { deriveKeypair, normalizePassword, prove } from "unsaid-wasm";
import { DEFAULT_KDF } from "@unsaid/client";

import { DEMO_REALM } from "../shared/config";

/** One timed login computation. */
export interface BenchSample {
  readonly kdfMs: number;
  readonly proofMs: number;
}

const USERNAME = "bench";
// Public test values, not secrets: a benchmark password, a 16-byte salt and challenge id, and
// a 32-byte nonce, all base64url.
const BENCH_INPUT = "unsaid bench: correct horse battery staple";
const SALT = "AQIDBAUGBwgJCgsMDQ4PEA";
const CHALLENGE_ID = "EBEREhMUFRYXGBkaGxwdHg";
const NONCE = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
const KDF_JSON = JSON.stringify({ alg: DEFAULT_KDF.alg, m_kib: DEFAULT_KDF.m_kib, t: DEFAULT_KDF.t, p: DEFAULT_KDF.p });

/** Loads the WASM module; resolves its load time in ms (0 if it was already loaded). */
export async function loadWasm(): Promise<number> {
  const t0 = performance.now();
  await init();
  return performance.now() - t0;
}

/** Runs one KDF + proof. `loadWasm()` first. */
export function runOnce(): BenchSample {
  const t0 = performance.now();
  const pw = normalizePassword(BENCH_INPUT);
  let key;
  try {
    key = deriveKeypair(pw, DEMO_REALM, USERNAME, SALT, KDF_JSON);
  } finally {
    pw.free();
  }
  const t1 = performance.now();
  try {
    const proof = prove(key, "login", undefined, DEMO_REALM, USERNAME, "schnorr-v1", undefined, CHALLENGE_ID, NONCE);
    proof.free();
  } finally {
    key.free();
  }
  const t2 = performance.now();
  return { kdfMs: t1 - t0, proofMs: t2 - t1 };
}
