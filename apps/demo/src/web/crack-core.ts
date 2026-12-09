/**
 * The attack lab's dictionary attack (SPEC §14 panel 3, S23, D-071): tries each word of a small
 * wordlist against each record of a database dump, the way an attacker with only the database
 * would. Runs in a Web Worker (`crack.worker.ts`).
 *
 * - **bcrypt** (legacy site): `bcryptjs.compareSync(word, hash)`: one bcrypt per guess.
 * - **`schnorr-v1`** (Mode 1): the record holds `salt`, `kdf` and the public key `X`; the realm is
 *   public (it is in the page). A guess costs what a login costs the client: `normalizePassword`,
 *   then `deriveKeypair` (Argon2id + key), and the guess is right if the public key equals `X`.
 *   The WASM calls are the ones `@unsaid/client` makes; no new code is added to the bundle.
 * - **`opaque-v1`** (Mode 3): there is no guess to test. Checking one needs the OPRF output for the
 *   guess, which needs the server's OPRF key, which is derived from the OPAQUE `ServerSetup`. That
 *   setup is a server secret and not in the database (SPEC §7.2, §11). So the record is reported
 *   as not attackable and no work is done (no custom OPAQUE code, CLAUDE.md rule 2).
 *
 * Cracked passwords are reported to the page, which shows them: that is the point of the panel.
 * They are never logged, stored or sent anywhere. They come from the public wordlist (`wordlist.ts`).
 */

import bcrypt from "bcryptjs";
import init, { deriveKeypair, normalizePassword } from "unsaid-wasm";

import { DEMO_REALM } from "../shared/config";
import type { Dump } from "../shared/dump";

export { WEAK_VICTIM_PASSWORDS, WORDLIST } from "./wordlist";

/** Which kind of record a target is. */
export type CrackSystem = "bcrypt" | "schnorr-v1" | "opaque-v1";

/** One record to attack. */
export type CrackTarget =
  | { id: number; system: "bcrypt"; username: string; hash: string }
  | { id: number; system: "schnorr-v1"; username: string; salt: string; kdf: Record<string, unknown>; publicKey: string }
  | { id: number; system: "opaque-v1"; username: string };

/** How the attack on one record ended. */
export type CrackOutcome = "cracked" | "not_found" | "not_attackable" | "error";

/** What the cracker reports. */
export type CrackEvent =
  | { kind: "progress"; id: number; tried: number; ms: number }
  | { kind: "result"; id: number; outcome: CrackOutcome; /** The wordlist entry that matched (`cracked` only). */ word: string | null; tried: number; ms: number };

/** The records of a dump as targets, legacy first, in dump order. */
export function targetsOf(dump: Dump): CrackTarget[] {
  let id = 0;
  const out: CrackTarget[] = dump.legacy.map((r) => ({ id: id++, system: "bcrypt", username: r.username, hash: r.hash }));
  for (const r of dump.unsaid) {
    out.push(
      r.mode === "schnorr-v1"
        ? { id: id++, system: "schnorr-v1", username: r.username, salt: r.salt, kdf: r.kdf, publicKey: r.public_key }
        : { id: id++, system: "opaque-v1", username: r.username },
    );
  }
  return out;
}

/** Whether `word` is the password behind `target`. Throws if the record cannot be used. */
function test(target: Exclude<CrackTarget, { system: "opaque-v1" }>, word: string): boolean {
  if (target.system === "bcrypt") return bcrypt.compareSync(word, target.hash);
  const pw = normalizePassword(word);
  try {
    const key = deriveKeypair(pw, DEMO_REALM, target.username, target.salt, JSON.stringify(target.kdf));
    try {
      return key.publicKey === target.publicKey;
    } finally {
      key.free();
    }
  } finally {
    pw.free();
  }
}

/** Attacks every target with every word, in order, reporting through `report`. Loads the WASM first. */
export async function crackAll(targets: readonly CrackTarget[], words: readonly string[], report: (e: CrackEvent) => void): Promise<void> {
  await init();
  for (const target of targets) {
    if (target.system === "opaque-v1") {
      report({ kind: "result", id: target.id, outcome: "not_attackable", word: null, tried: 0, ms: 0 });
      continue;
    }
    const t0 = performance.now();
    let tried = 0;
    let found: string | null = null;
    let failed = false;
    for (const word of words) {
      try {
        tried++;
        if (test(target, word)) found = word;
      } catch {
        failed = true;
      }
      if (failed || found !== null) break;
      report({ kind: "progress", id: target.id, tried, ms: performance.now() - t0 });
    }
    report({
      kind: "result",
      id: target.id,
      outcome: failed ? "error" : found !== null ? "cracked" : "not_found",
      word: found,
      tried,
      ms: performance.now() - t0,
    });
  }
}
