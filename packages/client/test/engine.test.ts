/**
 * The engine frees (zeroizes) every WASM secret handle exactly once, on success and on every
 * failure path, and as early as possible (CLAUDE.md rule 4, D-042 consequences for S10).
 */

import { describe, expect, it } from "vitest";
import { createEngine, EngineError, type WasmClientApi } from "../src/engine";
import { REALM, wasm } from "./harness";

const KDF = '{"alg":"argon2id","m_kib":19456,"t":2,"p":1}';
const SALT = "AAAAAAAAAAAAAAAAAAAAAA";

type Event = string;

/** Wraps the bindings so every handle records when it is created and freed. */
function tracked(): { api: WasmClientApi; events: Event[]; live: () => number } {
  const events: Event[] = [];
  let live = 0;
  function track<T extends { free(): void }>(kind: string, h: T): T {
    live++;
    events.push(`new ${kind}`);
    const free = h.free.bind(h);
    let freed = false;
    h.free = () => {
      if (freed) throw new Error(`double free of ${kind}`);
      freed = true;
      live--;
      events.push(`free ${kind}`);
      free();
    };
    return h;
  }
  const api: WasmClientApi = {
    normalizeUsername: (u) => wasm.normalizeUsername(u),
    normalizeEmail: (e) => wasm.normalizeEmail(e),
    normalizePassword: (p) => track("password", wasm.normalizePassword(p)),
    deriveKeypair: (...args) => {
      events.push("derive");
      return track("key", wasm.deriveKeypair(...args));
    },
    deriveWrappedKeypair: (...args) => {
      events.push("derive-wrapped");
      return track("key", wasm.deriveWrappedKeypair(...args));
    },
    prove: (...args) => {
      events.push("prove");
      return track("proof", wasm.prove(...args));
    },
    // OPAQUE states are moved into WASM by their `finish` (never `free()`d), so not tracked.
    opaqueRegisterStart: (...args) => wasm.opaqueRegisterStart(...args),
    opaqueRegisterFinish: (...args) => wasm.opaqueRegisterFinish(...args),
    opaqueLoginStart: (...args) => wasm.opaqueLoginStart(...args),
    opaqueLoginFinish: (...args) => wasm.opaqueLoginFinish(...args),
  };
  return { api, events, live: () => live };
}

function challenge(patch: Record<string, string> = {}) {
  return {
    realm: REALM,
    salt: SALT,
    kdf: KDF,
    mode: "schnorr-v1",
    challengeId: "AAAAAAAAAAAAAAAAAAAAAA",
    nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ...patch,
  };
}

function failure(fn: () => unknown): EngineError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(EngineError);
    return e as EngineError;
  }
  throw new Error("expected a failure");
}

describe("engine handle lifecycle", () => {
  it("login frees the password right after derive and the key right after prove", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    const { ticket, username } = engine.prepare("Alice", "pw");
    expect(username).toBe("alice");
    const proof = engine.login(ticket, challenge());
    expect(proof.commitment).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(proof.response).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t.events).toEqual(["new password", "derive", "new key", "free password", "prove", "new proof", "free key", "free proof"]);
    expect(t.live()).toBe(0);
    expect(engine.held).toBe(0);
  });

  it("register frees the password and the key", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    const { ticket } = engine.prepare("alice", "pw");
    const { publicKey } = engine.register(ticket, REALM, SALT, KDF);
    expect(publicKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t.live()).toBe(0);
    expect(engine.held).toBe(0);
  });

  it("the same password, salt and realm give the same X (deterministic derive)", () => {
    const engine = createEngine(wasm);
    const a = engine.register(engine.prepare("alice", "pw").ticket, REALM, SALT, KDF);
    const b = engine.register(engine.prepare("ALICE", "pw").ticket, REALM, SALT, KDF);
    const c = engine.register(engine.prepare("alice", "pw").ticket, "other.example", SALT, KDF);
    expect(a.publicKey).toBe(b.publicKey);
    expect(c.publicKey).not.toBe(a.publicKey);
  });

  it.each([
    ["a KDF outside the window", { kdf: '{"alg":"argon2id","m_kib":1024,"t":2,"p":1}' }, "kdf_params_out_of_window", ["new password", "derive", "free password"]],
    ["a bad salt", { salt: "AAAA" }, "invalid_encoding", ["new password", "derive", "free password"]],
    ["a bad nonce", { nonce: "AAAA" }, "invalid_encoding", ["new password", "derive", "new key", "free password", "prove", "free key"]],
    ["an unsupported mode", { mode: "opaque-v1" }, "invalid_argument", ["new password", "derive", "new key", "free password", "prove", "free key"]],
  ])("login with %s fails with %s and frees everything", (_name, patch, code, events) => {
    const t = tracked();
    const engine = createEngine(t.api);
    const { ticket } = engine.prepare("alice", "pw");
    expect(failure(() => engine.login(ticket, challenge(patch))).failure).toEqual({ code });
    expect(t.events).toEqual(events);
    expect(t.live()).toBe(0);
    expect(engine.held).toBe(0);
  });

  it("a consumed or unknown ticket is internal_error, and discard is idempotent", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    const { ticket } = engine.prepare("alice", "pw");
    engine.discard(ticket);
    engine.discard(ticket);
    expect(t.live()).toBe(0);
    expect(failure(() => engine.login(ticket, challenge())).failure).toEqual({ code: "internal_error" });
    expect(failure(() => engine.register(99, REALM, SALT, KDF)).failure).toEqual({ code: "internal_error" });
  });

  const UPGRADE = {
    realm: REALM,
    mode: "schnorr-v1",
    challengeId: "AQEBAQEBAQEBAQEBAQEBAQ",
    nonce: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
  };
  const KDF_V2 = '{"alg":"argon2id","m_kib":19456,"t":3,"p":1}';
  const SALT_2 = "BQUFBQUFBQUFBQUFBQUFBQ";

  it("a held login keeps the password and key until upgrade, which frees both (SPEC §9.5)", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    const { ticket } = engine.prepare("alice", "pw");
    const proof = engine.login(ticket, challenge(), true);
    expect(proof.response).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(t.events).toEqual(["new password", "derive", "new key", "prove", "new proof", "free proof"]);
    expect(t.live()).toBe(2);
    expect(engine.held).toBe(1);
    t.events.length = 0;
    const up = engine.upgrade(ticket, SALT_2, KDF_V2, UPGRADE);
    expect(up.publicKey).toBe(engine.register(engine.prepare("alice", "pw").ticket, REALM, SALT_2, KDF_V2).publicKey);
    expect(t.events.slice(0, 8)).toEqual([
      "derive",
      "new key",
      "free password",
      "free key",
      "prove",
      "new proof",
      "free key",
      "free proof",
    ]);
    expect(t.live()).toBe(0);
    expect(engine.held).toBe(0);
    // The proof is the old key's, for `upgrade`, over exactly the new record.
    const record = `{"salt":"${SALT_2}","kdf":${KDF_V2},"public_key":"${up.publicKey}"}`;
    const pw = wasm.normalizePassword("pw");
    const old = wasm.deriveKeypair(pw, REALM, "alice", SALT, KDF);
    pw.free();
    const ctx = new wasm.ServerContext(REALM, "https://example.com", false, new Uint8Array(32).fill(7), undefined, KDF_V2);
    const body = JSON.stringify({ challenge_id: UPGRADE.challengeId, commitment: up.commitment, response: up.response, new: JSON.parse(record) });
    const decoded = ctx.decodeUpgradeRequest(new TextEncoder().encode(body));
    const stored = new wasm.StoredChallenge(UPGRADE.challengeId, UPGRADE.nonce, "alice", "upgrade", 4_000_000_000);
    const rec = JSON.stringify({
      record_version: 1, mode: "schnorr-v1", username: "alice", user_id: "AAECAwQFBgcICQoLDA0ODw", salt: SALT,
      kdf: JSON.parse(KDF), public_key: old.publicKey, email: "a@b", status: "active", record_rev: 0,
      created_at: "2027-01-15T08:00:00Z", updated_at: "2027-01-15T08:00:00Z",
    });
    expect(ctx.verifyUpgradeProof(decoded, stored, "alice", rec, Math.floor(Date.now() / 1000))).toBe("AAECAwQFBgcICQoLDA0ODw");
    old.free();
  });

  it("a held login that fails, a discarded one, and a refused one free everything", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    let { ticket } = engine.prepare("alice", "pw");
    expect(failure(() => engine.login(ticket, challenge({ nonce: "AAAA" }), true)).failure).toEqual({ code: "invalid_encoding" });
    expect(t.events).toEqual(["new password", "derive", "new key", "prove", "free key", "free password"]);
    expect([t.live(), engine.held]).toEqual([0, 0]);

    ({ ticket } = engine.prepare("alice", "pw"));
    engine.login(ticket, challenge(), true);
    engine.discard(ticket);
    expect([t.live(), engine.held]).toEqual([0, 0]);
    expect(failure(() => engine.upgrade(ticket, SALT_2, KDF_V2, UPGRADE)).failure).toEqual({ code: "internal_error" });

    ({ ticket } = engine.prepare("alice", "pw"));
    engine.login(ticket, challenge(), true);
    expect(failure(() => engine.login(ticket, challenge())).failure).toEqual({ code: "internal_error" });
    expect([t.live(), engine.held]).toEqual([0, 0]);

    // An offered KDF outside the window: refused before anything is proved, everything freed.
    ({ ticket } = engine.prepare("alice", "pw"));
    engine.login(ticket, challenge(), true);
    const low = '{"alg":"argon2id","m_kib":1024,"t":2,"p":1}';
    expect(failure(() => engine.upgrade(ticket, SALT_2, low, UPGRADE)).failure).toEqual({ code: "kdf_params_out_of_window" });
    expect([t.live(), engine.held]).toEqual([0, 0]);
  });

  it("a bad username never normalizes the password", () => {
    const t = tracked();
    const engine = createEngine(t.api);
    expect(failure(() => engine.prepare("", "pw")).failure).toEqual({ code: "empty_string", field: "username" });
    expect(t.events).toEqual([]);
    expect(failure(() => engine.prepare("alice", "")).failure).toEqual({ code: "empty_string", field: "password" });
    expect(engine.held).toBe(0);
  });

  it("failures carry no input data", () => {
    const engine = createEngine(wasm);
    const e = failure(() => engine.prepare("alice", "secret\u0000password"));
    expect(JSON.stringify(e.failure)).not.toContain("secret");
    expect(e.message).toBe(e.failure.code);
  });
});
