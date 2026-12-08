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
    prove: (...args) => {
      events.push("prove");
      return track("proof", wasm.prove(...args));
    },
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
