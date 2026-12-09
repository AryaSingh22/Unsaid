// The extension's own rules (SPEC §13.3, D-078): the origin comes from the browser's sender data
// and must be a serialized http(s) origin that matches the frame URL; page requests are decoded
// strictly; OPAQUE-pinned accounts never get a Schnorr proof; a session never leaks tickets.

import { createEngine, type Engine } from "@unsaid/client/host";
import * as wasm from "unsaid-wasm-node";
import { describe, expect, it } from "vitest";

import { DEFAULT_MATCHES, parseMatches } from "../match-patterns.mjs";
import { asWebOrigin, bindingFor, senderOrigin, type SenderLike } from "../src/binding";
import { MAX_STRING, parseRequest } from "../src/requests";
import { EngineSession, MAX_TICKETS, type PinStore } from "../src/session";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const ORIGIN = "https://example.com";
const SENDER: SenderLike = { id: ID, tab: {}, frameId: 0, url: "https://example.com/login?x=1", origin: ORIGIN };
const PASSWORD = "correct horse battery staple";

describe("senderOrigin", () => {
  it("takes the browser's origin of a content script's frame", () => {
    expect(senderOrigin(SENDER, ID)).toBe(ORIGIN);
    expect(bindingFor(ORIGIN)).toBe("origin:https://example.com");
    expect(senderOrigin({ ...SENDER, url: "http://localhost:5173/lab", origin: "http://localhost:5173" }, ID)).toBe(
      "http://localhost:5173",
    );
  });

  it.each<[string, SenderLike]>([
    ["another extension", { ...SENDER, id: "other" }],
    ["no tab (an extension page)", { ...SENDER, tab: undefined }],
    ["no frame id", { ...SENDER, frameId: undefined }],
    ["no origin", { ...SENDER, origin: undefined }],
    ["no url", { ...SENDER, url: undefined }],
    ["an opaque origin", { ...SENDER, origin: "null" }],
    ["a non-web scheme", { ...SENDER, url: "chrome-extension://x/p.html", origin: "chrome-extension://x" }],
    ["a file origin", { ...SENDER, url: "file:///tmp/a.html", origin: "file://" }],
    ["a trailing slash", { ...SENDER, origin: "https://example.com/" }],
    ["an upper-case host", { ...SENDER, origin: "https://Example.com" }],
    ["an explicit default port", { ...SENDER, origin: "https://example.com:443" }],
    ["origin and url disagree", { ...SENDER, url: "https://evil.example/login" }],
    ["a malformed url", { ...SENDER, url: "::" }],
  ])("refuses %s", (_name, sender) => {
    expect(senderOrigin(sender, ID)).toBeNull();
  });

  it("asWebOrigin accepts only the ASCII serialization", () => {
    expect(asWebOrigin("https://xn--bcher-kva.example")).toBe("https://xn--bcher-kva.example");
    expect(asWebOrigin("https://bücher.example")).toBeNull();
    expect(asWebOrigin("http://127.0.0.1:5174")).toBe("http://127.0.0.1:5174");
    expect(asWebOrigin("https://user@example.com")).toBeNull();
  });
});

describe("build match list (R6 M3)", () => {
  it("defaults to the demo's loopback origins and says so", () => {
    expect(parseMatches(undefined)).toEqual({ matches: [...DEFAULT_MATCHES], usedDefault: true });
  });

  it("accepts https patterns and loopback http patterns", () => {
    const value = " https://example.com/* ,https://login.example.com:8443/*,http://localhost:5173/*,http://127.0.0.1/*";
    expect(parseMatches(value)).toEqual({
      matches: ["https://example.com/*", "https://login.example.com:8443/*", "http://localhost:5173/*", "http://127.0.0.1/*"],
      usedDefault: false,
    });
  });

  it.each([
    ["http for a public host", "http://example.com/*"],
    ["http for a LAN address", "http://192.168.1.10/*"],
    ["http for a localhost look-alike", "http://localhost.example.com/*"],
    ["a path", "https://example.com/login"],
    ["a wildcard host", "https://*.example.com/*"],
    ["all URLs", "<all_urls>"],
    ["another scheme", "file:///*"],
    ["an empty list", " , "],
  ])("refuses %s", (_label, value) => {
    expect(() => parseMatches(value)).toThrow(/UNSAID_EXTENSION_MATCHES/);
  });
});

describe("parseRequest", () => {
  const challenge = { realm: "r", salt: "s", kdf: "{}", mode: "schnorr-v1", challengeId: "c", nonce: "n" };

  it("accepts each operation with exactly its arguments", () => {
    expect(parseRequest({ id: 1, op: "prepare", args: { username: "a", password: "b" } })).not.toBeNull();
    expect(parseRequest({ id: 2, op: "login", args: { ticket: 1, challenge, hold: true } })).not.toBeNull();
    expect(parseRequest({ id: 3, op: "login", args: { ticket: 1, challenge: { ...challenge, bcrypt: { cost: 12, salt: "s" } }, typed: "x" } })).not.toBeNull();
    expect(parseRequest({ id: 4, op: "change", args: { ticket: 1, challenge, next: { salt: "s", kdf: "{}", publicKey: "p" } } })).not.toBeNull();
    expect(parseRequest({ id: 5, op: "discard", args: { ticket: 7 } })).not.toBeNull();
  });

  it.each<[string, unknown]>([
    ["not an object", "prepare"],
    ["an unknown op", { id: 1, op: "eval", args: {} }],
    ["an inherited op name", { id: 1, op: "toString", args: {} }],
    ["an extra top-level key", { id: 1, op: "discard", args: { ticket: 1 }, binding: "origin:https://evil.example" }],
    ["a client binding smuggled into a challenge", { id: 1, op: "login", args: { ticket: 1, challenge: { ...challenge, clientBinding: "origin:x" } } }],
    ["an extra argument", { id: 1, op: "prepare", args: { username: "a", password: "b", clientBinding: "x" } }],
    ["a missing argument", { id: 1, op: "prepare", args: { username: "a" } }],
    ["a wrong type", { id: 1, op: "discard", args: { ticket: "1" } }],
    ["a zero ticket", { id: 1, op: "discard", args: { ticket: 0 } }],
    ["a negative id", { id: -1, op: "discard", args: { ticket: 1 } }],
    ["an over-long string", { id: 1, op: "prepare", args: { username: "a", password: "x".repeat(MAX_STRING + 1) } }],
    ["an array for args", { id: 1, op: "discard", args: [1] }],
    // No policy prover in the extension (D-083): the op and the held registration are refused.
    ["a policy proof request", { id: 1, op: "policyProve", args: { ticket: 1, request: {} } }],
    ["a held registration", { id: 1, op: "register", args: { ticket: 1, realm: "r", salt: "s", kdf: "{}", hold: true } }],
    // Password screening is asynchronous and not served by the extension (D-084): refused.
    ["a password screen request", { id: 1, op: "screenPassword", args: { password: "p", field: "password" } }],
  ])("refuses %s", (_name, raw) => {
    expect(parseRequest(raw)).toBeNull();
  });
});

/** An in-memory pin store. */
function memoryPins(): PinStore & { readonly pinned: Set<string> } {
  const pinned = new Set<string>();
  return {
    pinned,
    has: async (o, u) => pinned.has(`${o} ${u}`),
    add: async (o, u) => void pinned.add(`${o} ${u}`),
  };
}

function session(pins: PinStore = memoryPins()): { s: EngineSession; engine: Engine } {
  const engine = createEngine(wasm, { clientBinding: bindingFor(ORIGIN) });
  return { s: new EngineSession(engine, ORIGIN, pins), engine };
}

function randomB64(n: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const KDF = JSON.stringify({ alg: "argon2id", m_kib: 19456, t: 2, p: 1 });

function loginChallenge(): Record<string, string> {
  return { realm: "example.com", salt: randomB64(16), kdf: KDF, mode: "schnorr-v1", challengeId: randomB64(16), nonce: randomB64(32) };
}

describe("EngineSession", () => {
  it("proves with the port's binding and reports it", async () => {
    const { s, engine } = session();
    const p = await s.handle({ id: 1, op: "prepare", args: { username: "Alice", password: PASSWORD } });
    expect(p).toMatchObject({ id: 1, ok: true, value: { username: "alice" } });
    const ticket = (p as { value: { ticket: number } }).value.ticket;
    const proof = await s.handle({ id: 2, op: "login", args: { ticket, challenge: loginChallenge() } });
    expect(proof).toMatchObject({ id: 2, ok: true, value: { clientBinding: "origin:https://example.com" } });
    expect(engine.held).toBe(0);
  });

  it("answers a malformed request with an error, and ignores one without an id", async () => {
    const { s } = session();
    expect(await s.handle({ id: 9, op: "prepare", args: { username: "a" } })).toEqual({ id: 9, ok: false, error: { code: "internal_error" } });
    expect(await s.handle({ op: "prepare" })).toBeNull();
    expect(await s.handle(null)).toBeNull();
  });

  it("refuses a Schnorr proof for an OPAQUE-pinned account and frees its ticket", async () => {
    const pins = memoryPins();
    await pins.add(ORIGIN, "alice");
    const { s, engine } = session(pins);
    const p = (await s.handle({ id: 1, op: "prepare", args: { username: "ALICE", password: PASSWORD } })) as { value: { ticket: number } };
    const res = await s.handle({ id: 2, op: "login", args: { ticket: p.value.ticket, challenge: loginChallenge(), hold: true } });
    expect(res).toEqual({ id: 2, ok: false, error: { code: "unsupported_mode" } });
    expect(engine.held).toBe(0);

    // The pin is per origin: the same name elsewhere is not affected.
    const other = new EngineSession(createEngine(wasm, { clientBinding: "origin:https://other.example" }), "https://other.example", pins);
    const q = (await other.handle({ id: 1, op: "prepare", args: { username: "alice", password: PASSWORD } })) as { value: { ticket: number } };
    expect(await other.handle({ id: 2, op: "login", args: { ticket: q.value.ticket, challenge: loginChallenge() } })).toMatchObject({ ok: true });

    // A change for a pinned account is refused the same way.
    const c = (await s.handle({ id: 3, op: "prepareChange", args: { username: "alice", oldPassword: PASSWORD, newPassword: `${PASSWORD}!` } })) as {
      value: { ticket: number };
    };
    const next = { salt: randomB64(16), kdf: KDF, publicKey: randomB64(32) };
    expect(await s.handle({ id: 4, op: "change", args: { ticket: c.value.ticket, challenge: loginChallenge(), next } })).toEqual({
      id: 4,
      ok: false,
      error: { code: "unsupported_mode" },
    });
    expect(engine.held).toBe(0);
  });

  it("a failing pin store refuses rather than proves", async () => {
    const broken: PinStore = { has: () => Promise.reject(new Error("storage")), add: () => Promise.resolve() };
    const { s, engine } = session(broken);
    const p = (await s.handle({ id: 1, op: "prepare", args: { username: "alice", password: PASSWORD } })) as { value: { ticket: number } };
    expect(await s.handle({ id: 2, op: "login", args: { ticket: p.value.ticket, challenge: loginChallenge() } })).toMatchObject({
      ok: false,
      error: { code: "unsupported_mode" },
    });
    expect(engine.held).toBe(0);
  });

  it("pins an account after an OPAQUE login the server proved itself in", async () => {
    // A real OPAQUE server (the nodejs build): register, then log in through the session.
    const setup = wasm.generateOpaqueServerSetup();
    const ctx = new wasm.ServerContext("example.com", ORIGIN, true, crypto.getRandomValues(new Uint8Array(32)), undefined, undefined);
    ctx.setOpaqueServerSetup(Uint8Array.from(setup));
    const pins = memoryPins();
    const { s, engine } = session(pins);
    const enc = (o: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(o));
    const prep = async (id: number): Promise<number> =>
      ((await s.handle({ id, op: "prepare", args: { username: "alice", password: PASSWORD } })) as { value: { ticket: number } }).value.ticket;

    const t1 = await prep(1);
    const regReq = (await s.handle({ id: 2, op: "opaqueRegisterStart", args: { ticket: t1 } })) as { value: { message: string } };
    const regStart = wasm.decodeOpaqueRegisterStartRequest(enc({ username: "alice", request: regReq.value.message }));
    const regResponse = ctx.opaqueRegisterStart(regStart, undefined);
    regStart.free();
    const up = (await s.handle({ id: 3, op: "opaqueRegisterFinish", args: { ticket: t1, realm: "example.com", response: regResponse } })) as {
      value: { upload: string };
    };
    const n = JSON.parse(ctx.decodeOpaqueRegisterFinishRequest(enc({ username: "alice", email: "alice@example.com", upload: up.value.upload }))) as Record<
      string,
      string
    >;
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const record = wasm.decodeUserRecord(
      JSON.stringify({
        record_version: 1,
        mode: "opaque-v1",
        username: "alice",
        user_id: randomB64(16),
        opaque_record: n["opaque_record"],
        email: "alice@example.com",
        status: "active",
        record_rev: 0,
        created_at: now,
        updated_at: now,
      }),
    );
    expect(pins.pinned.size).toBe(0); // Registration alone pins nothing.

    const t2 = await prep(4);
    const loginReq = (await s.handle({ id: 5, op: "opaqueLoginStart", args: { ticket: t2 } })) as { value: { message: string } };
    const start = wasm.decodeOpaqueLoginStartRequest(enc({ username: "alice", request: loginReq.value.message }));
    const started = ctx.opaqueLoginStart(start, record);
    start.free();
    const fin = await s.handle({ id: 6, op: "opaqueLoginFinish", args: { ticket: t2, realm: "example.com", response: started.response } });
    started.free();
    expect(fin).toMatchObject({ ok: true });
    expect([...pins.pinned]).toEqual([`${ORIGIN} alice`]);
    expect(engine.held).toBe(0);
  });

  it(`caps held tickets at ${MAX_TICKETS} and frees everything on close`, async () => {
    const { s, engine } = session();
    for (let i = 0; i < MAX_TICKETS; i++) {
      expect(await s.handle({ id: i, op: "prepare", args: { username: "alice", password: PASSWORD } })).toMatchObject({ ok: true });
    }
    expect(await s.handle({ id: 99, op: "prepare", args: { username: "alice", password: PASSWORD } })).toMatchObject({ ok: false });
    expect(engine.held).toBe(MAX_TICKETS);
    s.close();
    expect(engine.held).toBe(0);
  });
});
