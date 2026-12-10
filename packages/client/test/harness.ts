/**
 * Test harness: a mocked `fetch` backed by a real verifier (the nodejs build of `unsaid-wasm`,
 * `ServerContext`), and a fake Web Worker that serves the engine over a real `MessageChannel`
 * (so every message is structured-cloned, as with a real worker).
 */

import * as wasm from "@unsaid/wasm/node";
import { createEngine, type Engine } from "../src/engine";
import { serveEngine, type WorkerLike } from "../src/rpc";
import { toBase64Url } from "../src/wire";

export const REALM = "example.com";
export const ORIGIN = "https://example.com";
/** One OPAQUE server setup for every mock server (generating one is cheap, but keep it stable). */
export const OPAQUE_SETUP = wasm.generateOpaqueServerSetup();

/** One request the mocked `fetch` received. */
export interface Call {
  readonly path: string;
  readonly body: string;
  readonly init: RequestInit;
}

/** A handler that may replace the mock server's answer for one path. */
export type Override = (body: string) => Response | undefined;

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function rfc3339(unixSecs: number): string {
  return new Date(unixSecs * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function random(n: number): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(n)));
}

/**
 * `record` with `next`'s credentials swapped in (as `swapCredentials` / `resetCredentials`, D-064):
 * the matching mode, the other kind's fields removed, `record_rev` + 1.
 */
function swapped(record: Record<string, unknown>, next: Record<string, unknown>): string {
  const {
    salt: _s,
    kdf: _k,
    public_key: _p,
    opaque_record: _o,
    bcrypt: _b,
    legacy_hash: _l,
    ...rest
  } = record;
  const mode = Object.hasOwn(next, "opaque_record") ? "opaque-v1" : "schnorr-v1";
  return wasm.decodeUserRecord(
    JSON.stringify({ ...rest, ...next, mode, record_rev: (record["record_rev"] as number) + 1 }),
  );
}

/**
 * An in-memory Unsaid server following the D-042 helper order. Registered records are made
 * `active` directly (email verification is S13). The "session" is the username of the last
 * successful login (the real cookie is the browser's business), so `password/change` works.
 */
export class MockServer {
  readonly ctx: wasm.ServerContext;
  readonly records = new Map<string, string>();
  readonly challenges = new Map<
    string,
    {
      nonce: string;
      username: string;
      purpose: "login" | "change-password" | "upgrade" | "opaque-login" | "opaque-change";
      expiresAt: number;
      /** OPAQUE only: the server's login state and the record revision at start (D-063, D-064). */
      opaque?: { state: string; rev: number | null };
    }
  >();
  /** The logged-in user, or `undefined`. */
  session: string | undefined;
  /** Live reset tokens: SHA-256 (base64url) → username. */
  readonly resets = new Map<string, string>();
  /** Live upgrade tokens of legacy logins (SPEC §9.6): SHA-256 (base64url) → username. */
  readonly upgradeTokens = new Map<string, string>();
  /** The fragment of the last reset link "mailed" (`t=<token>&u=<username>`), if any. */
  lastResetLink: string | undefined;
  readonly calls: Call[] = [];
  readonly overrides = new Map<string, Override>();
  now = Math.floor(Date.now() / 1000);
  /** As if `onPrimaryAuthSuccess` asked for a second factor on `legacy/login` (D-058). */
  secondFactor = false;

  /**
   * `defaultKdf` (JSON): the server's current default; records below it are offered upgrades.
   * `requireOriginBinding`: refuse `web-unbound` proofs (SPEC §13.3).
   */
  constructor(defaultKdf?: string, requireOriginBinding = false) {
    this.ctx = new wasm.ServerContext(
      REALM,
      ORIGIN,
      requireOriginBinding,
      crypto.getRandomValues(new Uint8Array(32)),
      undefined,
      defaultKdf,
    );
    // The imported test hashes have cost 4; so does the dummy (SPEC §9.6 "same cost").
    this.ctx.setLegacyDummyCost(4);
    this.ctx.setOpaqueServerSetup(Uint8Array.from(OPAQUE_SETUP));
  }

  /** Stores an imported `legacy-bcrypt` account (SPEC §9.6) with bcrypt hash `hash`. */
  importLegacy(username: string, hash: string): void {
    const record = {
      record_version: 1,
      mode: "legacy-bcrypt",
      username,
      user_id: random(16),
      legacy_hash: hash,
      email: `${username}@example.com`,
      status: "active",
      record_rev: 0,
      created_at: rfc3339(this.now),
      updated_at: rfc3339(this.now),
    };
    this.records.set(username, wasm.decodeUserRecord(JSON.stringify(record)));
  }

  /**
   * Stores `username` as `tools/migrate-bcrypt` would leave it (SPEC §9.6 instant wrapping):
   * imported with bcrypt hash `hash`, then wrapped (the hash is gone).
   */
  importWrapped(username: string, hash: string): void {
    this.importLegacy(username, hash);
    this.records.set(username, wasm.wrapLegacyRecord(this.records.get(username) ?? "", REALM, undefined, this.now));
  }

  /** The SHA-256 (base64url) of a 32-byte token, through the server's own decoder. */
  #tokenHash(token: string): string {
    return wasm.decodeVerifyRequest(new TextEncoder().encode(JSON.stringify({ token })));
  }

  /** The `fetch` to hand to the client. */
  readonly fetch = async (input: string, init: RequestInit): Promise<Response> => {
    const path = input.replace(/^\/unsaid/, "");
    const body = typeof init.body === "string" ? init.body : "";
    this.calls.push({ path, body, init });
    const override = this.overrides.get(path)?.(body);
    if (override !== undefined) return override;
    try {
      return this.#handle(path, new TextEncoder().encode(body));
    } catch (e) {
      const status = (e as { status?: number }).status ?? 500;
      const code = (e as { code?: string }).code ?? "internal_error";
      return json(status, { error: status === 500 ? "internal_error" : code });
    }
  };

  #handle(path: string, body: Uint8Array): Response {
    switch (path) {
      case "/register": {
        const n = JSON.parse(this.ctx.decodeRegisterRequest(body)) as Record<string, unknown>;
        const username = n["username"] as string;
        if (!this.records.has(username)) {
          const record = {
            record_version: 1,
            mode: "schnorr-v1",
            username,
            user_id: random(16),
            salt: n["salt"],
            kdf: n["kdf"],
            public_key: n["public_key"],
            email: n["email"],
            status: "active",
            record_rev: 0,
            created_at: rfc3339(this.now),
            updated_at: rfc3339(this.now),
          };
          this.records.set(username, wasm.decodeUserRecord(JSON.stringify(record)));
        }
        return json(202, { status: "check_email" });
      }
      case "/opaque/register/start": {
        // The account's key only for a free or pending name (R4 C1, D-066).
        const start = wasm.decodeOpaqueRegisterStartRequest(body);
        try {
          return json(200, { response: this.ctx.opaqueRegisterStart(start, this.records.get(start.username)) });
        } finally {
          start.free();
        }
      }
      case "/opaque/password/reset/start": {
        // The live token's account key; the token is not consumed (R4 C1, D-066).
        const start = wasm.decodeOpaqueResetStartRequest(body);
        try {
          const username = this.resets.get(start.tokenHash);
          if (username === undefined || !this.records.has(username)) return json(401, { error: "invalid_credentials" });
          return json(200, { response: this.ctx.opaqueResetStart(start, username) });
        } finally {
          start.free();
        }
      }
      case "/opaque/register/finish": {
        const n = JSON.parse(this.ctx.decodeOpaqueRegisterFinishRequest(body)) as Record<string, string>;
        const username = n["username"] ?? "";
        if (!this.records.has(username)) {
          const record = {
            record_version: 1,
            mode: "opaque-v1",
            username,
            user_id: random(16),
            opaque_record: n["opaque_record"],
            email: n["email"],
            status: "active",
            record_rev: 0,
            created_at: rfc3339(this.now),
            updated_at: rfc3339(this.now),
          };
          this.records.set(username, wasm.decodeUserRecord(JSON.stringify(record)));
        }
        return json(202, { status: "check_email" });
      }
      case "/opaque/login/start": {
        const start = wasm.decodeOpaqueLoginStartRequest(body);
        try {
          const username = start.username;
          const stored = this.records.get(username);
          const started = this.ctx.opaqueLoginStart(start, stored);
          try {
            // The sealed state opens only under the id WASM made (R4 I1, D-067).
            const id = started.challengeId;
            const expiresAt = this.now + 60;
            const rev = stored === undefined ? null : ((JSON.parse(stored) as { record_rev: number }).record_rev);
            this.challenges.set(id, { nonce: random(32), username, purpose: "opaque-login", expiresAt, opaque: { state: started.state, rev } });
            return json(200, { challenge_id: id, response: started.response, expires_at: rfc3339(expiresAt) });
          } finally {
            started.free();
          }
        } finally {
          start.free();
        }
      }
      case "/opaque/login/finish": {
        const finish = wasm.decodeOpaqueLoginFinishRequest(body);
        try {
          const c = this.challenges.get(finish.challengeId);
          this.challenges.delete(finish.challengeId);
          if (c?.opaque === undefined) return json(401, { error: "invalid_credentials" });
          const stored = this.records.get(finish.username);
          this.ctx.verifyOpaqueLogin(finish, finish.challengeId, c.username, c.purpose, c.expiresAt, c.opaque.state, c.opaque.rev, stored, this.now);
          this.session = finish.username;
          return json(200, { status: "ok" });
        } finally {
          finish.free();
        }
      }
      case "/opaque/password/change/start": {
        const start = wasm.decodeOpaquePasswordChangeStartRequest(body);
        try {
          const username = this.session;
          const stored = username === undefined ? undefined : this.records.get(username);
          if (username === undefined || stored === undefined) return json(401, { error: "invalid_credentials" });
          const started = this.ctx.opaqueChangeStart(start, username, stored);
          try {
            const id = started.challengeId;
            const expiresAt = this.now + 60;
            const rev = (JSON.parse(stored) as { record_rev: number }).record_rev;
            this.challenges.set(id, { nonce: random(32), username, purpose: "opaque-change", expiresAt, opaque: { state: started.state, rev } });
            return json(200, {
              challenge_id: id,
              response: started.response,
              registration_response: started.registrationResponse,
              expires_at: rfc3339(expiresAt),
            });
          } finally {
            started.free();
          }
        } finally {
          start.free();
        }
      }
      case "/opaque/password/change": {
        const change = this.ctx.decodeOpaquePasswordChangeRequest(body);
        try {
          const username = this.session;
          if (username === undefined) return json(401, { error: "invalid_credentials" });
          const c = this.challenges.get(change.challengeId);
          this.challenges.delete(change.challengeId);
          if (c?.opaque === undefined) return json(401, { error: "invalid_credentials" });
          const current = this.records.get(username);
          this.ctx.verifyOpaqueChange(change, username, change.challengeId, c.username, c.purpose, c.expiresAt, c.opaque.state, c.opaque.rev, current, this.now);
          const record = JSON.parse(current ?? "{}") as Record<string, unknown>;
          if (record["record_rev"] !== c.opaque.rev) return json(401, { error: "invalid_credentials" });
          this.records.set(username, swapped(record, JSON.parse(change.newRecord) as Record<string, unknown>));
          return json(200, { status: "ok" });
        } finally {
          change.free();
        }
      }
      case "/opaque/password/reset/complete": {
        const reset = this.ctx.decodeOpaqueResetCompleteRequest(body);
        try {
          const username = this.resets.get(reset.tokenHash);
          this.resets.delete(reset.tokenHash);
          const current = username === undefined ? undefined : this.records.get(username);
          if (username === undefined || current === undefined) return json(401, { error: "invalid_credentials" });
          const record = JSON.parse(current) as Record<string, unknown>;
          this.records.set(
            username,
            swapped({ ...record, status: "active" }, JSON.parse(reset.newRecord) as Record<string, unknown>),
          );
          this.session = undefined;
          return json(200, { status: "ok" });
        } finally {
          reset.free();
        }
      }
      case "/login/start": {
        const username = wasm.decodeLoginStartRequest(body);
        // The record's parameters, the fake template's, or (legacy) its mode with the template's;
        // a wrapped record adds `bcrypt` (SPEC §9.6).
        const { salt, kdf, mode, bcrypt } = JSON.parse(this.ctx.loginStartParams(username, this.records.get(username))) as {
          salt: string;
          kdf: unknown;
          mode: string;
          bcrypt?: unknown;
        };
        const id = random(16);
        const nonce = random(32);
        const expiresAt = this.now + 60;
        this.challenges.set(id, { nonce, username, purpose: "login", expiresAt });
        const extra = bcrypt === undefined ? {} : { bcrypt };
        return json(200, { challenge_id: id, nonce, salt, kdf, mode, expires_at: rfc3339(expiresAt), ...extra });
      }
      case "/legacy/login": {
        const login = wasm.decodeLegacyLoginRequest(body);
        try {
          const username = login.username;
          this.ctx.verifyLegacyLogin(login, this.records.get(username));
          const token = random(32);
          this.upgradeTokens.set(this.#tokenHash(token), username);
          // With a second factor: the token, but no session yet (SPEC §9.6, D-058).
          if (!this.secondFactor) this.session = username;
          return json(200, {
            status: this.secondFactor ? "second_factor_required" : "ok",
            upgrade: {
              kdf: JSON.parse(this.ctx.defaultKdf),
              upgrade_token: token,
              expires_at: rfc3339(this.now + wasm.upgradeTokenTtlSecs()),
              mode: "schnorr-v1",
            },
          });
        } finally {
          login.free();
        }
      }
      case "/login/finish": {
        const finish = wasm.decodeLoginFinishRequest(body);
        const c = this.challenges.get(finish.challengeId);
        this.challenges.delete(finish.challengeId);
        if (c === undefined) return json(401, { error: "invalid_credentials" });
        const stored = new wasm.StoredChallenge(finish.challengeId, c.nonce, c.username, c.purpose, c.expiresAt);
        this.ctx.checkLoginChallenge(finish, stored, this.now);
        const record = this.records.get(finish.username);
        this.ctx.verifyLoginProof(finish, stored, record, this.now);
        this.session = finish.username;
        const params = this.ctx.upgradeParams(record ?? "");
        if (params === undefined) return json(200, { status: "ok" });
        const { kdf, mode } = JSON.parse(params) as { kdf: unknown; mode: string };
        const id = random(16);
        const nonce = random(32);
        const expiresAt = this.now + 60;
        this.challenges.set(id, { nonce, username: finish.username, purpose: "upgrade", expiresAt });
        return json(200, {
          status: "ok",
          upgrade: { kdf, mode, challenge_id: id, nonce, expires_at: rfc3339(expiresAt) },
        });
      }
      case "/password/change/start": {
        wasm.decodePasswordChangeStartRequest(body);
        const username = this.session;
        const stored = username === undefined ? undefined : this.records.get(username);
        if (username === undefined || stored === undefined) return json(401, { error: "invalid_credentials" });
        const { salt, kdf, mode, bcrypt } = JSON.parse(this.ctx.loginStartParams(username, stored)) as {
          salt: string;
          kdf: unknown;
          mode: string;
          bcrypt?: unknown;
        };
        const id = random(16);
        const nonce = random(32);
        const expiresAt = this.now + 60;
        this.challenges.set(id, { nonce, username, purpose: "change-password", expiresAt });
        const extra = bcrypt === undefined ? {} : { bcrypt };
        return json(200, { challenge_id: id, nonce, salt, kdf, mode, expires_at: rfc3339(expiresAt), ...extra });
      }
      case "/password/change": {
        const change = this.ctx.decodePasswordChangeRequest(body);
        const username = this.session;
        if (username === undefined) return json(401, { error: "invalid_credentials" });
        const c = this.challenges.get(change.challengeId);
        this.challenges.delete(change.challengeId);
        if (c === undefined) return json(401, { error: "invalid_credentials" });
        const stored = new wasm.StoredChallenge(change.challengeId, c.nonce, c.username, c.purpose, c.expiresAt);
        this.ctx.checkChangeChallenge(change, stored, username, this.now);
        const current = this.records.get(username);
        this.ctx.verifyChangeProof(change, stored, username, current, this.now);
        const record = JSON.parse(current ?? "{}") as Record<string, unknown>;
        const next = JSON.parse(change.newRecord) as Record<string, unknown>;
        this.records.set(
          username,
          wasm.decodeUserRecord(
            JSON.stringify({ ...record, ...next, record_rev: (record["record_rev"] as number) + 1 }),
          ),
        );
        return json(200, { status: "ok" });
      }
      case "/upgrade": {
        const up = this.ctx.decodeUpgradeRequest(body);
        const username = this.session;
        if (username === undefined) return json(401, { error: "invalid_credentials" });
        if (up.form === "token") {
          // SPEC §9.6 step 4: the session user's live token; swap and delete the hash at once.
          const owner = this.upgradeTokens.get(up.tokenHash);
          this.upgradeTokens.delete(up.tokenHash);
          const current = this.records.get(username);
          if (owner !== username || current === undefined) return json(401, { error: "invalid_credentials" });
          const { legacy_hash: _gone, ...record } = JSON.parse(current) as Record<string, unknown>;
          const next = JSON.parse(up.newRecord) as Record<string, unknown>;
          this.records.set(
            username,
            wasm.decodeUserRecord(
              JSON.stringify({ ...record, ...next, mode: "schnorr-v1", record_rev: (record["record_rev"] as number) + 1 }),
            ),
          );
          return json(200, { status: "ok" });
        }
        const c = this.challenges.get(up.challengeId);
        this.challenges.delete(up.challengeId);
        if (c === undefined) return json(401, { error: "invalid_credentials" });
        const stored = new wasm.StoredChallenge(up.challengeId, c.nonce, c.username, c.purpose, c.expiresAt);
        this.ctx.checkUpgradeChallenge(up, stored, username, this.now);
        const current = this.records.get(username);
        this.ctx.verifyUpgradeProof(up, stored, username, current, this.now);
        // The swap: schnorr-v1, and a wrapped record's `bcrypt` goes (SPEC §9.5, §9.6).
        const { bcrypt: _wrap, ...record } = JSON.parse(current ?? "{}") as Record<string, unknown>;
        const next = JSON.parse(up.newRecord) as Record<string, unknown>;
        this.records.set(
          username,
          wasm.decodeUserRecord(
            JSON.stringify({ ...record, ...next, mode: "schnorr-v1", record_rev: (record["record_rev"] as number) + 1 }),
          ),
        );
        return json(200, { status: "ok" });
      }
      case "/password/reset/request": {
        const email = wasm.decodeResetRequest(body);
        for (const stored of this.records.values()) {
          const record = JSON.parse(stored) as Record<string, unknown>;
          if (record["email"] !== email) continue;
          const bytes = crypto.getRandomValues(new Uint8Array(32));
          const token = toBase64Url(bytes);
          // The token's SHA-256, through the same construction the server's decoders use.
          const hash = wasm.decodeVerifyRequest(new TextEncoder().encode(JSON.stringify({ token })));
          this.resets.set(hash, record["username"] as string);
          this.lastResetLink = `t=${token}&u=${encodeURIComponent(record["username"] as string)}`;
        }
        return json(202, { status: "check_email" });
      }
      case "/password/reset/complete": {
        const reset = this.ctx.decodeResetCompleteRequest(body);
        const username = this.resets.get(reset.tokenHash);
        this.resets.delete(reset.tokenHash);
        const current = username === undefined ? undefined : this.records.get(username);
        if (username === undefined || current === undefined) return json(401, { error: "invalid_credentials" });
        const record = JSON.parse(current) as Record<string, unknown>;
        this.records.set(
          username,
          swapped({ ...record, status: "active" }, JSON.parse(reset.newRecord) as Record<string, unknown>),
        );
        this.session = undefined;
        return json(200, { status: "ok" });
      }
      default:
        return json(404, { error: "not_found" });
    }
  }

  /** Bodies of every request to `path`, parsed. */
  bodies(path: string): Record<string, unknown>[] {
    return this.calls.filter((c) => c.path === path).map((c) => JSON.parse(c.body) as Record<string, unknown>);
  }
}

/** A fake worker: the engine (nodejs build) behind a real `MessageChannel`. */
export class FakeWorker implements WorkerLike {
  readonly engine: Engine;
  /** Every request the main thread sent, after structured clone. */
  readonly received: unknown[] = [];
  readonly #main: MessagePort;
  readonly #inner: MessagePort;
  readonly #listeners = new Map<string, ((event: Event) => void)[]>();

  constructor(engine: Engine = createEngine(wasm)) {
    this.engine = engine;
    const channel = new MessageChannel();
    this.#main = channel.port1;
    this.#inner = channel.port2;
    this.#inner.addEventListener("message", (event) => this.received.push(event.data));
    serveEngine(Promise.resolve(engine), this.#inner);
    this.#inner.start();
    this.#main.start();
  }

  postMessage(message: unknown): void {
    this.#main.postMessage(message);
  }

  addEventListener(type: "message" | "error" | "messageerror", listener: (event: Event) => void): void {
    if (type === "message") {
      this.#main.addEventListener("message", listener);
    }
    const list = this.#listeners.get(type) ?? [];
    list.push(listener);
    this.#listeners.set(type, list);
  }

  /** Simulates a crash (`error` event). */
  crash(): void {
    for (const l of this.#listeners.get("error") ?? []) l(new Event("error"));
  }

  terminated = false;

  terminate(): void {
    this.terminated = true;
    this.#main.close();
    this.#inner.close();
  }
}

export { wasm };
