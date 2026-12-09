// Client-side password checks (SPEC §12.1–12.2, S31, D-084): the length minimum, the opt-in
// Have I Been Pwned range check against a mocked range API, the NIST-style guidance, and the
// engine host fallback of extension mode.

import { createHash } from "node:crypto";

import { afterEach, describe, expect, it } from "vitest";

import { createEngine } from "../src/engine";
import {
  createUnsaidClient,
  HIBP_RANGE_URL,
  parseResetLink,
  passwordGuidance,
  passwordIssueOf,
  UnsaidClientError,
  type UnsaidClient,
  type UnsaidClientOptions,
  type UnsaidPasswordCheckConfig,
} from "../src/index";
import { answerRequest, type EngineRequest, type WorkerLike } from "../src/rpc";
import { FakeWorker, MockServer, REALM, wasm } from "./harness";

const STRONG = "correct horse battery staple";
const BREACHED = "an often leaked passphrase";

/** SHA-1 of `s`'s UTF-8 bytes, uppercase hex, as the Pwned Passwords API lists it. */
function sha1(s: string): string {
  return createHash("sha1").update(s, "utf8").digest("hex").toUpperCase();
}

/** A filler range line that matches no test password. */
function filler(i: number, count: number): string {
  return `${i.toString(16).toUpperCase().padStart(35, "0")}:${count}`;
}

/**
 * A mocked range answer for `prefix`: filler lines, padding lines (count 0), and every password
 * of `listed` whose hash starts with the prefix, with its count (`0` = a padding line for it).
 */
function rangeFor(prefix: string, listed: ReadonlyMap<string, number>): string {
  const lines = [filler(1, 12), filler(2, 3), filler(3, 0), filler(4, 0)];
  for (const [password, count] of listed) {
    const h = sha1(password);
    if (h.startsWith(prefix)) lines.splice(2, 0, `${h.slice(5)}:${count}`);
  }
  return lines.join("\r\n");
}

interface HibpCall {
  readonly url: string;
  readonly init: RequestInit;
}

interface Setup {
  readonly server: MockServer;
  readonly worker: FakeWorker;
  readonly client: UnsaidClient;
  readonly hibp: HibpCall[];
  /** Every answer the worker posted to the main thread. */
  readonly answers: unknown[];
}

let open: UnsaidClient[] = [];
afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

/** How the mocked range API answers. */
type RangeMode = { listed: ReadonlyMap<string, number> } | { status: number } | { body: string } | "throw";

function setup(
  passwordCheck: UnsaidPasswordCheckConfig | undefined,
  range: RangeMode = { listed: new Map([[BREACHED, 4211]]) },
  extra: Partial<UnsaidClientOptions> = {},
  server = new MockServer(),
): Setup {
  const worker = new FakeWorker(createEngine(wasm));
  const hibp: HibpCall[] = [];
  const answers: unknown[] = [];
  worker.addEventListener("message", (e) => answers.push((e as MessageEvent).data));
  const fetch = async (url: string, init: RequestInit): Promise<Response> => {
    if (!url.startsWith("https://")) return server.fetch(url, init);
    hibp.push({ url, init });
    if (range === "throw") throw new TypeError("network");
    if ("status" in range) return new Response("", { status: range.status });
    if ("body" in range) return new Response(range.body, { status: 200 });
    return new Response(rangeFor(url.slice(-5), range.listed), { status: 200 });
  };
  const client = createUnsaidClient({
    realm: REALM,
    fetch,
    worker: () => worker,
    ...(passwordCheck === undefined ? {} : { passwordCheck }),
    ...extra,
  });
  open.push(client);
  return { server, worker, client, hibp, answers };
}

async function rejection(p: Promise<unknown>): Promise<UnsaidClientError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(UnsaidClientError);
    return e as UnsaidClientError;
  }
  throw new Error("expected a rejection");
}

describe("Have I Been Pwned range check (mocked API)", () => {
  it("sends only the 5-digit SHA-1 prefix, padded, without cookies or referrer", async () => {
    const { client, hibp, answers, worker } = setup({ breached: true });
    const result = await client.checkPassword(BREACHED);
    expect(result).toEqual({ ok: false, issues: ["breached"], length: BREACHED.length, minLength: undefined, breach: "found" });
    expect(hibp).toHaveLength(1);
    const [call] = hibp;
    const hash = sha1(BREACHED);
    expect(call?.url).toBe(HIBP_RANGE_URL + hash.slice(0, 5));
    expect(call?.init.method).toBe("GET");
    expect(call?.init.headers).toEqual({ "Add-Padding": "true" });
    expect(call?.init.credentials).toBe("omit");
    expect(call?.init.referrerPolicy).toBe("no-referrer");
    expect(call?.init.body).toBeUndefined();
    // Neither the hash suffix nor the password ever reaches the main thread from the worker.
    const answered = JSON.stringify(answers);
    expect(answered).not.toContain(hash.slice(5));
    expect(answered).not.toContain(hash.slice(5).toLowerCase());
    expect(answered).not.toContain(BREACHED);
    expect(worker.engine.held).toBe(0);
  });

  it("a hash that is not listed, or listed only as padding (count 0), is not breached", async () => {
    const a = setup({ breached: true });
    expect(await a.client.checkPassword(STRONG)).toMatchObject({ ok: true, issues: [], breach: "not_found" });
    const b = setup({ breached: true }, { listed: new Map([[BREACHED, 0]]) });
    expect(await b.client.checkPassword(BREACHED)).toMatchObject({ ok: true, issues: [], breach: "not_found" });
  });

  it("hashes the normalized password (OpaqueString maps U+00A0 to a space)", async () => {
    const { client, hibp } = setup({ breached: true });
    const typed = BREACHED.replaceAll(" ", " ");
    expect(await client.checkPassword(typed)).toMatchObject({ breach: "found" });
    expect(hibp[0]?.url.endsWith(sha1(BREACHED).slice(0, 5))).toBe(true);
  });

  it("register refuses a breached password before anything is derived or posted", async () => {
    const { client, server, worker } = setup({ breached: true });
    const e = await rejection(client.register({ username: "alice", email: "alice@example.com", password: BREACHED }));
    expect(e.code).toBe("password_breached");
    expect(e.field).toBe("password");
    expect(server.calls).toHaveLength(0);
    // Never prepared: no ticket was taken, no key derived.
    expect(worker.received.map((m) => (m as { op: string }).op)).toEqual(["normalizeEmail", "screenPassword", "screenPassword"]);
    expect(worker.engine.held).toBe(0);
    await expect(client.register({ username: "alice", email: "alice@example.com", password: STRONG })).resolves.toEqual({
      status: "check_email",
    });
    expect(server.bodies("/register")).toHaveLength(1);
  });

  it("changePassword and completeReset refuse a breached new password (field newPassword)", async () => {
    const { client, server } = setup({ breached: true }, { listed: new Map([[BREACHED, 9]]) });
    await client.register({ username: "bob", email: "bob@example.com", password: STRONG });
    await client.login({ username: "bob", password: STRONG });
    const e1 = await rejection(client.changePassword({ oldPassword: STRONG, newPassword: BREACHED }));
    expect([e1.code, e1.field]).toEqual(["password_breached", "newPassword"]);
    expect(server.bodies("/password/change")).toHaveLength(0);
    expect(server.bodies("/password/change/start")).toHaveLength(0);

    await client.requestReset({ email: "bob@example.com" });
    const link = parseResetLink(`https://example.com/reset#${server.lastResetLink ?? ""}`);
    if (link === null) throw new Error("no link");
    const e2 = await rejection(client.completeReset({ ...link, newPassword: BREACHED }));
    expect([e2.code, e2.field]).toEqual(["password_breached", "newPassword"]);
    expect(server.bodies("/password/reset/complete")).toHaveLength(0);
    await expect(client.completeReset({ ...link, newPassword: "a fresh unlisted passphrase" })).resolves.toEqual({ status: "ok" });
  });

  it("fails open: an unreachable, failing or malformed range API skips the check", async () => {
    const malformed = [
      "not a range",
      `${sha1(BREACHED).slice(5).toLowerCase()}:5`,
      `${sha1(BREACHED).slice(5)}:-1`,
      `${sha1(BREACHED).slice(5)}5`,
      `${sha1(BREACHED).slice(5)}:5\n${"A".repeat(36)}:1`,
      "0".repeat(35) + ":1\n".repeat(200_000),
    ];
    for (const mode of ["throw", { status: 503 }, { status: 404 }, ...malformed.map((body) => ({ body }))] as RangeMode[]) {
      const { client, server, worker } = setup({ breached: true }, mode);
      expect(await client.checkPassword(BREACHED), JSON.stringify(mode).slice(0, 60)).toMatchObject({
        ok: true,
        issues: [],
        breach: "unavailable",
      });
      await expect(client.register({ username: "carol", email: "carol@example.com", password: BREACHED })).resolves.toEqual({
        status: "check_email",
      });
      expect(server.bodies("/register")).toHaveLength(1);
      expect(worker.engine.held).toBe(0);
    }
  });

  it("is off unless configured: no third-party request at all", async () => {
    const { client, hibp, worker, server } = setup(undefined);
    expect(await client.checkPassword(BREACHED)).toEqual({
      ok: true,
      issues: [],
      length: BREACHED.length,
      minLength: undefined,
      breach: "not_checked",
    });
    await client.register({ username: "dave", email: "dave@example.com", password: BREACHED });
    expect(hibp).toHaveLength(0);
    // Without `passwordCheck`, register sends the password to the worker only in `prepare`.
    expect(worker.received.map((m) => (m as { op: string }).op).slice(1)).toEqual(["normalizeEmail", "prepare", "register"]);
    expect(server.bodies("/register")).toHaveLength(1);
  });

  it("asks a configured mirror instead of the public API", async () => {
    const { client, hibp } = setup({ breached: { rangeUrl: "https://pwned.example.net/range/" } });
    await client.checkPassword(STRONG);
    expect(hibp[0]?.url).toBe(`https://pwned.example.net/range/${sha1(STRONG).slice(0, 5)}`);
  });
});

describe("length minimum (SPEC §12.1)", () => {
  it("counts characters (code points of the normalized form), not bytes or UTF-16 units", async () => {
    const { client } = setup({ minLength: 15 });
    expect(await client.checkPassword("Xq9!vRt~zK4")).toMatchObject({ ok: false, issues: ["too_short"], length: 11, minLength: 15 });
    // 15 emoji: 60 UTF-8 bytes, 30 UTF-16 units, 15 characters.
    expect(await client.checkPassword("😀".repeat(15))).toMatchObject({ ok: true, length: 15 });
    expect(await client.checkPassword("😀".repeat(14))).toMatchObject({ ok: false, length: 14 });
    // "e" + U+0301 composes to one "é" (NFC): 15 characters, not 16.
    expect(await client.checkPassword("café au lait ok")).toMatchObject({ length: 15, ok: true });
    // No composition rules: lowercase letters and spaces only are fine.
    expect(await client.checkPassword(STRONG)).toMatchObject({ ok: true, issues: [] });
  });

  it("register, changePassword and completeReset refuse a short password before the KDF", async () => {
    const { client, server, worker } = setup({ minLength: 15 });
    const e = await rejection(client.register({ username: "erin", email: "erin@example.com", password: "tooShort1!" }));
    expect([e.code, e.field]).toEqual(["password_too_short", "password"]);
    expect(server.calls).toHaveLength(0);
    await client.register({ username: "erin", email: "erin@example.com", password: STRONG });
    await client.login({ username: "erin", password: STRONG });
    const e2 = await rejection(client.changePassword({ oldPassword: STRONG, newPassword: "short" }));
    expect([e2.code, e2.field]).toEqual(["password_too_short", "newPassword"]);
    const e3 = await rejection(client.completeReset({ token: "x".repeat(43), username: "erin", newPassword: "short" }));
    expect([e3.code, e3.field]).toEqual(["password_too_short", "newPassword"]);
    expect(server.bodies("/password/change")).toHaveLength(0);
    expect(server.bodies("/password/reset/complete")).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });

  it("reports both issues, too_short first", async () => {
    const short = "pw leaked";
    const { client } = setup({ minLength: 15, breached: true }, { listed: new Map([[short, 1]]) });
    expect(await client.checkPassword(short)).toMatchObject({ ok: false, issues: ["too_short", "breached"] });
  });

  it("a password that cannot be normalized is its field error", async () => {
    const { client } = setup({ minLength: 15 });
    for (const [password, code] of [
      ["", "empty_string"],
      ["tab\there and long enough", "disallowed_code_point"],
    ] as const) {
      const e = await rejection(client.checkPassword(password));
      expect([e.code, e.field]).toEqual([code, "password"]);
    }
    const e = await rejection(client.changePassword({ username: "x", oldPassword: STRONG, newPassword: "" }));
    expect([e.code, e.field]).toEqual(["empty_string", "newPassword"]);
  });

  it("refuses malformed passwordCheck options", () => {
    for (const passwordCheck of [
      { minLength: 257 },
      { minLength: -1 },
      { minLength: 1.5 },
      { breached: "yes" },
      { breached: { rangeUrl: "http://api.pwnedpasswords.com/range/" } },
      { breached: { rangeUrl: 7 } },
      null,
    ]) {
      expect(
        () => createUnsaidClient({ realm: REALM, passwordCheck: passwordCheck as UnsaidPasswordCheckConfig }),
        JSON.stringify(passwordCheck),
      ).toThrow(UnsaidClientError);
    }
  });
});

describe("engine host without screenPassword (extension mode, D-084)", () => {
  /** A worker whose host answers only synchronous operations, as the extension's session does. */
  class SyncHostWorker implements WorkerLike {
    readonly engine = createEngine(wasm);
    readonly #listeners: ((event: Event) => void)[] = [];
    postMessage(message: unknown): void {
      const res = answerRequest(this.engine, structuredClone(message) as EngineRequest);
      queueMicrotask(() => {
        for (const l of this.#listeners) l(new MessageEvent("message", { data: structuredClone(res) }));
      });
    }
    addEventListener(type: "message" | "error" | "messageerror", listener: (event: Event) => void): void {
      if (type === "message") this.#listeners.push(listener);
    }
    terminate(): void {}
  }

  it("counts the length on the main thread and reports the breach check unavailable", async () => {
    const server = new MockServer();
    const worker = new SyncHostWorker();
    const hibp: string[] = [];
    const client = createUnsaidClient({
      realm: REALM,
      worker: () => worker,
      passwordCheck: { minLength: 15, breached: true },
      fetch: (url, init) => {
        if (url.startsWith("https://")) hibp.push(url);
        return server.fetch(url, init);
      },
    });
    open.push(client);
    expect(await client.checkPassword("😀".repeat(14))).toMatchObject({ ok: false, issues: ["too_short"], length: 14, breach: "unavailable" });
    const e = await rejection(client.register({ username: "frank", email: "f@example.com", password: "short" }));
    expect(e.code).toBe("password_too_short");
    await expect(client.register({ username: "frank", email: "f@example.com", password: STRONG })).resolves.toEqual({
      status: "check_email",
    });
    expect(hibp).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });
});

describe("guidance (NIST SP 800-63B-4 style)", () => {
  it("maps the refusal codes and words them without composition rules", () => {
    expect(passwordIssueOf(new UnsaidClientError("password_too_short", { field: "password" }))).toBe("too_short");
    expect(passwordIssueOf(new UnsaidClientError("password_blocklisted", { field: "password" }))).toBe("blocklisted");
    expect(passwordIssueOf(new UnsaidClientError("password_breached", { field: "newPassword" }))).toBe("breached");
    expect(passwordIssueOf(new UnsaidClientError("invalid_credentials"))).toBeUndefined();
    expect(passwordIssueOf(new Error("password_breached"))).toBeUndefined();

    const short = passwordGuidance("too_short", { minLength: 15 });
    expect(short).toContain("at least 15 characters");
    expect(short).toContain("no digits, symbols or capitals are required");
    expect(passwordGuidance("too_short")).toContain("too short");
    expect(passwordGuidance("blocklisted")).toContain("common passwords");
    expect(passwordGuidance("breached")).toContain("Have I Been Pwned");
    for (const issue of ["too_short", "blocklisted", "breached"] as const) {
      expect(passwordGuidance(issue, { minLength: 8 })).not.toMatch(/must (contain|include)|uppercase|special character/i);
    }
  });
});

describe("engine.screenPassword", () => {
  it("returns only what was asked, and frees everything", async () => {
    const engine = createEngine(wasm);
    expect(await engine.screenPassword(STRONG, "password")).toEqual({ length: STRONG.length });
    expect(await engine.screenPassword(STRONG, "password", { prefix: true })).toEqual({
      length: STRONG.length,
      prefix: sha1(STRONG).slice(0, 5),
    });
    const range = rangeFor(sha1(BREACHED).slice(0, 5), new Map([[BREACHED, 2]]));
    expect(await engine.screenPassword(BREACHED, "password", { range })).toEqual({ length: BREACHED.length, breached: true });
    await expect(engine.screenPassword(BREACHED, "password", { range: "zz" })).rejects.toMatchObject({
      failure: { code: "invalid_response" },
    });
    await expect(engine.screenPassword("", "newPassword")).rejects.toMatchObject({
      failure: { code: "empty_string", field: "newPassword" },
    });
    expect(engine.held).toBe(0);
  });
});
