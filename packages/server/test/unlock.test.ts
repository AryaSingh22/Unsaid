// The unlock mail on the deployed path (SPEC §10.2, §10.4, R3 M5, D-090, D-093, S33d): a
// correct proof for a `locked` Schnorr account queues exactly one `unlock_account` mail (a reset
// link, under the address's reset cap of 3 per hour); a wrong proof for a locked account, a wrong
// proof for an active account and an unknown user queue none. Status, body, headers and log line
// are identical in all four cases. Every counted 401 makes one `issueUnlock` call.

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { MongoStores, UnsaidLogEvent, UnsaidStores, UserStore } from "../src/index.js";
import {
  KDF,
  PASSWORD,
  RESET_URL,
  WRONG,
  finishBody,
  harness,
  key,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

/** Locks `username` exactly as the router's `lock` does (SPEC §10.4). */
async function lock(h: Harness, username: string): Promise<void> {
  const r = await h.db
    .collection("unsaid_users")
    .updateOne({ username, status: "active" }, { $set: { status: "locked" }, $inc: { record_rev: 1 } });
  expect(r.modifiedCount).toBe(1);
}

/** The token and username of a reset link's fragment (`#t=<token>&u=<username>`, D-052). */
function parseLink(link: string): { token: string; username: string } {
  const frag = new URLSearchParams(link.slice(link.indexOf("#") + 1));
  return { token: frag.get("t") ?? "", username: frag.get("u") ?? "" };
}

/**
 * `login/start` + `login/finish` for `username` with a proof from `password`. The account
 * counters are cleared first, so backoff never answers 429 instead of verifying.
 */
async function attempt(h: Harness, username: string, password: string) {
  await h.db.collection("unsaid_attempts").deleteMany({});
  const s = await h.start(username);
  return h.post("/login/finish", finishBody(key(password, username, s.salt, s.kdf), username, s));
}

/** The response headers that may differ between any two responses (clock and framing only). */
function stableHeaders(headers: Record<string, unknown>): Record<string, unknown> {
  const { date: _date, etag: _etag, ...rest } = headers;
  return rest;
}

/** The log event minus the per-name `user_ref` and the clock. */
function stableLog(e: UnsaidLogEvent | undefined): Record<string, unknown> {
  expect(e).toBeDefined();
  const { user_ref: _ref, at: _at, ...rest } = e as UnsaidLogEvent & { user_ref?: string };
  return rest;
}

describe("unlock mail on a correct proof for a locked account (SPEC §10.2, D-093)", () => {
  let h: Harness;
  let unlockCalls: Array<{ key: string; issuing: boolean }>;

  beforeAll(async () => {
    unlockCalls = [];
    const counting = (stores: MongoStores): UnsaidStores => {
      const users: UserStore = Object.create(stores.users) as UserStore;
      users.issueUnlock = async (...a: Parameters<UserStore["issueUnlock"]>) => {
        unlockCalls.push({ key: a[0], issuing: a[1] !== null });
        return stores.users.issueUnlock(...a);
      };
      return { ...stores, users };
    };
    h = await harness({}, counting);
    // Same-length names on every path, so the log lines line up.
    for (const name of ["lockedu", "activeu"]) {
      expect((await h.register(name)).status).toBe(202);
      await h.activate(name);
    }
    await lock(h, "lockedu");
  });

  const unlockMails = async () => (await h.flushMail()).filter((m) => m.kind === "unlock_account");

  it("queues exactly one mail for locked + correct, none for the three other cases, with identical answers", async () => {
    const cases = [
      ["locked + correct", "lockedu", PASSWORD],
      ["locked + wrong", "lockedu", WRONG],
      ["active + wrong", "activeu", WRONG],
      ["unknown", "ghostuu", WRONG],
    ] as const;
    const answers = [];
    for (const [what, username, password] of cases) {
      const before = (await unlockMails()).length;
      const calls = unlockCalls.length;
      const logs = h.logs.length;
      const r = await attempt(h, username, password);
      const mails = (await unlockMails()).length - before;
      expect(mails, what).toBe(what === "locked + correct" ? 1 : 0);
      expect(unlockCalls.length - calls, `${what}: one issueUnlock`).toBe(1);
      const finishLogs = h.logs.slice(logs).filter((e) => e.event === "login_finish");
      expect(finishLogs.length).toBe(1);
      answers.push({
        status: r.status,
        body: r.text,
        headers: stableHeaders(r.headers as Record<string, unknown>),
        log: stableLog(finishLogs[0]),
      });
    }
    expect(answers[0]?.status).toBe(401);
    expect(answers[0]?.body).toBe('{"error":"invalid_credentials"}');
    for (const a of answers.slice(1)) expect(a).toEqual(answers[0]);
    // The unknown user's write never touches an address entry; the others write their own.
    expect(unlockCalls.slice(-4).map((c) => c.key)).toEqual([
      "lockedu@example.com",
      "lockedu@example.com",
      "activeu@example.com",
      expect.stringMatching(/^unknown\/[A-Za-z0-9_-]+$/),
    ]);
    expect(unlockCalls.slice(-4).map((c) => c.issuing)).toEqual([true, false, false, false]);

    // The mail is a reset link for the account, and the record is still locked.
    const mail = (await unlockMails()).at(-1);
    expect(mail).toMatchObject({ kind: "unlock_account", to: "lockedu@example.com", username: "lockedu" });
    if (mail?.kind !== "unlock_account") throw new Error("no unlock mail");
    expect(mail.link.startsWith(`${RESET_URL}#t=`)).toBe(true);
    expect(parseLink(mail.link).username).toBe("lockedu");
    expect(await h.db.collection("unsaid_users").findOne({ username: "lockedu" })).toMatchObject({ status: "locked" });
  });

  it("stops at the reset cap (3 per address per hour, shared with password/reset/request)", async () => {
    // One unlock mail was issued in the window above; two more fit, then none.
    const before = (await unlockMails()).length;
    for (let i = 0; i < 4; i++) expect((await attempt(h, "lockedu", PASSWORD)).status).toBe(401);
    expect((await unlockMails()).length - before).toBe(2);
    // A reset request for the address is capped too.
    expect((await h.post("/password/reset/request", { email: "lockedu@example.com" })).status).toBe(202);
    expect((await h.flushMail()).filter((m) => m.kind === "reset_password" && m.to === "lockedu@example.com")).toEqual(
      [],
    );
    // A new window: the next correct attempt mails again.
    h.clock.t += 60 * 60 * 1000;
    expect((await attempt(h, "lockedu", PASSWORD)).status).toBe(401);
    expect((await unlockMails()).length - before).toBe(3);
  });

  it("the link unlocks the account through password/reset/complete", async () => {
    const mail = (await unlockMails()).at(-1);
    if (mail?.kind !== "unlock_account") throw new Error("no unlock mail");
    const parsed = parseLink(mail.link);
    const next = key(PASSWORD, "lockedu", "BAgMEBQYHCAkKCwwNDg8QA");
    const r = await h.post("/password/reset/complete", {
      token: parsed.token,
      new: { salt: "BAgMEBQYHCAkKCwwNDg8QA", kdf: KDF, public_key: next.publicKey },
    });
    expect(r.status).toBe(200);
    expect(await h.db.collection("unsaid_users").findOne({ username: "lockedu" })).toMatchObject({ status: "active" });
    expect((await attempt(h, "lockedu", PASSWORD)).status).toBe(200);
  });

  it("no unlock write for an uncounted 401 or a success", async () => {
    const calls = unlockCalls.length;
    // A replayed challenge is refused before the attempt is counted.
    const s = await h.start("activeu");
    const body = finishBody(key(PASSWORD, "activeu", s.salt, s.kdf), "activeu", s);
    expect((await h.post("/login/finish", body)).status).toBe(200);
    expect((await h.post("/login/finish", body)).status).toBe(401);
    expect(unlockCalls.length).toBe(calls);
  });

  it("a pending account with a correct proof mails nothing (OQ-16: it verifies by mail)", async () => {
    expect((await h.register("pending")).status).toBe(202);
    const before = (await unlockMails()).length;
    expect((await attempt(h, "pending", PASSWORD)).status).toBe(401);
    expect((await unlockMails()).length).toBe(before);
  });
});
