// Sessions against record swaps (R3 I1, D-056): a login verified against the old password must
// not leave a live session once a password change or reset that landed meanwhile has answered.
// Each race is made deterministic by parking one request at a known point (the second-factor hook
// or a store call) while the swap completes, then releasing it.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { decodeUserRecord, prove } from "@unsaid/wasm/node";

import type { MongoStores, SessionStore, UnsaidStores, UserStore } from "../src/index.js";
import {
  KDF,
  PASSWORD,
  REALM,
  RESET_URL,
  harness,
  key,
  sessionCookieOf,
  startMongo,
  stopMongo,
  type Harness,
  type LoginStart,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const UNIFORM_401 = '{"error":"invalid_credentials"}';
const NEW_PASSWORD = "a brand new passphrase";
const NEW_SALT = "AwMDAwMDAwMDAwMDAwMDAw";
/** Published bcrypt vector (cost 4), as in `legacy.test.ts`. */
const CAROL_PASSWORD = "correctbatteryhorsestapler";
const CAROL_HASH = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

/** A one-shot latch. */
function latch(): { promise: Promise<void>; open: () => void } {
  let open = (): void => undefined;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

/**
 * A parking point: while `armed`, the first caller of `here()` signals `entered` and waits for
 * `release`. Later callers pass straight through.
 */
function parking() {
  const entered = latch();
  const release = latch();
  let armed = true;
  return {
    entered: entered.promise,
    release: release.open,
    async here(): Promise<void> {
      if (!armed) return;
      armed = false;
      entered.open();
      await release.promise;
    },
  };
}

/** `target` with some members replaced; every other method is forwarded, bound to `target`. */
function override<T extends object>(target: T, replace: Partial<T>): T {
  return new Proxy(target, {
    get(t, prop) {
      if (Object.prototype.hasOwnProperty.call(replace, prop)) return (replace as Record<PropertyKey, unknown>)[prop];
      const v: unknown = Reflect.get(t, prop, t);
      return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
}

function newRecord(username: string): { salt: string; kdf: typeof KDF; public_key: string } {
  return { salt: NEW_SALT, kdf: KDF, public_key: key(NEW_PASSWORD, username, NEW_SALT).publicKey };
}

/** A complete password reset of `username` (SPEC §9.4) through the endpoints. */
async function reset(h: Harness, username: string): Promise<void> {
  expect((await h.post("/password/reset/request", { email: `${username}@example.com` })).status).toBe(202);
  const m = (await h.flushMail()).filter((x) => x.kind === "reset_password").at(-1);
  if (m?.kind !== "reset_password") throw new Error("no reset mail");
  const token = new URLSearchParams(m.link.slice(RESET_URL.length + 1)).get("t") ?? "";
  expect((await h.post("/password/reset/complete", { token, new: newRecord(username) })).status).toBe(200);
}

/** A complete password change of Alice to `NEW_PASSWORD` with session `cookie` (SPEC §9.3). */
function changeRequest(h: Harness, cookie: string) {
  return (async () => {
    const r = await h.post("/password/change/start", {}, { cookie });
    expect(r.status).toBe(200);
    const s = r.body as LoginStart;
    const wire = newRecord("alice");
    const p = prove(
      key(PASSWORD, "alice", s.salt),
      "change-password",
      JSON.stringify(wire),
      REALM,
      "alice",
      "schnorr-v1",
      undefined,
      s.challenge_id,
      s.nonce,
    );
    const body = { challenge_id: s.challenge_id, commitment: p.commitment, response: p.response, new: wire };
    p.free();
    return h.post("/password/change", body, { cookie });
  })();
}

async function sessionsOf(h: Harness, username: string): Promise<number> {
  const rec = await h.db.collection("unsaid_users").findOne({ username });
  if (rec === null) throw new Error("no record");
  return h.db.collection("unsaid_sessions").countDocuments({ user_id: rec["user_id"] });
}

/** Alice, active, with the given hook and store wrapper. */
async function alice(
  onPrimaryAuthSuccess?: () => Promise<"done">,
  wrap?: (s: MongoStores) => UnsaidStores,
): Promise<Harness> {
  const h = await harness(onPrimaryAuthSuccess === undefined ? {} : { onPrimaryAuthSuccess }, wrap);
  expect((await h.register("alice")).status).toBe(202);
  await h.activate("alice");
  return h;
}

describe("a session never outlives the swap it raced (R3 I1)", () => {
  it("reset × login/finish: a login parked in onPrimaryAuthSuccess during a reset gets the uniform 401", async () => {
    let park: ReturnType<typeof parking> | undefined;
    const h = await alice(async () => {
      await park?.here();
      return "done";
    });
    park = parking();
    const login = h.login("alice", PASSWORD);
    await park.entered;
    await reset(h, "alice");
    park.release();
    const r = await login;
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(sessionCookieOf(r)).toBeUndefined();
    expect(await sessionsOf(h, "alice")).toBe(0);
    expect(h.logs.at(-1)?.reason).toBe("record changed during authentication");
    // The new password logs in as usual.
    expect((await h.login("alice", NEW_PASSWORD)).status).toBe(200);
  });

  it("change × login/finish: a login parked during a password change gets the uniform 401", async () => {
    let park: ReturnType<typeof parking> | undefined;
    const h = await alice(async () => {
      await park?.here();
      return "done";
    });
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    park = parking();
    const login = h.login("alice", PASSWORD);
    await park.entered;
    const changed = await changeRequest(h, cookie);
    expect(changed.status).toBe(200);
    const fresh = sessionCookieOf(changed) ?? "";
    park.release();
    const r = await login;
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(sessionCookieOf(r)).toBeUndefined();
    // Only the changing browser's new session is left.
    expect(await sessionsOf(h, "alice")).toBe(1);
    expect((await h.get("/me", fresh)).status).toBe(200);
  });

  it("reset × password/change: the change's own new session dies if a reset lands after its swap", async () => {
    let park: ReturnType<typeof parking> | undefined;
    const h = await alice(undefined, (s) => ({
      ...s,
      users: override<UserStore>(s.users, {
        swapCredentials: async (...a: Parameters<UserStore["swapCredentials"]>) => {
          const ok = await s.users.swapCredentials(...a);
          await park?.here();
          return ok;
        },
      }),
    }));
    const cookie = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    park = parking();
    const change = changeRequest(h, cookie);
    await park.entered;
    await reset(h, "alice");
    park.release();
    const r = await change;
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(sessionCookieOf(r)).toBeUndefined();
    expect(await sessionsOf(h, "alice")).toBe(0);
  });

  it("reset × legacy/login: a legacy login parked after storing its token gets the uniform 401", async () => {
    let park: ReturnType<typeof parking> | undefined;
    const h = await harness({ legacy: { enabled: true, dummyCost: 4 } }, (s) => ({
      ...s,
      users: override<UserStore>(s.users, {
        setUpgradeToken: async (...a: Parameters<UserStore["setUpgradeToken"]>) => {
          const ok = await s.users.setUpgradeToken(...a);
          await park?.here();
          return ok;
        },
      }),
    }));
    const at = "2026-01-01T00:00:00Z";
    const doc = {
      record_version: 1,
      mode: "legacy-bcrypt",
      username: "carol",
      user_id: "AwMDAwMDAwMDAwMDAwMDAw",
      legacy_hash: CAROL_HASH,
      email: "carol@example.com",
      status: "active",
      record_rev: 0,
      created_at: at,
      updated_at: at,
    };
    expect(decodeUserRecord(JSON.stringify(doc))).toBe(JSON.stringify(doc));
    await h.db.collection("unsaid_users").insertOne(doc);

    park = parking();
    const login = h.post("/legacy/login", { username: "carol", password: CAROL_PASSWORD }).then((r) => r);
    await park.entered;
    await reset(h, "carol");
    park.release();
    const r = await login;
    expect(r.status).toBe(401);
    expect(r.text).toBe(UNIFORM_401);
    expect(sessionCookieOf(r)).toBeUndefined();
    expect(await sessionsOf(h, "carol")).toBe(0);
  });
});

describe("revocation after a successful swap (R3 I1)", () => {
  /** Sessions whose `revokeAllForUser` throws `failures` times before working. */
  function flakyRevoke(failures: number) {
    return (s: MongoStores): UnsaidStores => {
      let left = failures;
      return {
        ...s,
        sessions: override<SessionStore>(s.sessions, {
          revokeAllForUser: async (userId: string) => {
            if (left > 0) {
              left--;
              throw new Error("backend hiccup");
            }
            return s.sessions.revokeAllForUser(userId);
          },
        }),
      };
    };
  }

  it("is retried: one failure still ends every old session and answers ok", async () => {
    const h = await alice(undefined, flakyRevoke(1));
    const old = sessionCookieOf(await h.login("alice", PASSWORD)) ?? "";
    await reset(h, "alice");
    expect((await h.get("/me", old)).status).toBe(401);
    expect(await sessionsOf(h, "alice")).toBe(0);
  });

  it("answers 500 with a distinct log reason when it keeps failing", async () => {
    const h = await alice(undefined, flakyRevoke(Number.MAX_SAFE_INTEGER));
    expect((await h.login("alice", PASSWORD)).status).toBe(200);
    expect((await h.post("/password/reset/request", { email: "alice@example.com" })).status).toBe(202);
    const m = (await h.flushMail()).filter((x) => x.kind === "reset_password").at(-1);
    if (m?.kind !== "reset_password") throw new Error("no reset mail");
    const token = new URLSearchParams(m.link.slice(RESET_URL.length + 1)).get("t") ?? "";
    const r = await h.post("/password/reset/complete", { token, new: newRecord("alice") });
    expect(r.status).toBe(500);
    expect(r.text).toBe('{"error":"internal_error"}');
    expect(h.logs.at(-1)?.reason).toBe("session revocation failed after swap");
  });
});
