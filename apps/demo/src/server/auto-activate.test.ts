/**
 * The demo's activation policy (D-045, D-073, R5 I3). Under `NODE_ENV=production` without an
 * explicit setting, an attack-lab registration is active at once and an ordinary one stays
 * `pending_verification` until its emailed link is used.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { PendingVerification, RegisterOutcome, UserRecordDoc, UserStore } from "@unsaid/server";

import { activatesAtOnce, autoActivate, autoActivatePolicy } from "./auto-activate.js";

/** A user store that records which pending tokens were activated; nothing else is used. */
function fakeStore(outcome: RegisterOutcome = "created"): { store: UserStore; activated: string[] } {
  const activated: string[] = [];
  const store = {
    registerPending: (_record: UserRecordDoc, _pending: PendingVerification): Promise<RegisterOutcome> =>
      Promise.resolve(outcome),
    activate: (tokenHash: string, _now: string): Promise<string | null> => {
      activated.push(tokenHash);
      return Promise.resolve("user-id");
    },
    marker: "forwarded",
  };
  return { store: store as unknown as UserStore, activated };
}

function record(email: string): UserRecordDoc {
  return { username: "someone", email, created_at: "2026-12-09T00:00:00Z" } as unknown as UserRecordDoc;
}

const pending: PendingVerification = { tokenHash: "token-hash", expiresAt: "2026-12-10T00:00:00Z" };
const LAB = "lab-0123456789ab@example.com";
const ORDINARY = "someone@example.org";

describe("autoActivatePolicy", () => {
  it("activates every record only for the in-memory database in development", () => {
    assert.equal(autoActivatePolicy({}), "all");
    assert.equal(autoActivatePolicy({ NODE_ENV: "development" }), "all");
  });

  it("activates only lab records in production or with MONGO_URL when unset", () => {
    assert.equal(autoActivatePolicy({ NODE_ENV: "production" }), "lab");
    assert.equal(autoActivatePolicy({ MONGO_URL: "mongodb://db" }), "lab");
  });

  it("follows an explicit setting and refuses anything else", () => {
    assert.equal(autoActivatePolicy({ NODE_ENV: "production", UNSAID_DEMO_AUTO_ACTIVATE: "1" }), "all");
    assert.equal(autoActivatePolicy({ UNSAID_DEMO_AUTO_ACTIVATE: "lab" }), "lab");
    assert.equal(autoActivatePolicy({ UNSAID_DEMO_AUTO_ACTIVATE: "0" }), "none");
    assert.throws(() => autoActivatePolicy({ UNSAID_DEMO_AUTO_ACTIVATE: "yes" }));
  });
});

describe("autoActivate under NODE_ENV=production", () => {
  const policy = autoActivatePolicy({ NODE_ENV: "production" });

  it("activates a lab-address registration at once", async () => {
    const { store, activated } = fakeStore();
    assert.equal(await autoActivate(store, policy).registerPending(record(LAB), pending), "created");
    assert.deepEqual(activated, ["token-hash"]);
  });

  it("leaves an ordinary registration pending", async () => {
    const { store, activated } = fakeStore();
    assert.equal(await autoActivate(store, policy).registerPending(record(ORDINARY), pending), "created");
    assert.deepEqual(activated, []);
  });

  it("never activates when nothing was created", async () => {
    const { store, activated } = fakeStore("username_taken");
    assert.equal(await autoActivate(store, policy).registerPending(record(LAB), pending), "username_taken");
    assert.deepEqual(activated, []);
  });

  it("forwards every other member to the store", () => {
    const { store } = fakeStore();
    assert.equal((autoActivate(store, policy) as unknown as { marker: string }).marker, "forwarded");
  });
});

describe("activatesAtOnce", () => {
  it("matches only the lab's exact address shape under the lab policy", () => {
    assert.equal(activatesAtOnce("lab", LAB), true);
    assert.equal(activatesAtOnce("lab", "lab-0123456789ab@example.com.evil"), false);
    assert.equal(activatesAtOnce("lab", "xlab-0123456789ab@example.com"), false);
    assert.equal(activatesAtOnce("lab", ORDINARY), false);
    assert.equal(activatesAtOnce("all", ORDINARY), true);
    assert.equal(activatesAtOnce("none", LAB), false);
  });
});
