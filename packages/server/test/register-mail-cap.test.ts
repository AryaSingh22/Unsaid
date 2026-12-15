// The per-recipient registration mail cap on the deployed path (SPEC §10.4, R3 I4, D-059): at
// most 3 registration mails per address per hour, of every kind; the answer never changes.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { registrationMailWindowSecs, registrationMailsPerWindow } from "@unsaid/wasm/node";

import { harness, startMongo, stopMongo, type Harness } from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const CAP = registrationMailsPerWindow();
const WINDOW_MS = registrationMailWindowSecs() * 1000;
const CHECK_EMAIL = '{"status":"check_email"}';

/** Mails sent so far to `to`. */
async function mailsTo(h: Harness, to: string): Promise<string[]> {
  return (await h.flushMail()).filter((m) => m.to === to).map((m) => m.kind);
}

describe("registration mail cap (SPEC §10.4, D-059)", () => {
  it("caps the account-exists notice at 3 per hour; the answer and log line never change", async () => {
    expect(CAP).toBe(3);
    expect(WINDOW_MS).toBe(60 * 60 * 1000);
    const h = await harness();
    expect((await h.register("alice")).status).toBe(202);
    await h.activate("alice");
    // Alice's verification mail used one of the address's 3 slots.
    for (let i = 0; i < 5; i++) {
      const r = await h.register(`squat${i}`, undefined, undefined, "alice@example.com");
      expect(r.status).toBe(202);
      expect(r.text).toBe(CHECK_EMAIL);
    }
    expect(await mailsTo(h, "alice@example.com")).toEqual(["verify_email", "account_exists", "account_exists"]);
    const lines = h.logs.filter((e) => e.event === "register");
    expect(new Set(lines.map((e) => `${e.result}|${e.reason ?? ""}`))).toEqual(new Set(["check_email|"]));

    // Still capped one second before the hour is over; then one more notice.
    h.clock.t += WINDOW_MS - 1000;
    await h.register("squat-late", undefined, undefined, "alice@example.com");
    expect(await mailsTo(h, "alice@example.com")).toHaveLength(3);
    h.clock.t += 1000;
    await h.register("squat-later", undefined, undefined, "alice@example.com");
    expect(await mailsTo(h, "alice@example.com")).toEqual([
      "verify_email",
      "account_exists",
      "account_exists",
      "account_exists",
    ]);
  });

  it("caps verification and username-taken mails too, per address", async () => {
    const h = await harness();
    // A victim's address: an attacker re-registers pending sign-ups for it again and again.
    for (let i = 0; i < 6; i++) {
      expect((await h.register(`pend${i}`, undefined, undefined, "victim@example.com")).status).toBe(202);
    }
    expect(await mailsTo(h, "victim@example.com")).toEqual(["verify_email", "verify_email", "verify_email"]);
    // The last delivered link and the corresponding record survive suppressed retries.
    const rows = await h.db.collection("unsaid_users").find({ email: "victim@example.com" }).toArray();
    expect(rows.map((r) => r["username"])).toEqual(["pend2"]);
    await h.activate("pend2");

    // "username taken" mails to an address are capped the same way.
    expect((await h.register("bob")).status).toBe(202);
    await h.activate("bob");
    for (let i = 0; i < 5; i++) {
      expect((await h.register("bob", undefined, undefined, "mallory@example.com")).status).toBe(202);
    }
    expect(await mailsTo(h, "mallory@example.com")).toEqual(["username_taken", "username_taken", "username_taken"]);
    // Another address has its own window.
    expect((await h.register("carol")).status).toBe(202);
    expect(await mailsTo(h, "carol@example.com")).toEqual(["verify_email"]);
  });
});
