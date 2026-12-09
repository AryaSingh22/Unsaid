/**
 * Demo-only shortcut past email verification (D-045, kept by D-050; lab-only policy D-073).
 * `@unsaid/server` stores every new record as `pending_verification` and mails a link; the demo
 * wraps the user store so a record that was actually created, and that the policy picks, is
 * activated at once, with the same `activate` call `POST /verify` makes.
 *
 * A taken name or address still changes nothing, and the register response stays the same either
 * way (SPEC §10.3). This file lives in `apps/demo` on purpose: no library code activates accounts
 * without verification.
 *
 * The wrapper is a `Proxy` that overrides only `registerPending` and forwards every other member to
 * `users` (bound to it), so a method added to `UserStore` later reaches the demo without an edit
 * here (R3 I6: S17's `setUpgradeToken`/`upgradeLegacy` were missing from a hand-written forwarder).
 */

import type { PendingVerification, RegisterOutcome, UserRecordDoc, UserStore } from "@unsaid/server";

import { LAB_EMAIL_PATTERN } from "../shared/config.js";

/**
 * Which new records are activated without the emailed link:
 * - `all`: every one (the throwaway in-memory database, or `UNSAID_DEMO_AUTO_ACTIVATE=1`);
 * - `lab`: only the attack lab's own accounts, whose address matches `LAB_EMAIL_PATTERN`. Those
 *   accounts are public anyway (D-071), so skipping their verification loses nothing, and the lab
 *   works on any deployment while ordinary registrations still verify by mail (R5 I3, D-073);
 * - `none`: no record (`UNSAID_DEMO_AUTO_ACTIVATE=0`; the lab's Unsaid side then cannot log in).
 */
export type AutoActivatePolicy = "all" | "lab" | "none";

/**
 * The policy from the environment. `UNSAID_DEMO_AUTO_ACTIVATE` is `1` (all), `lab` or `0` (none).
 * Unset: `all` only for the throwaway in-memory database in development (R2 M3), `lab` otherwise.
 */
export function autoActivatePolicy(env: Readonly<Record<string, string | undefined>>): AutoActivatePolicy {
  const v = env["UNSAID_DEMO_AUTO_ACTIVATE"];
  switch (v) {
    case undefined:
      return env["MONGO_URL"] === undefined && env["NODE_ENV"] !== "production" ? "all" : "lab";
    case "1":
      return "all";
    case "lab":
      return "lab";
    case "0":
      return "none";
    default:
      throw new Error("UNSAID_DEMO_AUTO_ACTIVATE must be 1, lab or 0");
  }
}

/** Whether `policy` activates a new record with this address at once. */
export function activatesAtOnce(policy: AutoActivatePolicy, email: string): boolean {
  return policy === "all" || (policy === "lab" && LAB_EMAIL_PATTERN.test(email));
}

/** Wraps `users` so a created record that `policy` picks is activated right away. */
export function autoActivate(users: UserStore, policy: AutoActivatePolicy): UserStore {
  if (policy === "none") return users;
  const registerPending = async (record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome> => {
    const outcome = await users.registerPending(record, pending);
    if (outcome === "created" && activatesAtOnce(policy, record.email)) {
      await users.activate(pending.tokenHash, record.created_at);
    }
    return outcome;
  };
  return new Proxy(users, {
    get(target, prop, receiver) {
      if (prop === "registerPending") return registerPending;
      const value: unknown = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
    },
  });
}
