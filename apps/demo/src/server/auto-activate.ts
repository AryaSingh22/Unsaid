/**
 * Demo-only shortcut past email verification (D-045, kept by D-050). `@unsaid/server` stores every
 * new record as `pending_verification` and mails a link; for the throwaway in-memory database the
 * demo wraps the user store so a record that was actually created is activated at once, with
 * the same `activate` call `POST /verify` makes.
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

/** Wraps `users` so a created record is activated right away. */
export function autoActivate(users: UserStore): UserStore {
  const registerPending = async (record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome> => {
    const outcome = await users.registerPending(record, pending);
    if (outcome === "created") await users.activate(pending.tokenHash, record.created_at);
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
