/**
 * Demo-only shortcut past email verification (D-045, kept by D-050). `@unsaid/server` stores every
 * new record as `pending_verification` and mails a link; for the throwaway in-memory database the
 * demo wraps the user store so a record that was actually created is activated at once, with
 * the same `activate` call `POST /verify` makes.
 *
 * A taken name or address still changes nothing, and the register response stays the same either
 * way (SPEC §10.3). This file lives in `apps/demo` on purpose: no library code activates accounts
 * without verification.
 */

import type {
  NewCredentials,
  PendingVerification,
  RegisterOutcome,
  ResetToken,
  UserRecordDoc,
  UserStore,
} from "@unsaid/server";

/** Wraps `users` so a created record is activated right away. */
export function autoActivate(users: UserStore): UserStore {
  return {
    findByUsername: (username: string) => users.findByUsername(username),
    registerPending: async (record: UserRecordDoc, pending: PendingVerification): Promise<RegisterOutcome> => {
      const outcome = await users.registerPending(record, pending);
      if (outcome === "created") await users.activate(pending.tokenHash, record.created_at);
      return outcome;
    },
    activate: (tokenHash: string, now: string) => users.activate(tokenHash, now),
    lock: (username: string, now: string) => users.lock(username, now),
    findByUserId: (userId: string) => users.findByUserId(userId),
    swapCredentials: (userId: string, expectedRev: number, next: NewCredentials, now: string) =>
      users.swapCredentials(userId, expectedRev, next, now),
    issueReset: (email: string, token: ResetToken, now: string) => users.issueReset(email, token, now),
    consumeReset: (tokenHash: string, now: string) => users.consumeReset(tokenHash, now),
    resetCredentials: (userId: string, expectedRev: number, next: NewCredentials, now: string) =>
      users.resetCredentials(userId, expectedRev, next, now),
  };
}
