/**
 * Demo-only stand-in for email verification (D-045). S13 adds verification to `@unsaid/server`;
 * until then the router stores every new record as `pending_verification`, which can never log
 * in. The demo wraps the user store so a new record is stored `active` instead.
 *
 * Only the `status` of a record that is actually inserted changes. A taken username still
 * changes nothing, and the register response stays the same either way (SPEC §10.3). This file
 * lives in `apps/demo` on purpose: no library code activates accounts without verification.
 */

import type { UserRecordDoc, UserStore } from "@unsaid/server";

/** Wraps `users` so `insertIfAbsent` stores new records as `active`. */
export function autoActivate(users: UserStore): UserStore {
  return {
    findByUsername: (username: string) => users.findByUsername(username),
    insertIfAbsent: (record: UserRecordDoc) => users.insertIfAbsent({ ...record, status: "active" }),
    lock: (username: string, now: string) => users.lock(username, now),
  };
}
