/**
 * Settings shared by the demo's browser code and its server.
 *
 * The realm is compiled into the page, never fetched from the server (SPEC §6, §8.1: the client
 * takes `REALM` from its own configuration).
 */

/** The demo deployment's permanent `REALM`. */
export const DEMO_REALM = "demo.unsaid.localhost";

/** Where the Unsaid endpoints are mounted. */
export const UNSAID_BASE = "/unsaid";

/**
 * The same Unsaid deployment with `requireOriginBinding: true` (SPEC §13.3, S27): it refuses
 * `web-unbound` proofs, so only a proof the extension bound to this origin logs in a Schnorr account.
 */
export const UNSAID_STRICT_BASE = "/unsaid-strict";

/** The port `pnpm --filter demo dev` listens on unless `PORT` is set. */
export const DEFAULT_PORT = 5173;

/** Where the attack lab's legacy (bcrypt, password sent) endpoints are mounted (S22). */
export const LEGACY_BASE = "/lab/legacy";

/** Where the attack lab's breach panel dumps the lab's records from (S23, D-071). */
export const BREACH_BASE = "/lab/breach";

/**
 * The throwaway address the lab gives every Unsaid account it registers (`lab-` + 12 hex digits).
 * The breach dump returns only Unsaid records with such an address, so an account made on the
 * ordinary register page never leaves the server (D-071).
 */
export const LAB_EMAIL_PATTERN = /^lab-[0-9a-f]{12}@example\.com$/;
