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

/**
 * The same Unsaid deployment without `policy.requireProof` (S33c): the attack lab's clients
 * register and log in here. The breach panel needs weak victims (`sunshine`, `trustno1`) that the
 * register page's router at {@link UNSAID_BASE} refuses, because they come with no policy proof
 * (SPEC §12.3). The policy proof checks an honest client, not a cheating one (SPEC §12.4), and
 * this router stands for the client that skips it.
 */
export const UNSAID_LAB_BASE = "/unsaid-lab";

/** Where the demo serves the policy proof's assets, from its own origin (S33c, D-086). */
export const POLICY_BASE = "/policy";

/**
 * The register page's password policy (SPEC §12.1, §12.3): the client's `policy` option, and the
 * public inputs the server at {@link UNSAID_BASE} verifies the proof against. The password is the
 * only factor in this demo, so 15 characters. `blocklistRoot` is the committed
 * `tools/blocklist/root.json` root; the server refuses to start if they differ (`policy-assets.ts`).
 * The three files come from the demo's own origin, so registering contacts no third party.
 */
export const DEMO_POLICY = Object.freeze({
  minLength: 15,
  blocklistRoot: "0x0ae78f30e198419334fdaf612a71287f4ea56dbb810d4f602d3bf5f7150c25e7",
  circuitUrl: `${POLICY_BASE}/policy.json`,
  treeUrl: `${POLICY_BASE}/tree.bin`,
  crsUrl: `${POLICY_BASE}/policy.crs`,
});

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
