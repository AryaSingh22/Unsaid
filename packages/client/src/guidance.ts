/**
 * NIST SP 800-63B-4 style guidance for new passwords (SPEC §12.1–12.2, S31, D-084): say what is
 * wrong and what works, never demand digits, symbols or mixed case (no composition rules).
 *
 * ```ts
 * try {
 *   await unsaid.register({ username, email, password });
 * } catch (e) {
 *   const issue = passwordIssueOf(e);
 *   if (issue !== undefined) showError(passwordGuidance(issue, { minLength: 15 }));
 * }
 * ```
 */

import { isUnsaidClientError } from "./errors.js";

/**
 * Why a new password was refused: `too_short` (fewer characters than the minimum),
 * `blocklisted` (on the deployment's blocklist of common passwords, found by the ZK policy proof),
 * `breached` (listed by Have I Been Pwned's Pwned Passwords).
 */
export type PasswordIssue = "too_short" | "blocklisted" | "breached";

/** Options of {@link passwordGuidance}. */
export interface PasswordGuidanceOptions {
  /** The minimum length in characters, to name it in the `too_short` message. */
  readonly minLength?: number;
}

/** The {@link PasswordIssue} behind an `@unsaid/client` error, or `undefined` for any other failure. */
export function passwordIssueOf(error: unknown): PasswordIssue | undefined {
  if (!isUnsaidClientError(error)) return undefined;
  switch (error.code) {
    case "password_too_short":
      return "too_short";
    case "password_blocklisted":
      return "blocklisted";
    case "password_breached":
      return "breached";
    default:
      return undefined;
  }
}

/** A user-facing English message for `issue`. It never contains the password or any part of it. */
export function passwordGuidance(issue: PasswordIssue, options: PasswordGuidanceOptions = {}): string {
  switch (issue) {
    case "too_short": {
      const n = options.minLength;
      const first = n === undefined ? "This password is too short." : `Use at least ${n} characters.`;
      return `${first} Length is what makes a password strong: a few unrelated words work well. Spaces and letters of any language are welcome; no digits, symbols or capitals are required.`;
    }
    case "blocklisted":
      return "This password is on a list of common passwords that attackers try first. Choose a different one.";
    case "breached":
      return "This password has appeared in a data breach (Have I Been Pwned), so attackers already have it. Choose a different one, and change it anywhere else you use it.";
  }
}
