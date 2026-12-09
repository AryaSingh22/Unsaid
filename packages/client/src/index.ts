/**
 * `@unsaid/client`: zero-knowledge password login for the browser (SPEC §15.1).
 *
 * ```ts
 * const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
 * await unsaid.register({ username, email, password });
 * await unsaid.login({ username, password });
 * // Client-side checks of new passwords (SPEC §12.1–12.2): length, opt-in Have I Been Pwned.
 * const checked = createUnsaidClient({ realm, passwordCheck: { minLength: 15, breached: true } });
 * const { issues } = await checked.checkPassword(candidate); // passwordGuidance(issues[0], …)
 * await unsaid.changePassword({ oldPassword, newPassword });
 * await unsaid.requestReset({ email });
 * // On the page the reset mail links to (`…/reset#t=<token>&u=<username>`):
 * const link = parseResetLink(location.hash);
 * if (link !== null) await unsaid.completeReset({ ...link, newPassword });
 * // Extension mode (SPEC §13.3): the Unsaid extension binds proofs to this page's origin.
 * if ((await detectUnsaidExtension()) !== null) createUnsaidClient({ realm, worker: extensionWorker });
 * ```
 */

export {
  createUnsaidClient,
  DEFAULT_KDF,
  HIBP_RANGE_URL,
  type ChangePasswordInput,
  type CompleteResetInput,
  type KdfParams,
  type LoginInput,
  type PasswordCheckResult,
  type RegisterInput,
  type RequestResetInput,
  type UnsaidClient,
  type UnsaidClientOptions,
  type UnsaidPasswordCheckConfig,
  type UnsaidPolicyConfig,
  type UnsaidRecordMode,
} from "./client";
export {
  isUnsaidClientError,
  UnsaidClientError,
  type UnsaidClientErrorDetails,
  type UnsaidErrorCode,
  type UnsaidErrorField,
} from "./errors";
export {
  passwordGuidance,
  passwordIssueOf,
  type PasswordGuidanceOptions,
  type PasswordIssue,
} from "./guidance";
export {
  detectUnsaidExtension,
  extensionWorker,
  type ExtensionWorker,
  type ExtensionWorkerOptions,
} from "./extension";
export type { WorkerLike } from "./rpc";
export { parseResetLink } from "./wire";
export type {
  ChangePasswordResult,
  CompleteResetResult,
  LoginResult,
  RegisterResult,
  RequestResetResult,
  ResetLink,
} from "./wire";
