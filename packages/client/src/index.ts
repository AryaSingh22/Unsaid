/**
 * `@unsaid/client`: zero-knowledge password login for the browser (SPEC §15.1).
 *
 * ```ts
 * const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
 * await unsaid.register({ username, email, password });
 * await unsaid.login({ username, password });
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
  type ChangePasswordInput,
  type CompleteResetInput,
  type KdfParams,
  type LoginInput,
  type RegisterInput,
  type RequestResetInput,
  type UnsaidClient,
  type UnsaidClientOptions,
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
