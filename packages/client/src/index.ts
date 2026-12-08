/**
 * `@unsaid/client`: zero-knowledge password login for the browser (SPEC §15.1).
 *
 * ```ts
 * const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
 * await unsaid.register({ username, email, password });
 * await unsaid.login({ username, password });
 * await unsaid.changePassword({ oldPassword, newPassword });
 * ```
 */

export {
  createUnsaidClient,
  DEFAULT_KDF,
  type ChangePasswordInput,
  type KdfParams,
  type LoginInput,
  type RegisterInput,
  type UnsaidClient,
  type UnsaidClientOptions,
} from "./client";
export {
  isUnsaidClientError,
  UnsaidClientError,
  type UnsaidClientErrorDetails,
  type UnsaidErrorCode,
  type UnsaidErrorField,
} from "./errors";
export type { WorkerLike } from "./rpc";
export type { ChangePasswordResult, LoginResult, RegisterResult } from "./wire";
