/**
 * `@unsaid/client`: zero-knowledge password login for the browser (SPEC §15.1).
 *
 * ```ts
 * const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
 * await unsaid.register({ username, email, password });
 * await unsaid.login({ username, password });
 * ```
 */

export {
  createUnsaidClient,
  DEFAULT_KDF,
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
export type { LoginResult, RegisterResult } from "./wire";
