// @unsaid/server — Express router, MongoDB stores and session middleware (SPEC §15.2).
export {
  readSession,
  requireSession,
  unsaidRouter,
  WASM_TRAP_EXIT_CODE,
  type AuthenticatedUser,
  type PrimaryAuthDecision,
  type UnsaidKdfParams,
  type UnsaidPolicyOptions,
  type UnsaidRouter,
  type UnsaidRouterOptions,
  type UnsaidSession,
} from "./router.js";
export { mongoStores, type MongoStores, type MongoStoresOptions } from "./mongo.js";
export { MAIL_QUEUE_LIMIT, type UnsaidMail, type UnsaidMailer } from "./mail.js";
export {
  coarseIp,
  type UnsaidLogEvent,
  type UnsaidLogEventType,
  type UnsaidLogResult,
} from "./log.js";
export { SESSION_COOKIE } from "./session.js";
/**
 * A fresh `opaqueServerSetup` (128 bytes, SPEC §7.2, §11) for the router option of that name.
 * Store it as a server secret, never in the user DB; wipe the returned bytes once stored.
 */
export { generateOpaqueServerSetup } from "@unsaid/wasm/node";
export type {
  Admission,
  Attempt,
  ChallengePurpose,
  ChallengeStore,
  IpEndpoint,
  IpRate,
  NewCredentials,
  NewSession,
  OpaqueCredentials,
  PendingVerification,
  RateLimitStore,
  RegisterOutcome,
  ResetIssue,
  ResetToken,
  SchnorrCredentials,
  SessionStore,
  StoredChallengeDoc,
  UnsaidStores,
  UpgradeToken,
  UserRecordDoc,
  UserStore,
} from "./stores.js";
