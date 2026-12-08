// @unsaid/server — Express router, MongoDB stores and session middleware (SPEC §15.2).
export {
  requireSession,
  unsaidRouter,
  WASM_TRAP_EXIT_CODE,
  type AuthenticatedUser,
  type PrimaryAuthDecision,
  type UnsaidKdfParams,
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
export type {
  Admission,
  Attempt,
  ChallengePurpose,
  ChallengeStore,
  IpEndpoint,
  IpRate,
  NewCredentials,
  NewSession,
  PendingVerification,
  RateLimitStore,
  RegisterOutcome,
  ResetIssue,
  ResetToken,
  SessionStore,
  StoredChallengeDoc,
  UnsaidStores,
  UpgradeToken,
  UserRecordDoc,
  UserStore,
} from "./stores.js";
