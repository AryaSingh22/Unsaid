//! Unsaid server state machine and storage/rate-limit/clock traits (SPEC §8.3, §8.4, §10).
//!
//! The crate has no HTTP and no database: the transport (S11) decodes a request body with
//! [`decode_request`], calls one [`Server`] method, and turns the result into a response with
//! [`ServerError::status`] / [`ServerError::body`] or the success types' `response()`.
//!
//! - [`Server::register`] (SPEC §8.4, §9.1, §10.3): validates the `new` record and stores it as
//!   `pending_verification` with one atomic [`UserStore::register_pending`] (unique username and
//!   email, pending replacement, D-050), so every path does the same store work, gets the same
//!   `202` and yields one [`RegistrationMail`] for the transport's queue, unless the address had
//!   [`REGISTRATION_MAILS_PER_WINDOW`] this hour ([`RateLimiter::take_registration_mail`], on
//!   every path, D-059).
//! - [`Server::verify`] (SPEC §9.1): a 32-byte token, stored only as SHA-256, single use, 24 h
//!   ([`PENDING_TTL_SECS`]); one atomic [`UserStore::activate`].
//! - [`Server::login_start`] (SPEC §8.4, §10.2): a stored single-use challenge plus the record's
//!   salt, `kdf` and mode, or the fake template (`HMAC-SHA256` salt) for unknown usernames.
//! - [`Server::login_finish`] (SPEC §8.3, §10.1, §10.2, §13.3): atomic challenge consume,
//!   username/purpose/expiry checks, the client-binding accept set, strict proof decoding, and
//!   verification against the stored key or the dummy key `X_dummy` with equal work. Every
//!   authentication failure is the same [`ServerError::InvalidCredentials`]. A record older
//!   than the defaults ([`upgrade_due`]) gets an `upgrade` offer with its own challenge.
//!   [`Server::login_finish_mail`] also yields the unlock (reset) mail when a proof was correct
//!   for a `locked` record ([`verify_login_attempt`]'s constant-time bit), with one
//!   [`UserStore::issue_unlock`] on every counted rejection (SPEC §10.2, D-093).
//! - [`Server::password_change_start`] and [`Server::password_change`] (SPEC §9.3): for the
//!   session's user (the transport authenticates the session), a `change-password` challenge;
//!   then `new` validated first, the login checks with purpose `change-password`, the attempt
//!   counted, the proof verified with the new record as `ACTION`, and one compare-and-swap on
//!   `record_rev` ([`UserStore::swap_credentials`]; a lost swap is `409`,
//!   [`ServerError::Conflict`]). The transport then revokes every session and issues a new one.
//! - [`Server::reset_request`] and [`Server::reset_complete`] (SPEC §9.4, D-052): a 32-byte
//!   token stored only as SHA-256, 15 min ([`RESET_TTL_SECS`]), single use, at most
//!   [`RESET_MAILS_PER_WINDOW`] per address per hour, with one [`UserStore::issue_reset`] on
//!   every path; then `new` validated first, the token consumed atomically
//!   ([`UserStore::consume_reset`]) and the record replaced and made `active` with one
//!   compare-and-swap ([`UserStore::reset_credentials`]). The transport revokes every session.
//! - [`Server::upgrade`] (SPEC §9.5, D-053): for the session's user, the `password/change`
//!   order with purpose `upgrade`, a `new` whose KDF costs reach the current default
//!   ([`check_upgrade_record`]), and the same compare-and-swap. Sessions are kept.
//! - [`Server::legacy_login`] and [`Server::upgrade_with_token`] (SPEC §9.6 lazy path, D-024,
//!   D-054): an imported `legacy-bcrypt` record logs in once with its password, checked with
//!   one bcrypt and equal work ([`verify_legacy_login`]; a dummy hash for everyone else), and
//!   gets a 32-byte single-use upgrade token (SHA-256 stored on the record, 15 min); the token
//!   form of `upgrade` ([`UpgradeBody`]) then consumes it, swaps the record to `schnorr-v1` and
//!   deletes the bcrypt hash in one atomic [`UserStore::upgrade_legacy`].
//! - Instant wrapping (SPEC §9.6, D-055): [`wrap_legacy_record`] turns a `legacy-bcrypt` record
//!   into a `schnorr-bcrypt-wrap-v1` one whose key is derived from the old hash's bcrypt digest
//!   (`tools/migrate-bcrypt` applies it through `unsaid-wasm`). Such a record logs in with a
//!   proof in the wrap transcript, gets `login/start`'s `bcrypt` field ([`StartParams`]), is
//!   always offered the upgrade to `schnorr-v1`, and stops logging in after
//!   [`ServerConfig::wrap_max_age_secs`] (default 180 days).
//! - The storage-free steps of `login/finish`, `password/change`, `upgrade`, `verify` and
//!   `password/reset/complete` are public free
//!   functions, [`check_challenge`], [`decode_login_proof`], [`verify_login_proof`],
//!   [`verify_login_attempt`],
//!   [`upgrade_due`], [`check_new_record`], [`decode_change_proof`], [`verify_change_proof`],
//!   [`check_upgrade_record`], [`decode_upgrade_proof`], [`verify_upgrade_proof`],
//!   [`decode_verify_token`], [`decode_reset_token`], [`decode_upgrade_token`],
//!   [`start_params`] and [`verify_legacy_login`], for transports that keep their own
//!   storage (the TypeScript server through `unsaid-wasm`, D-042). [`Server`] calls the same
//!   functions, so the two paths cannot drift.
//!
//! - Rate limiting and lockout (SPEC §10.4): a per-IP token bucket on `register`,
//!   `login/start`, `password/reset/request` and `legacy/login`; per-account backoff checked and
//!   counted atomically before every proof or legacy password verification, for unknown
//!   usernames too; a lock at [`LOCK_AFTER_FAILURES`]; a reset on
//!   success and on registration of a new record.
//!
//! Storage is behind traits ([`UserStore`], [`ChallengeStore`], [`Clock`], [`RateLimiter`]) with
//! in-memory implementations for tests and single-process use ([`InMemoryRateLimiter`]).
//!
//! **[`Server`] is the reference model, not the deployed server.** It is what the fuzz targets
//! drive and what the Rust timing smoke test (`tests/timing.rs`) measures. The deployed flow is
//! `@unsaid/server` (`packages/server/src/router.ts`), which keeps its state in MongoDB and calls
//! the free functions above through `unsaid-wasm` (D-042). The router's header comment is the
//! single normative description of the endpoint check order; [`Server`] follows the same order,
//! and `packages/server/test/timing.test.ts` measures equal work on the deployed path (R2 I1,
//! M6).
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// Rule 5 (CLAUDE.md): no panics on untrusted input. Tests may unwrap.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod config;
mod error;
mod legacy;
mod limit;
mod memory;
mod messages;
mod record;
mod reset;
mod secret;
mod serde_util;
mod server;
mod store;
mod verify;
mod wrap;

pub use config::{ConfigError, DEFAULT_CHALLENGE_TTL_SECS, ServerConfig};
pub use error::{AuthFault, InternalFault, RequestFault, ServerError};
pub use legacy::{
    BcryptVariant, DEFAULT_LEGACY_DUMMY_COST, LEGACY_BCRYPT_MAX_COST, LEGACY_BCRYPT_MIN_COST,
    LegacyHash, UPGRADE_TOKEN_TTL_SECS, verify_legacy_login,
};
pub use limit::{
    ACCOUNT_COUNTER_TTL_SECS, BACKOFF_AFTER_FAILURES, BACKOFF_BASE_SECS, BACKOFF_CAP_SECS,
    InMemoryRateLimiter, IpEndpoint, IpKey, IpRateConfig, LOCK_AFTER_FAILURES, backoff_secs,
};
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use memory::SystemClock;
pub use memory::{InMemoryChallengeStore, InMemoryUserStore, ManualClock};
pub use messages::{
    ErrorBody, LegacyLoginRequest, LegacyLoginResponse, LegacyUpgradeOffer, LoginFinishRequest,
    LoginFinishResponse, LoginStartRequest, LoginStartResponse, MAX_POLICY_PROOF_LEN,
    NewRecordPayload, OpaqueLoginFinishRequest, OpaqueLoginStartRequest,
    OpaquePasswordChangeRequest, OpaquePasswordChangeStartRequest, OpaqueRegisterFinishRequest,
    OpaqueRegisterStartRequest, OpaqueResetCompleteRequest, OpaqueResetStartRequest,
    PasswordChangeRequest, PasswordChangeStartRequest, PasswordResetCompleteRequest,
    PasswordResetRequest, PolicyProof, RegisterRequest, StatusBody, UpgradeBody, UpgradeOffer,
    UpgradeRequest, UpgradeTokenRequest, VerifyRequest, decode_request,
};
pub use record::{NormalizedEmail, OpaqueRecordBytes, RecordMode, Status, UserId, UserRecord};
pub use reset::{RESET_MAIL_WINDOW_SECS, RESET_MAILS_PER_WINDOW, RESET_TTL_SECS, ResetMail};
pub use secret::{SEALED_STATE_OVERHEAD, ServerSecret};
pub use server::{
    ChangeVerified, LegacyLoginSuccess, LoginFinished, LoginProof, LoginSuccess, LoginVerdict,
    PasswordChanged, PasswordReset, Registration, ResetRequested, Server, StartParams, Upgraded,
    Verified, check_challenge, check_new_record, check_upgrade_record, decode_change_proof,
    decode_login_proof, decode_reset_token, decode_upgrade_proof, decode_upgrade_token,
    decode_verify_token, start_params, upgrade_due, verify_change_proof, verify_login_attempt,
    verify_login_proof, verify_upgrade_proof,
};
pub use store::{
    Admission, Attempt, BackendError, Challenge, ChallengePurpose, ChallengeStore, Clock,
    PendingReset, PendingUpgrade, PendingVerification, RateLimiter, RegisterOutcome, ResetIssue,
    UnlockEntry, UserStore,
};
pub use verify::{
    PENDING_TTL_SECS, REGISTRATION_MAIL_WINDOW_SECS, REGISTRATION_MAILS_PER_WINDOW,
    RegistrationMail, VerificationToken, VerificationTokenHash,
};
pub use wrap::{BcryptStart, DEFAULT_WRAP_MAX_AGE_SECS, WrapError, WrapParams, wrap_legacy_record};
