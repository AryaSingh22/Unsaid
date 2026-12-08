//! Storage, clock and rate-limit traits (SPEC §10.4, §10.7) and the stored challenge.
//! The in-memory rate limiter is in `limit.rs`.
//!
//! The traits are synchronous: the in-memory implementations need nothing more, and the
//! production stores (MongoDB, S11) live behind the TypeScript server, which calls the verify
//! helpers through WASM (S09) rather than these traits (D-040).

use unsaid_core::{ChallengeId, NewRecord, Nonce, NormalizedUsername, Timestamp};

use crate::limit::{IpEndpoint, IpKey};
use crate::record::{UserId, UserRecord};
use crate::verify::VerificationTokenHash;

/// A store, the clock or the RNG failed. Data-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BackendError {
    /// The user store failed.
    #[error("user store failure")]
    UserStore,
    /// The challenge store failed.
    #[error("challenge store failure")]
    ChallengeStore,
    /// The rate limiter's store failed.
    #[error("rate limiter failure")]
    RateLimiter,
    /// The clock failed (e.g. the system time is before 1970 or after 9999).
    #[error("clock failure")]
    Clock,
    /// The operating system RNG failed.
    #[error("random number generator failure")]
    Rng,
}

/// What a challenge may be used for (SPEC §8.3 "challenge.purpose == the endpoint's purpose").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengePurpose {
    /// `login/finish`.
    Login,
    /// `password/change` (SPEC §9.3).
    ChangePassword,
    /// `upgrade` (S16).
    Upgrade,
}

/// A stored challenge (SPEC §8.4): 16-byte id, 32-byte nonce, username and purpose, single use.
/// Every field is public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// `challenge_id`.
    pub id: ChallengeId,
    /// `nonce`.
    pub nonce: Nonce,
    /// The normalized username it was issued for.
    pub username: NormalizedUsername,
    /// The endpoint it was issued for.
    pub purpose: ChallengePurpose,
    /// Expiry; the server's clock decides (SPEC §8.5, OQ-2). Valid while `now < expires_at`.
    pub expires_at: Timestamp,
}

/// The verification state stored with a new `pending_verification` record (SPEC §9.1, D-028).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingVerification {
    /// SHA-256 of the emailed token; the token itself is never stored.
    pub token_hash: VerificationTokenHash,
    /// When the record and its token expire ([`crate::PENDING_TTL_SECS`] after registration).
    /// The record is gone (or counts as gone) from this instant on.
    pub expires_at: Timestamp,
}

/// Result of [`UserStore::register_pending`] (SPEC §9.1, D-050). It picks the mail; it must
/// never change the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The pending record was stored, replacing any pending record that held its email or its
    /// username (rule 3 of [`UserStore::register_pending`]).
    Created,
    /// The email belongs to an active or locked record. Nothing was stored.
    EmailTaken,
    /// The email is free, but the username is held by another record. Nothing was stored.
    UsernameTaken,
}

/// User records, keyed by normalized username, with a unique normalized email (SPEC §7, §9.1).
pub trait UserStore {
    /// The record for `username`, if any.
    ///
    /// # Errors
    /// [`BackendError`].
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError>;

    /// Registers `record` (a `pending_verification` record) with its `pending` verification
    /// state, atomically, following SPEC §9.1 (D-050). A pending record whose `expires_at` is at
    /// or before `now` counts as absent even if it is still stored. Then, in order:
    ///
    /// 1. A present record with `record.email` that is not pending (active or locked) →
    ///    [`RegisterOutcome::EmailTaken`].
    /// 2. A present record with `record.username` that is not pending, or that is pending with
    ///    another email → [`RegisterOutcome::UsernameTaken`] (a pending name stays held until
    ///    it expires).
    /// 3. Otherwise remove the records that hold `record.username` or `record.email` (each is
    ///    pending, or expired), store `record` with `pending`, and return
    ///    [`RegisterOutcome::Created`]. A replaced record's token dies with it.
    ///
    /// Equal work (SPEC §10.3): every outcome costs the same kind and number of store
    /// operations; a taken path still writes.
    ///
    /// # Errors
    /// [`BackendError`].
    fn register_pending(
        &self,
        record: UserRecord,
        pending: PendingVerification,
        now: Timestamp,
    ) -> Result<RegisterOutcome, BackendError>;

    /// Email verification (SPEC §9.1), one atomic step: if a `pending_verification` record holds
    /// `token_hash` and has not expired at `now`, makes it `active`, increments `record_rev`,
    /// sets `updated_at` to `now`, drops its verification state (so the token is single use),
    /// and returns its user id. Otherwise changes nothing and returns `None`.
    ///
    /// # Errors
    /// [`BackendError`].
    fn activate(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError>;

    /// Locks the account after too many failures (SPEC §10.4): if a record for `username`
    /// exists and is `active`, sets it to `locked`, increments `record_rev` (so an in-flight
    /// compare-and-swap on the old record fails) and sets `updated_at` to `now`. Otherwise
    /// changes nothing. One atomic keyed update with the same store work whether or not the
    /// record exists, so unknown usernames cost the same (SPEC §10.2).
    ///
    /// # Errors
    /// [`BackendError`].
    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError>;

    /// The password-change swap (SPEC §9.3, M5), one atomic compare-and-swap: if the record of
    /// `username` exists, is `active` and its `record_rev` is still `expected_rev` (the value read
    /// when the proof was verified), sets `salt`, `kdf` and `public_key` from `new`,
    /// `mode = schnorr-v1`, `record_version` = [`UserRecord::VERSION`], increments `record_rev`,
    /// sets `updated_at` to `now`, and returns `true`. Otherwise changes nothing and returns
    /// `false` (the caller answers `409 conflict`).
    ///
    /// # Errors
    /// [`BackendError`].
    fn swap_credentials(
        &self,
        username: &NormalizedUsername,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError>;
}

/// Challenges (SPEC §10.7).
pub trait ChallengeStore {
    /// Stores a fresh challenge.
    ///
    /// # Errors
    /// [`BackendError`], including an id that already exists.
    fn put(&self, challenge: Challenge) -> Result<(), BackendError>;

    /// Removes and returns the challenge in **one atomic step** (delete-on-read), so two
    /// concurrent finishes can never both obtain it.
    ///
    /// # Errors
    /// [`BackendError`].
    fn consume(&self, id: &ChallengeId) -> Result<Option<Challenge>, BackendError>;
}

/// The server's clock (second precision, SPEC §8.5).
pub trait Clock {
    /// The current time.
    ///
    /// # Errors
    /// [`BackendError::Clock`].
    fn now(&self) -> Result<Timestamp, BackendError>;
}

/// Whether a rate-limited request may go ahead (SPEC §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Go ahead.
    Proceed,
    /// Refuse; answer `429` with `Retry-After`.
    Limited {
        /// Seconds for `Retry-After`.
        retry_after_secs: u64,
    },
}

/// What [`RateLimiter::begin_attempt`] decided about one proof verification (SPEC §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// Verify. The attempt is already counted as a failure; a success clears it
    /// ([`RateLimiter::record_success`]).
    Verify {
        /// This attempt brings the consecutive failures to the lock threshold
        /// ([`crate::LOCK_AFTER_FAILURES`]): if it is rejected, lock the record
        /// ([`UserStore::lock`]).
        lock_if_rejected: bool,
    },
    /// Backoff is active: do not verify, do not count; answer `429` with `Retry-After`.
    Limited {
        /// Seconds for `Retry-After`.
        retry_after_secs: u64,
    },
}

/// Rate limits and lockout (SPEC §10.4).
///
/// Per account, keyed by the normalized username so unknown usernames are limited exactly like
/// known ones: [`RateLimiter::begin_attempt`] runs **before** verification as one atomic update
/// that checks the backoff and, if none is active, counts the attempt; [`RateLimiter::
/// record_success`] clears the counter. Per IP: [`RateLimiter::take_ip_token`], one token bucket
/// per endpoint and [`IpKey`].
pub trait RateLimiter {
    /// For one proof verification of `username`, atomically: if backoff is active, returns
    /// [`Attempt::Limited`] and changes nothing; otherwise counts the attempt as a failure,
    /// stamps it with `now` and returns [`Attempt::Verify`].
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn begin_attempt(
        &self,
        username: &NormalizedUsername,
        now: Timestamp,
    ) -> Result<Attempt, BackendError>;

    /// Clears the account counter after a successful verification.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn record_success(&self, username: &NormalizedUsername) -> Result<(), BackendError>;

    /// Called once by every `register`, on the free and the taken path alike, with the same
    /// store work: clears the counter only when `created` (SPEC §10.4 M14), so nobody can
    /// pre-lock a name before its owner signs up, and registering a taken name resets nothing.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn record_registration(
        &self,
        username: &NormalizedUsername,
        created: bool,
    ) -> Result<(), BackendError>;

    /// Takes one token from the bucket of (`endpoint`, `ip`), refilled up to `now`.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn take_ip_token(
        &self,
        endpoint: IpEndpoint,
        ip: IpKey,
        now: Timestamp,
    ) -> Result<Admission, BackendError>;
}
