//! Storage, clock and rate-limit traits (SPEC §10.4, §10.7) and the stored challenge.
//! The in-memory rate limiter is in `limit.rs`.
//!
//! The traits are synchronous: the in-memory implementations need nothing more, and the
//! production stores (MongoDB, S11) live behind the TypeScript server, which calls the verify
//! helpers through WASM (S09) rather than these traits (D-040).

use unsaid_core::{ChallengeId, Nonce, NormalizedUsername, Timestamp};

use crate::limit::{IpEndpoint, IpKey};
use crate::record::UserRecord;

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
    /// `password/change` (S14).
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

/// Result of [`UserStore::insert_if_absent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The record was stored.
    Inserted,
    /// A record with that username already exists; nothing was changed.
    AlreadyExists,
}

/// User records, keyed by normalized username (SPEC §7).
pub trait UserStore {
    /// The record for `username`, if any.
    ///
    /// # Errors
    /// [`BackendError`].
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError>;

    /// Stores `record` unless its username is taken, as **one atomic operation** on both paths
    /// (an upsert-style write), so a free and a taken username cost the same store work
    /// (SPEC §10.3, I4).
    ///
    /// # Errors
    /// [`BackendError`].
    fn insert_if_absent(&self, record: UserRecord) -> Result<InsertOutcome, BackendError>;

    /// Locks the account after too many failures (SPEC §10.4): if a record for `username`
    /// exists and is `active`, sets it to `locked`, increments `record_rev` (so an in-flight
    /// compare-and-swap on the old record fails) and sets `updated_at` to `now`. Otherwise
    /// changes nothing. One atomic keyed update with the same store work whether or not the
    /// record exists, so unknown usernames cost the same (SPEC §10.2).
    ///
    /// # Errors
    /// [`BackendError`].
    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError>;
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
