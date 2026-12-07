//! Storage, clock and rate-limit traits (SPEC §10.4, §10.7) and the stored challenge.
//!
//! The traits are synchronous: the in-memory implementations need nothing more, and the
//! production stores (MongoDB, S11) live behind the TypeScript server, which calls the verify
//! helpers through WASM (S09) rather than these traits (D-040).

use unsaid_core::{ChallengeId, Nonce, NormalizedUsername, Timestamp};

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

/// Whether a proof verification may run (SPEC §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Verify.
    Proceed,
    /// Do not verify; answer `429` with `Retry-After`.
    Limited {
        /// Seconds for `Retry-After`.
        retry_after_secs: u64,
    },
}

/// Per-account limits on proof verifications (SPEC §10.4). The interface is a stub that S08
/// fills in and may extend (per-IP buckets, lockout).
///
/// Contract: [`RateLimiter::begin_attempt`] counts the attempt **before** verification in one
/// atomic update that also returns the backoff state; [`RateLimiter::record_success`] resets the
/// counter. Both are keyed by the normalized username, so unknown usernames are limited too.
pub trait RateLimiter {
    /// Counts one proof attempt for `username` and says whether it may be verified.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn begin_attempt(
        &self,
        username: &NormalizedUsername,
        now: Timestamp,
    ) -> Result<Admission, BackendError>;

    /// Resets the account counter after a successful verification.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn record_success(&self, username: &NormalizedUsername) -> Result<(), BackendError>;
}

/// The S07 stub: never limits. Replaced in S08.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRateLimit;

impl RateLimiter for NoRateLimit {
    fn begin_attempt(
        &self,
        _username: &NormalizedUsername,
        _now: Timestamp,
    ) -> Result<Admission, BackendError> {
        Ok(Admission::Proceed)
    }

    fn record_success(&self, _username: &NormalizedUsername) -> Result<(), BackendError> {
        Ok(())
    }
}
