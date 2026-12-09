//! Storage, clock and rate-limit traits (SPEC §10.4, §10.7) and the stored challenge.
//! The in-memory rate limiter is in `limit.rs`.
//!
//! The traits are synchronous: the in-memory implementations need nothing more, and the
//! production stores (MongoDB, S11) live behind the TypeScript server, which calls the verify
//! helpers through WASM (S09) rather than these traits (D-040).

use unsaid_core::{ChallengeId, NewRecord, Nonce, NormalizedUsername, Timestamp};

use crate::limit::{IpEndpoint, IpKey};
use crate::record::{NormalizedEmail, UserId, UserRecord};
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
    /// `upgrade` (SPEC §9.5).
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

/// A reset token as stored (SPEC §9.4): its hash and deadline. The account it belongs to is
/// the one [`UserStore::issue_reset`] found for the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingReset {
    /// SHA-256 of the emailed token; the token itself is never stored.
    pub token_hash: VerificationTokenHash,
    /// The token is dead from this instant on ([`crate::RESET_TTL_SECS`] after the request).
    pub expires_at: Timestamp,
}

/// An upgrade token as stored (SPEC §9.6 step 3): its hash and deadline, on the `legacy-bcrypt`
/// record it was issued for (so the token is bound to that `user_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingUpgrade {
    /// SHA-256 of the token; the token itself is never stored.
    pub token_hash: VerificationTokenHash,
    /// The token is dead from this instant on ([`crate::UPGRADE_TOKEN_TTL_SECS`] after the
    /// legacy login).
    pub expires_at: Timestamp,
}

/// Result of [`UserStore::issue_reset`] (D-052). It decides whether a mail is queued; it must
/// never change the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResetIssue {
    /// The token was stored for this account: mail the link.
    Issued {
        /// The account's normalized username (the client needs it to derive the new key).
        username: NormalizedUsername,
        /// The account's id.
        user_id: UserId,
    },
    /// The address belongs to an account, but [`crate::RESET_MAILS_PER_WINDOW`] tokens were
    /// already issued to it in the current window. Nothing was stored; send nothing.
    Capped,
    /// No present account has the address. Nothing was stored; send nothing.
    Unknown,
}

/// Which reset entry [`UserStore::issue_unlock`] writes (SPEC §10.2, D-093). No `Debug`: the
/// `issue_for` of an account entry is the unlock bit, which is never logged.
#[derive(Clone, Copy)]
pub enum UnlockEntry<'a> {
    /// The username has a record (any status, any mode): the reset entry of its address, the
    /// one [`UserStore::issue_reset`] keeps, so the unlock mail shares the reset mail cap.
    Account {
        /// The record's address.
        email: &'a NormalizedEmail,
        /// `Some(user_id)` when the proof was correct for this `locked` record: issue a token
        /// for the account if the address is under the cap. `None`: issue nothing.
        issue_for: Option<UserId>,
    },
    /// The username has no record: an entry keyed by the username, kept apart from the address
    /// entries, that never issues.
    Unknown(&'a NormalizedUsername),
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

    /// The record whose `user_id` is `user_id`, if any.
    ///
    /// # Errors
    /// [`BackendError`].
    fn find_by_user_id(&self, user_id: &UserId) -> Result<Option<UserRecord>, BackendError>;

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

    /// `password/reset/request` (SPEC §9.4, §10.3, §10.4, D-052), one call on every path. A
    /// pending record past its deadline counts as absent. Keeps one reset entry per `email`
    /// (whether or not an account has it) and, atomically for that entry:
    ///
    /// 1. starts a new mail window if none is open (the window lasts
    ///    [`crate::RESET_MAIL_WINDOW_SECS`] from its first request), and drops tokens dead at
    ///    `now`;
    /// 2. if a present record (active, locked or pending) has `email` and fewer than
    ///    [`crate::RESET_MAILS_PER_WINDOW`] tokens were issued in the window, stores `pending` for
    ///    that record's `user_id`, counts it, and returns [`ResetIssue::Issued`]. Earlier live
    ///    tokens stay valid;
    /// 3. otherwise returns [`ResetIssue::Capped`] (a present record) or [`ResetIssue::Unknown`]
    ///    and stores no usable token.
    ///
    /// Equal work (SPEC §10.3): every outcome costs the same kind and number of store operations
    /// (one record lookup and one write of the address's entry). An implementation may store the
    /// token of a non-issuing request as a *dead* token (bound to no account, so
    /// [`UserStore::consume_reset`] never accepts it) to make that write the same, and must then
    /// keep dead tokens bounded (the in-memory and MongoDB stores keep only the newest).
    ///
    /// # Errors
    /// [`BackendError`].
    fn issue_reset(
        &self,
        email: &NormalizedEmail,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<ResetIssue, BackendError>;

    /// The unlock step of `login/finish` (SPEC §10.2, §10.4, D-093), one call on **every**
    /// counted `401`, so a guesser cannot tell the cases apart by store work. One atomic write
    /// of `entry`'s reset entry with [`UserStore::issue_reset`]'s rules 1–3: open a window if
    /// due, drop dead and expired tokens, then store `pending` live for `issue_for` and count it
    /// if it is `Some` and fewer than [`crate::RESET_MAILS_PER_WINDOW`] tokens were issued in
    /// the window, otherwise store it dead. Returns whether a token was issued (mail the
    /// unlock link). The record was already read by `login/finish`: no second read.
    ///
    /// # Errors
    /// [`BackendError`].
    fn issue_unlock(
        &self,
        entry: UnlockEntry<'_>,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<bool, BackendError>;

    /// Consumes a reset token (SPEC §9.4), one atomic step: if a token with `token_hash` is live
    /// at `now` and bound to an account, removes it **and every other token of the same address** (a completed reset
    /// ends every outstanding link), and returns the `user_id` it was issued for. Otherwise
    /// changes nothing and returns `None`.
    ///
    /// # Errors
    /// [`BackendError`].
    fn consume_reset(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError>;

    /// The password-reset replacement (SPEC §9.4), one atomic compare-and-swap: if the record of
    /// `user_id` exists, is not a pending record past its deadline, and its `record_rev` is still
    /// `expected_rev`, sets `salt`, `kdf` and `public_key` from `new`, `mode = schnorr-v1`,
    /// `record_version` = [`UserRecord::VERSION`], **`status = active`** (from any status),
    /// increments `record_rev`, sets `updated_at` to `now`, drops any pending verification state,
    /// legacy (bcrypt) data and upgrade token, and returns `true`. Otherwise changes nothing and
    /// returns `false` (the caller answers `409 conflict`).
    ///
    /// # Errors
    /// [`BackendError`].
    fn reset_credentials(
        &self,
        user_id: &UserId,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError>;

    /// After a successful `legacy/login` (SPEC §9.6 step 3), one atomic step: if the record of
    /// `username` is `legacy-bcrypt` and `active`, stores `pending` on it (replacing any earlier
    /// upgrade token, so at most one is live) and returns `true`. Otherwise changes nothing and
    /// returns `false` (the record changed since the password was checked: `409`).
    ///
    /// # Errors
    /// [`BackendError`].
    fn set_upgrade_token(
        &self,
        username: &NormalizedUsername,
        pending: PendingUpgrade,
        now: Timestamp,
    ) -> Result<bool, BackendError>;

    /// The token-authorized upgrade (SPEC §9.6 step 4, D-024), **one atomic update**: if the
    /// record of `username` is `legacy-bcrypt` and `active` and holds an upgrade token with
    /// `token_hash` that is live at `now`, sets `salt`, `kdf` and `public_key` from `new`,
    /// `mode = schnorr-v1`, `record_version` = [`UserRecord::VERSION`], increments `record_rev`,
    /// sets `updated_at` to `now`, **deletes `legacy_hash`** and the token (single use), and
    /// returns the user's id. Otherwise changes nothing and returns `None` (the uniform `401`).
    ///
    /// # Errors
    /// [`BackendError`].
    fn upgrade_legacy(
        &self,
        username: &NormalizedUsername,
        token_hash: &VerificationTokenHash,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError>;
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

    /// Called once by every `register`, on every path, with the same store work (SPEC §10.3,
    /// §10.4, R3 I4, D-059): one update of `email`'s registration-mail entry. Opens a new window
    /// of [`crate::REGISTRATION_MAIL_WINDOW_SECS`] if none is open at `now`; then, if fewer than
    /// [`crate::REGISTRATION_MAILS_PER_WINDOW`] mails were allowed in it, counts one and
    /// returns `true` (queue the mail), otherwise returns `false` (queue nothing; the answer
    /// stays `202`).
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`].
    fn take_registration_mail(
        &self,
        email: &NormalizedEmail,
        now: Timestamp,
    ) -> Result<bool, BackendError>;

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
