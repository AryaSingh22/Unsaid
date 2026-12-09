//! In-memory stores and clocks, for tests and single-process deployments.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use unsaid_core::{ChallengeId, NewRecord, NormalizedUsername, Timestamp};

use crate::record::{NormalizedEmail, RecordMode, Status, UserId, UserRecord};
use crate::reset::{RESET_MAIL_WINDOW_SECS, RESET_MAILS_PER_WINDOW};
use crate::store::{
    BackendError, Challenge, ChallengeStore, Clock, PendingReset, PendingUpgrade,
    PendingVerification, RegisterOutcome, ResetIssue, UnlockEntry, UserStore,
};
use crate::verify::VerificationTokenHash;

/// A stored record and, while it is pending, its verification state; for a `legacy-bcrypt`
/// record after a legacy login, its upgrade token (SPEC §9.6).
#[derive(Debug)]
struct Row {
    record: UserRecord,
    pending: Option<PendingVerification>,
    upgrade: Option<PendingUpgrade>,
}

impl Row {
    /// A pending record past its deadline counts as absent (SPEC §9.1 step 5).
    fn expired(&self, now: Timestamp) -> bool {
        self.record.status == Status::PendingVerification
            && self.pending.is_some_and(|p| now >= p.expires_at)
    }
}

/// One stored reset token (D-052). `user_id` is `None` for a *dead* token: the equal-work
/// write of a request that issued nothing (unknown address or cap reached). Its token is never
/// mailed and it can never be consumed; the next request for the address drops it.
#[derive(Debug, Clone, Copy)]
struct ResetToken {
    hash: VerificationTokenHash,
    expires_at: Timestamp,
    user_id: Option<UserId>,
}

/// The reset state of one address, whether or not an account has it (D-052): the mail window
/// and the live tokens.
#[derive(Debug, Default)]
struct ResetEntry {
    /// Unix seconds; the window is open while `now < window_start + RESET_MAIL_WINDOW_SECS`.
    window_start: u64,
    sent: u32,
    tokens: Vec<ResetToken>,
}

impl ResetEntry {
    /// One request's write (D-052, D-093): opens a new window if the last one is over, drops
    /// dead and expired tokens (each passed to `dropped`), issues for `issue_for` if it is
    /// `Some` and the window is under the cap, and appends the request's token, live if issued
    /// and dead otherwise. Returns the account it issued for.
    fn write(
        &mut self,
        issue_for: Option<UserId>,
        pending: PendingReset,
        now: Timestamp,
        mut dropped: impl FnMut(&VerificationTokenHash),
    ) -> Option<UserId> {
        let now_secs = now.unix_seconds();
        if now_secs >= self.window_start.saturating_add(RESET_MAIL_WINDOW_SECS) {
            self.window_start = now_secs;
            self.sent = 0;
        }
        self.tokens.retain(|t| {
            let keep = t.user_id.is_some() && now < t.expires_at;
            if !keep {
                dropped(&t.hash);
            }
            keep
        });
        let issued = issue_for.filter(|_| self.sent < RESET_MAILS_PER_WINDOW);
        if issued.is_some() {
            self.sent += 1;
        }
        // Every path stores its token: a live one, or a dead one (equal work, SPEC §10.3).
        self.tokens.push(ResetToken {
            hash: pending.token_hash,
            expires_at: pending.expires_at,
            user_id: issued,
        });
        issued
    }
}

/// The records plus the email, id and token indexes, and the reset entries, kept in step under
/// one mutex.
#[derive(Debug, Default)]
struct Users {
    by_name: HashMap<NormalizedUsername, Row>,
    by_email: HashMap<NormalizedEmail, NormalizedUsername>,
    by_id: HashMap<UserId, NormalizedUsername>,
    by_token: HashMap<VerificationTokenHash, NormalizedUsername>,
    resets: HashMap<NormalizedEmail, ResetEntry>,
    by_reset_token: HashMap<VerificationTokenHash, NormalizedEmail>,
    /// `login/finish`'s unlock-step entries for usernames without a record (D-093). They only
    /// ever hold dead tokens, so their tokens are not indexed.
    unknown_unlocks: HashMap<NormalizedUsername, ResetEntry>,
}

impl Users {
    fn remove(&mut self, username: &NormalizedUsername) {
        if let Some(row) = self.by_name.remove(username) {
            self.by_email.remove(&row.record.email);
            self.by_id.remove(&row.record.user_id);
            if let Some(p) = row.pending {
                self.by_token.remove(&p.token_hash);
            }
        }
    }

    /// The present (not expired) record holding `email`, if any.
    fn present_by_email(&self, email: &NormalizedEmail, now: Timestamp) -> Option<&Row> {
        let name = self.by_email.get(email)?;
        self.by_name.get(name).filter(|r| !r.expired(now))
    }
}

/// [`UserStore`] in mutex-guarded maps: records by normalized username, plus a unique email
/// index and a token-hash index. Implements the rules of [`UserStore::register_pending`] under
/// one lock, so each call is atomic.
#[derive(Debug, Default)]
pub struct InMemoryUserStore {
    users: Mutex<Users>,
}

impl InMemoryUserStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a record's status directly, for tests (verification goes through
    /// [`UserStore::activate`], the lock through [`UserStore::lock`]).
    /// Returns whether the record exists.
    ///
    /// # Errors
    /// [`BackendError::UserStore`] if the lock is poisoned.
    pub fn set_status(
        &self,
        username: &NormalizedUsername,
        status: Status,
    ) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        Ok(users
            .by_name
            .get_mut(username)
            .map(|r| r.record.status = status)
            .is_some())
    }

    /// Stores an imported `legacy-bcrypt` record (SPEC §9.6 "imported legacy accounts"), for
    /// tests and single-process importers. Refuses (returns `false`, stores nothing) a record of
    /// another mode, or one whose username, email or id is already taken.
    ///
    /// # Errors
    /// [`BackendError::UserStore`] if the lock is poisoned.
    pub fn import_legacy(&self, record: UserRecord) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        if record.mode != RecordMode::LegacyBcrypt
            || users.by_name.contains_key(&record.username)
            || users.by_email.contains_key(&record.email)
            || users.by_id.contains_key(&record.user_id)
        {
            return Ok(false);
        }
        users
            .by_email
            .insert(record.email.clone(), record.username.clone());
        users.by_id.insert(record.user_id, record.username.clone());
        users.by_name.insert(
            record.username.clone(),
            Row {
                record,
                pending: None,
                upgrade: None,
            },
        );
        Ok(true)
    }

    /// Replaces a `legacy-bcrypt` record with its wrapped form (SPEC §9.6 instant wrapping,
    /// built by [`crate::wrap_legacy_record`]), as `tools/migrate-bcrypt` does in MongoDB: a
    /// compare-and-swap on `record_rev` that also drops any upgrade token. Applies only if the
    /// stored record of `wrapped.username` is still `legacy-bcrypt` with `record_rev` =
    /// `wrapped.record_rev - 1` and the same id, and `wrapped` is a wrapped record; returns
    /// whether it did.
    ///
    /// # Errors
    /// [`BackendError::UserStore`] if the lock is poisoned.
    pub fn wrap_legacy(&self, wrapped: UserRecord) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Some(r) = users.by_name.get_mut(&wrapped.username) else {
            return Ok(false);
        };
        if r.record.mode != RecordMode::LegacyBcrypt
            || wrapped.mode != RecordMode::SchnorrBcryptWrapV1
            || wrapped.legacy_hash.is_some()
            || r.record.user_id != wrapped.user_id
            || r.record.email != wrapped.email
            || r.record.record_rev.wrapping_add(1) != wrapped.record_rev
        {
            return Ok(false);
        }
        r.record = wrapped;
        r.upgrade = None;
        Ok(true)
    }
}

impl UserStore for InMemoryUserStore {
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError> {
        let users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        Ok(users.by_name.get(username).map(|r| r.record.clone()))
    }

    fn register_pending(
        &self,
        record: UserRecord,
        pending: PendingVerification,
        now: Timestamp,
    ) -> Result<RegisterOutcome, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let email_row = users.present_by_email(&record.email, now);
        let name_row = users
            .by_name
            .get(&record.username)
            .filter(|r| !r.expired(now));
        // Rule 1, then rule 2 (trait docs).
        if email_row.is_some_and(|r| r.record.status != Status::PendingVerification) {
            return Ok(RegisterOutcome::EmailTaken);
        }
        if name_row.is_some_and(|r| {
            r.record.status != Status::PendingVerification || r.record.email != record.email
        }) {
            return Ok(RegisterOutcome::UsernameTaken);
        }
        // Rule 3: replace whatever pending (or expired) records hold the name or the address.
        let email_holder = users.by_email.get(&record.email).cloned();
        if let Some(name) = email_holder {
            users.remove(&name);
        }
        users.remove(&record.username);
        users
            .by_email
            .insert(record.email.clone(), record.username.clone());
        users.by_id.insert(record.user_id, record.username.clone());
        users
            .by_token
            .insert(pending.token_hash, record.username.clone());
        users.by_name.insert(
            record.username.clone(),
            Row {
                record,
                pending: Some(pending),
                upgrade: None,
            },
        );
        Ok(RegisterOutcome::Created)
    }

    fn activate(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Some(name) = users.by_token.get(token_hash).cloned() else {
            return Ok(None);
        };
        let Some(row) = users.by_name.get_mut(&name) else {
            return Ok(None);
        };
        let live = row.record.status == Status::PendingVerification
            && row
                .pending
                .is_some_and(|p| p.token_hash == *token_hash && now < p.expires_at);
        if !live {
            return Ok(None);
        }
        row.record.status = Status::Active;
        row.record.record_rev = row.record.record_rev.wrapping_add(1);
        row.record.updated_at = now;
        row.pending = None;
        let user_id = row.record.user_id;
        users.by_token.remove(token_hash);
        Ok(Some(user_id))
    }

    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        // One keyed lookup whether or not the record exists.
        if let Some(r) = users.by_name.get_mut(username)
            && r.record.status == Status::Active
        {
            r.record.status = Status::Locked;
            r.record.record_rev = r.record.record_rev.wrapping_add(1);
            r.record.updated_at = now;
        }
        Ok(())
    }

    fn swap_credentials(
        &self,
        username: &NormalizedUsername,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Some(r) = users.by_name.get_mut(username) else {
            return Ok(false);
        };
        if r.record.status != Status::Active || r.record.record_rev != expected_rev {
            return Ok(false);
        }
        r.record.salt = Some(new.salt);
        r.record.kdf = Some(new.kdf);
        r.record.public_key = Some(new.public_key);
        r.record.legacy_hash = None;
        r.record.bcrypt = None;
        r.record.opaque_record = None;
        r.upgrade = None;
        r.record.mode = RecordMode::SchnorrV1;
        r.record.record_version = UserRecord::VERSION;
        r.record.record_rev = r.record.record_rev.wrapping_add(1);
        r.record.updated_at = now;
        Ok(true)
    }

    fn find_by_user_id(&self, user_id: &UserId) -> Result<Option<UserRecord>, BackendError> {
        let users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        Ok(users
            .by_id
            .get(user_id)
            .and_then(|name| users.by_name.get(name))
            .map(|r| r.record.clone()))
    }

    fn issue_reset(
        &self,
        email: &NormalizedEmail,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<ResetIssue, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let present = users
            .present_by_email(email, now)
            .map(|r| (r.record.username.clone(), r.record.user_id));
        let Users {
            resets,
            by_reset_token,
            ..
        } = &mut *users;
        // One entry per address on every path (equal work, SPEC §10.3).
        let entry = resets.entry(email.clone()).or_default();
        let issued = entry.write(present.as_ref().map(|(_, id)| *id), pending, now, |h| {
            by_reset_token.remove(h);
        });
        by_reset_token.insert(pending.token_hash, email.clone());
        Ok(match (present, issued) {
            (Some((username, user_id)), Some(_)) => ResetIssue::Issued { username, user_id },
            (Some(_), None) => ResetIssue::Capped,
            (None, _) => ResetIssue::Unknown,
        })
    }

    fn issue_unlock(
        &self,
        entry: UnlockEntry<'_>,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Users {
            resets,
            by_reset_token,
            unknown_unlocks,
            ..
        } = &mut *users;
        // One entry write on every path (equal work, SPEC §10.2, D-093).
        let issued = match entry {
            UnlockEntry::Account { email, issue_for } => {
                let e = resets.entry(email.clone()).or_default();
                let issued = e.write(issue_for, pending, now, |h| {
                    by_reset_token.remove(h);
                });
                by_reset_token.insert(pending.token_hash, email.clone());
                issued
            }
            UnlockEntry::Unknown(username) => unknown_unlocks
                .entry(username.clone())
                .or_default()
                .write(None, pending, now, |_| {}),
        };
        Ok(issued.is_some())
    }

    fn consume_reset(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Users {
            resets,
            by_reset_token,
            ..
        } = &mut *users;
        let Some(entry) = by_reset_token
            .get(token_hash)
            .and_then(|email| resets.get_mut(email))
        else {
            return Ok(None);
        };
        let Some(user_id) = entry
            .tokens
            .iter()
            .find(|t| t.hash == *token_hash && now < t.expires_at)
            .and_then(|t| t.user_id)
        else {
            return Ok(None);
        };
        // Single use, and every other link of the address dies with it.
        for t in entry.tokens.drain(..) {
            by_reset_token.remove(&t.hash);
        }
        Ok(Some(user_id))
    }

    fn reset_credentials(
        &self,
        user_id: &UserId,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Some(name) = users.by_id.get(user_id).cloned() else {
            return Ok(false);
        };
        let Some(r) = users.by_name.get_mut(&name) else {
            return Ok(false);
        };
        if r.expired(now) || r.record.record_rev != expected_rev {
            return Ok(false);
        }
        r.record.salt = Some(new.salt);
        r.record.kdf = Some(new.kdf);
        r.record.public_key = Some(new.public_key);
        // Legacy data and any upgrade token go with the old mode (SPEC §9.4).
        r.record.legacy_hash = None;
        r.record.bcrypt = None;
        r.record.opaque_record = None;
        r.upgrade = None;
        r.record.mode = RecordMode::SchnorrV1;
        r.record.record_version = UserRecord::VERSION;
        r.record.status = Status::Active;
        r.record.record_rev = r.record.record_rev.wrapping_add(1);
        r.record.updated_at = now;
        // A pending record is now verified (SPEC §9.1 step 7): its verification token dies.
        let dropped = r.pending.take();
        if let Some(p) = dropped {
            users.by_token.remove(&p.token_hash);
        }
        Ok(true)
    }

    fn set_upgrade_token(
        &self,
        username: &NormalizedUsername,
        pending: PendingUpgrade,
        _now: Timestamp,
    ) -> Result<bool, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        match users.by_name.get_mut(username) {
            Some(r)
                if r.record.mode == RecordMode::LegacyBcrypt
                    && r.record.status == Status::Active =>
            {
                r.upgrade = Some(pending);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn upgrade_legacy(
        &self,
        username: &NormalizedUsername,
        token_hash: &VerificationTokenHash,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        let mut users = self.users.lock().map_err(|_| BackendError::UserStore)?;
        let Some(r) = users.by_name.get_mut(username) else {
            return Ok(None);
        };
        let live = r.record.mode == RecordMode::LegacyBcrypt
            && r.record.status == Status::Active
            && r.upgrade
                .is_some_and(|u| u.token_hash == *token_hash && now < u.expires_at);
        if !live {
            return Ok(None);
        }
        // One step: consume the token, swap to schnorr-v1, delete the bcrypt hash (SPEC §9.6).
        r.upgrade = None;
        r.record.legacy_hash = None;
        r.record.bcrypt = None;
        r.record.opaque_record = None;
        r.record.salt = Some(new.salt);
        r.record.kdf = Some(new.kdf);
        r.record.public_key = Some(new.public_key);
        r.record.mode = RecordMode::SchnorrV1;
        r.record.record_version = UserRecord::VERSION;
        r.record.record_rev = r.record.record_rev.wrapping_add(1);
        r.record.updated_at = now;
        Ok(Some(r.record.user_id))
    }
}

/// [`ChallengeStore`] in a mutex-guarded map. `consume` is a single `remove` under the lock, so
/// it is atomic. Expired entries stay until consumed or [`InMemoryChallengeStore::purge_expired`]
/// runs (MongoDB uses a TTL index instead, SPEC §10.7).
#[derive(Debug, Default)]
pub struct InMemoryChallengeStore {
    challenges: Mutex<HashMap<ChallengeId, Challenge>>,
}

impl InMemoryChallengeStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops every challenge that is expired at `now`. Returns how many were dropped.
    ///
    /// # Errors
    /// [`BackendError::ChallengeStore`] if the lock is poisoned.
    pub fn purge_expired(&self, now: Timestamp) -> Result<usize, BackendError> {
        let mut map = self
            .challenges
            .lock()
            .map_err(|_| BackendError::ChallengeStore)?;
        let before = map.len();
        map.retain(|_, c| now < c.expires_at);
        Ok(before - map.len())
    }

    /// Number of stored challenges.
    ///
    /// # Errors
    /// [`BackendError::ChallengeStore`] if the lock is poisoned.
    pub fn len(&self) -> Result<usize, BackendError> {
        let map = self
            .challenges
            .lock()
            .map_err(|_| BackendError::ChallengeStore)?;
        Ok(map.len())
    }

    /// Whether the store is empty.
    ///
    /// # Errors
    /// [`BackendError::ChallengeStore`] if the lock is poisoned.
    pub fn is_empty(&self) -> Result<bool, BackendError> {
        self.len().map(|n| n == 0)
    }
}

impl ChallengeStore for InMemoryChallengeStore {
    fn put(&self, challenge: Challenge) -> Result<(), BackendError> {
        let mut map = self
            .challenges
            .lock()
            .map_err(|_| BackendError::ChallengeStore)?;
        match map.entry(challenge.id) {
            // A repeated 128-bit random id means a broken RNG; refuse rather than overwrite.
            Entry::Occupied(_) => Err(BackendError::ChallengeStore),
            Entry::Vacant(slot) => {
                slot.insert(challenge);
                Ok(())
            }
        }
    }

    fn consume(&self, id: &ChallengeId) -> Result<Option<Challenge>, BackendError> {
        let mut map = self
            .challenges
            .lock()
            .map_err(|_| BackendError::ChallengeStore)?;
        Ok(map.remove(id))
    }
}

/// A [`Clock`] set by hand, for tests.
#[derive(Debug)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// A clock showing `now`.
    pub fn new(now: Timestamp) -> Self {
        Self(AtomicU64::new(now.unix_seconds()))
    }

    /// Sets the time.
    pub fn set(&self, now: Timestamp) {
        self.0.store(now.unix_seconds(), Ordering::SeqCst);
    }

    /// Moves the time forward by `secs` (saturating).
    pub fn advance(&self, secs: u64) {
        let _ = self.0.try_update(Ordering::SeqCst, Ordering::SeqCst, |t| {
            Some(t.saturating_add(secs))
        });
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Result<Timestamp, BackendError> {
        Timestamp::from_unix_seconds(self.0.load(Ordering::SeqCst)).map_err(|_| BackendError::Clock)
    }
}

/// The operating system clock. Not available on `wasm32-unknown-unknown`, where
/// `SystemTime::now` panics; the JS host supplies the time there.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Clock for SystemClock {
    fn now(&self) -> Result<Timestamp, BackendError> {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| BackendError::Clock)?
            .as_secs();
        Timestamp::from_unix_seconds(secs).map_err(|_| BackendError::Clock)
    }
}
