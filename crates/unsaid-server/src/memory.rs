//! In-memory stores and clocks, for tests and single-process deployments.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use unsaid_core::{ChallengeId, NewRecord, NormalizedUsername, Timestamp};

use crate::record::{NormalizedEmail, RecordMode, Status, UserId, UserRecord};
use crate::store::{
    BackendError, Challenge, ChallengeStore, Clock, PendingVerification, RegisterOutcome, UserStore,
};
use crate::verify::VerificationTokenHash;

/// A stored record and, while it is pending, its verification state.
#[derive(Debug)]
struct Row {
    record: UserRecord,
    pending: Option<PendingVerification>,
}

impl Row {
    /// A pending record past its deadline counts as absent (SPEC §9.1 step 5).
    fn expired(&self, now: Timestamp) -> bool {
        self.record.status == Status::PendingVerification
            && self.pending.is_some_and(|p| now >= p.expires_at)
    }
}

/// The records plus the email and token indexes, kept in step under one mutex.
#[derive(Debug, Default)]
struct Users {
    by_name: HashMap<NormalizedUsername, Row>,
    by_email: HashMap<NormalizedEmail, NormalizedUsername>,
    by_token: HashMap<VerificationTokenHash, NormalizedUsername>,
}

impl Users {
    fn remove(&mut self, username: &NormalizedUsername) {
        if let Some(row) = self.by_name.remove(username) {
            self.by_email.remove(&row.record.email);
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
        users
            .by_token
            .insert(pending.token_hash, record.username.clone());
        users.by_name.insert(
            record.username.clone(),
            Row {
                record,
                pending: Some(pending),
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
        r.record.salt = new.salt;
        r.record.kdf = new.kdf;
        r.record.public_key = new.public_key;
        r.record.mode = RecordMode::SchnorrV1;
        r.record.record_version = UserRecord::VERSION;
        r.record.record_rev = r.record.record_rev.wrapping_add(1);
        r.record.updated_at = now;
        Ok(true)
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
