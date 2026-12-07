//! In-memory stores and clocks, for tests and single-process deployments.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use unsaid_core::{ChallengeId, NormalizedUsername, Timestamp};

use crate::record::{Status, UserRecord};
use crate::store::{BackendError, Challenge, ChallengeStore, Clock, InsertOutcome, UserStore};

/// [`UserStore`] in a mutex-guarded map keyed by normalized username.
#[derive(Debug, Default)]
pub struct InMemoryUserStore {
    records: Mutex<HashMap<NormalizedUsername, UserRecord>>,
}

impl InMemoryUserStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a record's status (the effect of email verification in S13; the S08 lock goes
    /// through [`UserStore::lock`]).
    /// Returns whether the record exists.
    ///
    /// # Errors
    /// [`BackendError::UserStore`] if the lock is poisoned.
    pub fn set_status(
        &self,
        username: &NormalizedUsername,
        status: Status,
    ) -> Result<bool, BackendError> {
        let mut map = self.records.lock().map_err(|_| BackendError::UserStore)?;
        Ok(map.get_mut(username).map(|r| r.status = status).is_some())
    }
}

impl UserStore for InMemoryUserStore {
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError> {
        let map = self.records.lock().map_err(|_| BackendError::UserStore)?;
        Ok(map.get(username).cloned())
    }

    fn insert_if_absent(&self, record: UserRecord) -> Result<InsertOutcome, BackendError> {
        let mut map = self.records.lock().map_err(|_| BackendError::UserStore)?;
        // One `entry` lookup on both paths (SPEC §10.3).
        match map.entry(record.username.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(record);
                Ok(InsertOutcome::Inserted)
            }
            Entry::Occupied(_) => Ok(InsertOutcome::AlreadyExists),
        }
    }

    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError> {
        let mut map = self.records.lock().map_err(|_| BackendError::UserStore)?;
        // One keyed lookup whether or not the record exists.
        if let Some(r) = map.get_mut(username)
            && r.status == Status::Active
        {
            r.status = Status::Locked;
            r.record_rev = r.record_rev.wrapping_add(1);
            r.updated_at = now;
        }
        Ok(())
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
