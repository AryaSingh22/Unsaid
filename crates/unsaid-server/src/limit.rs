//! Rate limiting and lockout (SPEC §10.4): the per-account backoff schedule, per-IP token
//! buckets, and [`InMemoryRateLimiter`].
//!
//! **Per account** (keyed by normalized username, so unknown usernames are limited exactly like
//! known ones): after [`BACKOFF_AFTER_FAILURES`] consecutive failures a verification may only run
//! [`backoff_secs`] after the previous one (1 s, doubling, capped at [`BACKOFF_CAP_SECS`]). A
//! rejection that brings the count to [`LOCK_AFTER_FAILURES`] or more locks the record. An
//! attempt refused during backoff is not a verification and does not count (D-041). A counter
//! with no counted attempt for [`ACCOUNT_COUNTER_TTL_SECS`] (30 days) starts again from zero, so
//! counters for names nobody tries any more do not pile up (D-048); the lock itself lives on the
//! user record and does not expire.
//!
//! **Per IP**: a token bucket per ([`IpEndpoint`], [`IpKey`]), default 30 per minute
//! ([`IpRateConfig`]). IPv6 clients are keyed by their /64 (D-041).
//!
//! **Per recipient address**: at most [`crate::REGISTRATION_MAILS_PER_WINDOW`] registration
//! mails per hour (D-059), one window entry per normalized email.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;

use unsaid_core::{NormalizedUsername, Timestamp};

use crate::config::ConfigError;
use crate::record::NormalizedEmail;
use crate::store::{Admission, Attempt, BackendError, RateLimiter};
use crate::verify::{REGISTRATION_MAIL_WINDOW_SECS, REGISTRATION_MAILS_PER_WINDOW};

/// Consecutive failures after which backoff starts (SPEC §10.4).
pub const BACKOFF_AFTER_FAILURES: u32 = 5;
/// The first backoff delay, in seconds (SPEC §10.4).
pub const BACKOFF_BASE_SECS: u64 = 1;
/// The largest backoff delay: 15 minutes (SPEC §10.4).
pub const BACKOFF_CAP_SECS: u64 = 15 * 60;
/// Consecutive failures at which the account is locked (SPEC §10.4; NIST allows at most 100).
pub const LOCK_AFTER_FAILURES: u32 = 50;
/// How long an account counter lives after its last counted attempt: 30 days (D-048, amends
/// D-041 (1)). An attempt this long after the last one finds the counter at zero; a store may
/// delete the counter from then on (MongoDB: a TTL index).
pub const ACCOUNT_COUNTER_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// The wait, in seconds, that `failures` consecutive failures impose before the next
/// verification: `0` below [`BACKOFF_AFTER_FAILURES`], then 1 s, 2 s, 4 s, … capped at
/// [`BACKOFF_CAP_SECS`] (reached at 15 failures).
pub const fn backoff_secs(failures: u32) -> u64 {
    if failures < BACKOFF_AFTER_FAILURES {
        return 0;
    }
    let doublings = failures - BACKOFF_AFTER_FAILURES;
    // 2^10 s already exceeds the cap; this also keeps the shift in range.
    if doublings >= 10 {
        return BACKOFF_CAP_SECS;
    }
    let delay = BACKOFF_BASE_SECS << doublings;
    if delay > BACKOFF_CAP_SECS {
        BACKOFF_CAP_SECS
    } else {
        delay
    }
}

/// An endpoint with a per-IP token bucket (SPEC §10.4). Each has its own bucket (D-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IpEndpoint {
    /// `login/start`.
    LoginStart,
    /// `register`.
    Register,
    /// `password/reset/request` (SPEC §9.4, S15).
    ResetRequest,
    /// `legacy/login` (SPEC §9.6, S17): every request costs one bcrypt.
    LegacyLogin,
}

/// The per-IP rate-limit key: the full address for IPv4 (including IPv4-mapped IPv6), and the
/// /64 prefix for IPv6, since one client usually controls a whole /64 (D-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpKey(IpAddr);

impl IpKey {
    /// The key for a client address.
    pub const fn new(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(v4) => Self(IpAddr::V4(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self(IpAddr::V4(v4)),
                None => {
                    let s = v6.segments();
                    Self(IpAddr::V6(Ipv6Addr::new(
                        s[0], s[1], s[2], s[3], 0, 0, 0, 0,
                    )))
                }
            },
        }
    }

    /// The normalized address (an IPv6 key has its low 64 bits zeroed).
    pub const fn addr(&self) -> IpAddr {
        self.0
    }
}

impl From<IpAddr> for IpKey {
    fn from(addr: IpAddr) -> Self {
        Self::new(addr)
    }
}

/// Per-IP token bucket size: `capacity` requests per `period_secs`, refilled continuously
/// (SPEC §10.4, configurable). The default is 30 per 60 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRateConfig {
    capacity: u32,
    period_secs: u32,
}

impl IpRateConfig {
    /// SPEC §10.4's default: 30 per minute.
    pub const DEFAULT: Self = Self {
        capacity: 30,
        period_secs: 60,
    };

    /// `capacity` requests per `period_secs`.
    ///
    /// # Errors
    /// [`ConfigError::InvalidIpRate`] if either is zero.
    pub const fn new(capacity: u32, period_secs: u32) -> Result<Self, ConfigError> {
        if capacity == 0 || period_secs == 0 {
            return Err(ConfigError::InvalidIpRate);
        }
        Ok(Self {
            capacity,
            period_secs,
        })
    }

    /// Requests per period (the bucket size).
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// The period, in seconds.
    pub const fn period_secs(&self) -> u32 {
        self.period_secs
    }
}

impl Default for IpRateConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Per-account state: consecutive failures (in-flight attempts included) and when the last
/// counted attempt began.
#[derive(Debug, Clone, Copy, Default)]
struct AccountState {
    failures: u32,
    last_attempt: u64,
}

impl AccountState {
    /// No counted attempt for [`ACCOUNT_COUNTER_TTL_SECS`] (D-048).
    const fn expired(&self, now: u64) -> bool {
        now >= self.last_attempt.saturating_add(ACCOUNT_COUNTER_TTL_SECS)
    }
}

/// A token bucket. The level is in units of `1 / period_secs` token, so refill is exact integer
/// arithmetic: `capacity` units per second, `period_secs` units per request, at most
/// `capacity · period_secs`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    level: u64,
    updated: u64,
}

/// [`RateLimiter`] in mutex-guarded maps: one entry per normalized username and one bucket per
/// ([`IpEndpoint`], [`IpKey`]). Each operation is one critical section, so it is atomic.
///
/// Account entries do not decay within [`ACCOUNT_COUNTER_TTL_SECS`] of their last counted
/// attempt; after that the next attempt starts from zero, and
/// [`InMemoryRateLimiter::purge_expired_accounts`] can drop them (D-048). Full buckets can be
/// dropped with [`InMemoryRateLimiter::purge_full_buckets`], since a missing bucket is a full
/// one.
#[derive(Debug, Default)]
pub struct InMemoryRateLimiter {
    ip: IpRateConfig,
    accounts: Mutex<HashMap<NormalizedUsername, AccountState>>,
    buckets: Mutex<HashMap<(IpEndpoint, IpKey), Bucket>>,
    mails: Mutex<HashMap<NormalizedEmail, MailWindow>>,
}

/// An address's registration-mail window (D-059).
#[derive(Debug, Clone, Copy)]
struct MailWindow {
    /// Unix seconds; the window is open while `now < start + REGISTRATION_MAIL_WINDOW_SECS`.
    start: u64,
    sent: u32,
}

impl InMemoryRateLimiter {
    /// A limiter with the given per-IP rate.
    pub fn new(ip: IpRateConfig) -> Self {
        Self {
            ip,
            accounts: Mutex::default(),
            buckets: Mutex::default(),
            mails: Mutex::default(),
        }
    }

    /// The per-IP rate.
    pub const fn ip_rate(&self) -> IpRateConfig {
        self.ip
    }

    /// Consecutive failures counted for `username` (attempts in flight included).
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`] if the lock is poisoned.
    pub fn failures(&self, username: &NormalizedUsername) -> Result<u32, BackendError> {
        let map = self
            .accounts
            .lock()
            .map_err(|_| BackendError::RateLimiter)?;
        Ok(map.get(username).map_or(0, |s| s.failures))
    }

    /// Drops every bucket that has refilled completely by `now`. Returns how many were dropped.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`] if the lock is poisoned.
    pub fn purge_full_buckets(&self, now: Timestamp) -> Result<usize, BackendError> {
        let full = self.full_level();
        let rate = u64::from(self.ip.capacity);
        let now = now.unix_seconds();
        let mut map = self.buckets.lock().map_err(|_| BackendError::RateLimiter)?;
        let before = map.len();
        map.retain(|_, b| refilled(b, now, rate, full) < full);
        Ok(before - map.len())
    }

    /// Drops every account counter whose last counted attempt is at least
    /// [`ACCOUNT_COUNTER_TTL_SECS`] before `now` (D-048). Returns how many were dropped.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`] if the lock is poisoned.
    pub fn purge_expired_accounts(&self, now: Timestamp) -> Result<usize, BackendError> {
        let now = now.unix_seconds();
        let mut map = self
            .accounts
            .lock()
            .map_err(|_| BackendError::RateLimiter)?;
        let before = map.len();
        map.retain(|_, s| !s.expired(now));
        Ok(before - map.len())
    }

    /// Drops every registration-mail window that has ended by `now` (D-059). Returns how many
    /// were dropped.
    ///
    /// # Errors
    /// [`BackendError::RateLimiter`] if the lock is poisoned.
    pub fn purge_ended_mail_windows(&self, now: Timestamp) -> Result<usize, BackendError> {
        let now = now.unix_seconds();
        let mut map = self.mails.lock().map_err(|_| BackendError::RateLimiter)?;
        let before = map.len();
        map.retain(|_, w| now < w.start.saturating_add(REGISTRATION_MAIL_WINDOW_SECS));
        Ok(before - map.len())
    }

    const fn full_level(&self) -> u64 {
        // Both factors are u32, so the product fits in u64.
        (self.ip.capacity as u64) * (self.ip.period_secs as u64)
    }
}

/// A bucket's level at `now` (a clock that went backwards refills nothing).
fn refilled(b: &Bucket, now: u64, rate: u64, full: u64) -> u64 {
    let elapsed = now.saturating_sub(b.updated);
    b.level
        .saturating_add(elapsed.saturating_mul(rate))
        .min(full)
}

impl RateLimiter for InMemoryRateLimiter {
    fn begin_attempt(
        &self,
        username: &NormalizedUsername,
        now: Timestamp,
    ) -> Result<Attempt, BackendError> {
        let now = now.unix_seconds();
        let mut map = self
            .accounts
            .lock()
            .map_err(|_| BackendError::RateLimiter)?;
        let state = map.entry(username.clone()).or_default();
        if state.expired(now) {
            // Expired counter (D-048): this attempt starts from zero.
            *state = AccountState::default();
        }
        let until = state
            .last_attempt
            .saturating_add(backoff_secs(state.failures));
        if now < until {
            // Refused without verifying, and not counted (D-041).
            return Ok(Attempt::Limited {
                retry_after_secs: until - now,
            });
        }
        // Counted before verifying: a parallel attempt now sees this one (SPEC §10.4).
        state.failures = state.failures.saturating_add(1);
        state.last_attempt = state.last_attempt.max(now);
        Ok(Attempt::Verify {
            lock_if_rejected: state.failures >= LOCK_AFTER_FAILURES,
        })
    }

    fn record_success(&self, username: &NormalizedUsername) -> Result<(), BackendError> {
        let mut map = self
            .accounts
            .lock()
            .map_err(|_| BackendError::RateLimiter)?;
        map.remove(username);
        Ok(())
    }

    fn record_registration(
        &self,
        username: &NormalizedUsername,
        created: bool,
    ) -> Result<(), BackendError> {
        let mut map = self
            .accounts
            .lock()
            .map_err(|_| BackendError::RateLimiter)?;
        // One lookup on both paths (SPEC §10.3); only a new record clears the counter (M14).
        if let Some(state) = map.get_mut(username)
            && created
        {
            *state = AccountState::default();
        }
        Ok(())
    }

    fn take_registration_mail(
        &self,
        email: &NormalizedEmail,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        let now = now.unix_seconds();
        let mut map = self.mails.lock().map_err(|_| BackendError::RateLimiter)?;
        // One upsert on every path (SPEC §10.3): open a new window if the last one ended.
        let w = map.entry(email.clone()).or_insert(MailWindow {
            start: now,
            sent: 0,
        });
        if now >= w.start.saturating_add(REGISTRATION_MAIL_WINDOW_SECS) {
            *w = MailWindow {
                start: now,
                sent: 0,
            };
        }
        let allowed = w.sent < REGISTRATION_MAILS_PER_WINDOW;
        if allowed {
            w.sent += 1;
        }
        Ok(allowed)
    }

    fn take_ip_token(
        &self,
        endpoint: IpEndpoint,
        ip: IpKey,
        now: Timestamp,
    ) -> Result<Admission, BackendError> {
        let full = self.full_level();
        let rate = u64::from(self.ip.capacity);
        let cost = u64::from(self.ip.period_secs);
        let now = now.unix_seconds();
        let mut map = self.buckets.lock().map_err(|_| BackendError::RateLimiter)?;
        let bucket = map.entry((endpoint, ip)).or_insert(Bucket {
            level: full,
            updated: now,
        });
        bucket.level = refilled(bucket, now, rate, full);
        bucket.updated = bucket.updated.max(now);
        if bucket.level >= cost {
            bucket.level -= cost;
            Ok(Admission::Proceed)
        } else {
            Ok(Admission::Limited {
                retry_after_secs: (cost - bucket.level).div_ceil(rate),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use unsaid_core::normalize_username;

    use super::*;

    fn t(s: u64) -> Timestamp {
        Timestamp::from_unix_seconds(1_800_000_000 + s).unwrap()
    }

    #[test]
    fn backoff_schedule() {
        let expected: [(u32, u64); 14] = [
            (0, 0),
            (4, 0),
            (5, 1),
            (6, 2),
            (7, 4),
            (8, 8),
            (9, 16),
            (10, 32),
            (11, 64),
            (12, 128),
            (13, 256),
            (14, 512),
            (15, 900),
            (16, 900),
        ];
        for (f, secs) in expected {
            assert_eq!(backoff_secs(f), secs, "{f} failures");
        }
        for f in [49, 50, 100, u32::MAX] {
            assert_eq!(backoff_secs(f), BACKOFF_CAP_SECS);
        }
    }

    #[test]
    fn ip_keys() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(IpKey::new(v4).addr(), v4);
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(IpKey::new(mapped), IpKey::new(v4));
        let a: IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(IpKey::new(a), IpKey::new(b));
        assert_ne!(IpKey::new(a), IpKey::new(c));
        assert_eq!(
            IpKey::new(a).addr(),
            "2001:db8:1:2::".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn ip_rate_config() {
        assert_eq!(IpRateConfig::default(), IpRateConfig::new(30, 60).unwrap());
        assert_eq!(IpRateConfig::new(0, 60), Err(ConfigError::InvalidIpRate));
        assert_eq!(IpRateConfig::new(30, 0), Err(ConfigError::InvalidIpRate));
        // The largest config does not overflow.
        let l = InMemoryRateLimiter::new(IpRateConfig::new(u32::MAX, u32::MAX).unwrap());
        let ip = IpKey::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        for s in [0, u64::MAX / 4] {
            let now = Timestamp::from_unix_seconds(s.min(253_402_300_799)).unwrap();
            assert_eq!(
                l.take_ip_token(IpEndpoint::Register, ip, now).unwrap(),
                Admission::Proceed
            );
        }
    }

    #[test]
    fn bucket_refill_is_exact() {
        let l = InMemoryRateLimiter::new(IpRateConfig::new(3, 10).unwrap());
        let ip = IpKey::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let take = |s| l.take_ip_token(IpEndpoint::LoginStart, ip, t(s)).unwrap();
        for _ in 0..3 {
            assert_eq!(take(0), Admission::Proceed);
        }
        // One token per 10/3 s: 4 s after empty there is one, then 3 s short of the next.
        assert_eq!(
            take(0),
            Admission::Limited {
                retry_after_secs: 4
            }
        );
        assert_eq!(
            take(3),
            Admission::Limited {
                retry_after_secs: 1
            }
        );
        assert_eq!(take(4), Admission::Proceed);
        // A clock that goes backwards refills nothing.
        assert!(matches!(take(1), Admission::Limited { .. }));
        // Never above capacity.
        for _ in 0..3 {
            assert_eq!(take(1_000), Admission::Proceed);
        }
        assert!(matches!(take(1_000), Admission::Limited { .. }));
        assert_eq!(l.purge_full_buckets(t(1_000)).unwrap(), 0);
        assert_eq!(l.purge_full_buckets(t(1_010)).unwrap(), 1);
    }

    #[test]
    fn account_counter_expires_30_days_after_the_last_counted_attempt() {
        let l = InMemoryRateLimiter::default();
        let u = normalize_username("alice").unwrap();
        for i in 0..BACKOFF_AFTER_FAILURES {
            assert!(matches!(
                l.begin_attempt(&u, t(u64::from(i))).unwrap(),
                Attempt::Verify { .. }
            ));
        }
        let last = u64::from(BACKOFF_AFTER_FAILURES - 1);
        assert_eq!(l.failures(&u).unwrap(), BACKOFF_AFTER_FAILURES);
        // One second short: kept, and nothing is purged.
        assert_eq!(
            l.purge_expired_accounts(t(last + ACCOUNT_COUNTER_TTL_SECS - 1))
                .unwrap(),
            0
        );
        assert!(matches!(
            l.begin_attempt(&u, t(last + ACCOUNT_COUNTER_TTL_SECS - 1))
                .unwrap(),
            Attempt::Verify { .. }
        ));
        assert_eq!(l.failures(&u).unwrap(), BACKOFF_AFTER_FAILURES + 1);
        // 30 days after that counted attempt: the next attempt starts from zero ...
        let last = last + ACCOUNT_COUNTER_TTL_SECS - 1;
        assert!(matches!(
            l.begin_attempt(&u, t(last + ACCOUNT_COUNTER_TTL_SECS))
                .unwrap(),
            Attempt::Verify {
                lock_if_rejected: false
            }
        ));
        assert_eq!(l.failures(&u).unwrap(), 1);
        // ... and an idle counter is purged once it has expired.
        let last = last + ACCOUNT_COUNTER_TTL_SECS;
        let v = normalize_username("victor").unwrap();
        l.begin_attempt(&v, t(last)).unwrap();
        assert_eq!(
            l.purge_expired_accounts(t(last + ACCOUNT_COUNTER_TTL_SECS))
                .unwrap(),
            2
        );
        assert_eq!(l.failures(&u).unwrap(), 0);
        assert_eq!(l.failures(&v).unwrap(), 0);
    }

    #[test]
    fn account_counter_saturates_and_never_panics() {
        let l = InMemoryRateLimiter::default();
        let u = normalize_username("alice").unwrap();
        l.accounts.lock().unwrap().insert(
            u.clone(),
            AccountState {
                failures: u32::MAX,
                last_attempt: u64::MAX,
            },
        );
        let now = Timestamp::from_unix_seconds(253_402_300_799).unwrap();
        assert!(matches!(
            l.begin_attempt(&u, now).unwrap(),
            Attempt::Limited { .. }
        ));
        l.record_success(&u).unwrap();
        assert_eq!(l.failures(&u).unwrap(), 0);
    }
}
