//! Instant bcrypt wrapping (SPEC §9.6 "instant wrapping", D-055): the `schnorr-bcrypt-wrap-v1`
//! record, what `login/start` tells the client about it, and the conversion that
//! `tools/migrate-bcrypt` applies to every `legacy-bcrypt` record.
//!
//! A wrapped record's key is derived from the raw 23-byte bcrypt digest `h` of the old hash
//! instead of from the password ([`unsaid_core::derive_wrapped_keypair`]), so the hash can be
//! deleted at once, without waiting for each user to log in. At login the client recomputes
//! `h = bcrypt(password as typed, cost, bcrypt salt)` and proves as usual (mode
//! `schnorr-bcrypt-wrap-v1` in the transcript, SPEC §8.1); the record is then always due for an
//! upgrade (its mode is not `schnorr-v1`, SPEC §9.5), which moves it to `schnorr-v1`.
//!
//! **Caveat (I8, SPEC §2.4).** After wrapping, `h` is the login secret: any surviving copy of the
//! old hash (backups, replicas, an earlier breach) logs in without cracking. So the tool refuses
//! to run without `--i-have-no-old-hash-copies`, and a wrapped record that has not been upgraded
//! within [`crate::ServerConfig::wrap_max_age_secs`] (default [`DEFAULT_WRAP_MAX_AGE_SECS`],
//! 180 days) no longer logs in: its owner must reset (SPEC §9.4). The age is counted from
//! [`WrapParams::wrapped_at`], set by the tool.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer};
use unsaid_core::{
    BCRYPT_MAX_COST, BCRYPT_MIN_COST, BcryptDigest, KdfParams, KdfWindow, Salt, Timestamp,
    derive_wrapped_keypair,
};
use zeroize::Zeroize;

use crate::legacy::BcryptVariant;
use crate::record::{RecordMode, UserRecord};
use crate::serde_util::map_only_serde;

/// How long a wrapped record may go without the upgrade to `schnorr-v1` before it stops logging
/// in (SPEC §9.6: "default 180 days").
pub const DEFAULT_WRAP_MAX_AGE_SECS: u64 = 180 * 24 * 60 * 60;

/// A bcrypt cost in `4..=16` (SPEC §6 wrap mode); anything else fails to decode.
fn bcrypt_cost<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let cost = u32::deserialize(d)?;
    if !(BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost) {
        return Err(serde::de::Error::custom("bcrypt cost outside 4..=16"));
    }
    Ok(cost)
}

/// The record's `bcrypt` object (SPEC §7, OQ-24), present exactly on `schnorr-bcrypt-wrap-v1`
/// records: `{"variant","cost","salt","wrapped_at"}`. Public values (the old hash's prefix,
/// cost and salt, and when it was wrapped); the digest itself is never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct WrapParams {
    /// The old hash's modular-crypt prefix.
    pub variant: BcryptVariant,
    /// The old hash's cost, `4..=16`.
    #[serde(deserialize_with = "bcrypt_cost")]
    pub cost: u32,
    /// The old hash's 16 raw salt bytes (base64url).
    pub salt: Salt,
    /// When the tool wrapped the record: the start of its upgrade period (D-055).
    pub wrapped_at: Timestamp,
}

map_only_serde!(WrapParams, "a bcrypt wrap parameter object");

impl WrapParams {
    /// Whether the upgrade period is over at `now` (`now ≥ wrapped_at + max_age_secs`): the
    /// record then fails every proof, like an inactive one, until a reset replaces it.
    pub const fn expired(&self, max_age_secs: u64, now: Timestamp) -> bool {
        now.unix_seconds() >= self.wrapped_at.unix_seconds().saturating_add(max_age_secs)
    }

    /// What `login/start` sends about these parameters.
    pub const fn start(&self) -> BcryptStart {
        BcryptStart {
            cost: self.cost,
            salt: self.salt,
        }
    }
}

/// The `bcrypt` field of a `login/start` answer for a wrapped record (SPEC §8.4, OQ-15):
/// `{"cost","salt"}`, what the client needs to recompute `h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct BcryptStart {
    /// bcrypt cost, `4..=16`.
    #[serde(deserialize_with = "bcrypt_cost")]
    pub cost: u32,
    /// The 16 raw bcrypt salt bytes (base64url).
    pub salt: Salt,
}

map_only_serde!(BcryptStart, "a bcrypt start parameter object");

/// Why [`wrap_legacy_record`] refused. Data-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WrapError {
    /// The record is not a `legacy-bcrypt` record with a hash (already wrapped, or not legacy).
    #[error("record is not legacy-bcrypt")]
    NotLegacy,
    /// `kdf` is outside the window, or Argon2id failed.
    #[error("key derivation failed: {0}")]
    Kdf(unsaid_core::Error),
    /// The system RNG failed.
    #[error("random number generator failed")]
    Rng,
}

/// The wrapped form of a `legacy-bcrypt` `record` (SPEC §9.6 instant wrapping):
///
/// ```text
/// salt = random 16 bytes
/// x = wide_reduce(Argon2id(h_bytes, salt_in(realm, username, salt), kdf)) ; X = x·G
/// mode = schnorr-bcrypt-wrap-v1, bcrypt {variant, cost, salt, wrapped_at = now}, salt, kdf, X
/// legacy_hash deleted; record_rev + 1; updated_at = now
/// ```
///
/// `h_bytes` is the raw 23-byte digest of the stored hash (not its 60-character string), so the
/// `$2a$`/`$2b$`/`$2y$` prefix cannot cause a mismatch. `kdf` must be inside `window` (SPEC §6;
/// the tool uses `kdf_v1`). Every other field (username, id, email, status, `created_at`) is
/// kept. The secret key is wiped before this returns; `h` lives only in a [`BcryptDigest`].
///
/// # Errors
/// [`WrapError::NotLegacy`], [`WrapError::Kdf`], [`WrapError::Rng`].
pub fn wrap_legacy_record(
    realm: &[u8],
    record: &UserRecord,
    kdf: &KdfParams,
    window: &KdfWindow,
    now: Timestamp,
) -> Result<UserRecord, WrapError> {
    let mut salt = [0u8; Salt::LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| WrapError::Rng)?;
    let out = wrap_with_salt(realm, record, Salt::from_bytes(salt), kdf, window, now);
    salt.zeroize();
    out
}

/// [`wrap_legacy_record`] with a given salt (tests).
fn wrap_with_salt(
    realm: &[u8],
    record: &UserRecord,
    salt: Salt,
    kdf: &KdfParams,
    window: &KdfWindow,
    now: Timestamp,
) -> Result<UserRecord, WrapError> {
    let hash = match (&record.mode, &record.legacy_hash) {
        (RecordMode::LegacyBcrypt, Some(h)) => h,
        _ => return Err(WrapError::NotLegacy),
    };
    let h = BcryptDigest::from_bytes(*hash.digest());
    let (_secret, public_key) =
        derive_wrapped_keypair(&h, realm, &record.username, &salt, kdf, window)
            .map_err(WrapError::Kdf)?;
    Ok(UserRecord {
        mode: RecordMode::SchnorrBcryptWrapV1,
        salt: Some(salt),
        kdf: Some(*kdf),
        public_key: Some(public_key),
        legacy_hash: None,
        bcrypt: Some(WrapParams {
            variant: hash.variant(),
            cost: hash.cost(),
            salt: Salt::from_bytes(*hash.salt()),
            wrapped_at: now,
        }),
        record_rev: record.record_rev.wrapping_add(1),
        updated_at: now,
        ..record.clone()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy::LegacyHash;
    use crate::record::{NormalizedEmail, Status, UserId};
    use unsaid_core::{bcrypt_digest, kdf_v1, normalize_username};

    /// OpenBSD / bcrypt-crate vector: "correctbatteryhorsestapler" at cost 4.
    const VECTOR: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
    const REALM: &[u8] = b"example.com";

    fn legacy() -> UserRecord {
        let t = Timestamp::from_unix_seconds(1_800_000_000).unwrap();
        UserRecord {
            record_version: 1,
            mode: RecordMode::LegacyBcrypt,
            username: normalize_username("carol").unwrap(),
            user_id: UserId::from_bytes([3; 16]),
            salt: None,
            kdf: None,
            public_key: None,
            legacy_hash: LegacyHash::parse(VECTOR),
            bcrypt: None,
            opaque_record: None,
            email: NormalizedEmail::parse("carol@example.com").unwrap(),
            status: Status::Active,
            record_rev: 4,
            created_at: t,
            updated_at: t,
        }
    }

    #[test]
    fn wraps_with_the_digest_and_deletes_the_hash() {
        let now = Timestamp::from_unix_seconds(1_900_000_000).unwrap();
        let salt = Salt::from_bytes([9; 16]);
        let w =
            wrap_with_salt(REALM, &legacy(), salt, &kdf_v1(), &KdfWindow::DEFAULT, now).unwrap();
        assert_eq!(w.mode, RecordMode::SchnorrBcryptWrapV1);
        assert_eq!(w.legacy_hash, None);
        assert_eq!((w.salt, w.kdf), (Some(salt), Some(kdf_v1())));
        assert_eq!((w.record_rev, w.updated_at), (5, now));
        assert_eq!(w.created_at, legacy().created_at);
        let params = w.bcrypt.unwrap();
        assert_eq!(params.variant, BcryptVariant::TwoB);
        assert_eq!(params.cost, 4);
        assert_eq!(params.wrapped_at, now);
        // The key the client derives from the password as typed is the stored one.
        let h = bcrypt_digest(b"correctbatteryhorsestapler", 4, params.salt.as_bytes()).unwrap();
        let (_, pk) = derive_wrapped_keypair(
            &h,
            REALM,
            &w.username,
            &salt,
            &kdf_v1(),
            &KdfWindow::DEFAULT,
        )
        .unwrap();
        assert_eq!(w.public_key, Some(pk));
        // The stored JSON has no trace of the hash's digest.
        let json = serde_json::to_string(&w).unwrap();
        assert!(!json.contains("Muh7DAHskb6QbtCvdxcie"), "{json}");
        assert!(json.contains(r#""bcrypt":{"variant":"2b","cost":4,"salt":"#));
        assert_eq!(serde_json::from_str::<UserRecord>(&json).unwrap(), w);
    }

    #[test]
    fn refuses_what_is_not_legacy() {
        let now = Timestamp::from_unix_seconds(1_900_000_000).unwrap();
        let w = wrap_legacy_record(REALM, &legacy(), &kdf_v1(), &KdfWindow::DEFAULT, now).unwrap();
        assert_eq!(
            wrap_legacy_record(REALM, &w, &kdf_v1(), &KdfWindow::DEFAULT, now).unwrap_err(),
            WrapError::NotLegacy
        );
        let mut low = kdf_v1();
        low.t = 1;
        assert!(matches!(
            wrap_legacy_record(REALM, &legacy(), &low, &KdfWindow::DEFAULT, now),
            Err(WrapError::Kdf(unsaid_core::Error::KdfParamsOutOfWindow))
        ));
        // Two runs draw two salts.
        let w2 = wrap_legacy_record(REALM, &legacy(), &kdf_v1(), &KdfWindow::DEFAULT, now).unwrap();
        assert_ne!(w.salt, w2.salt);
    }

    #[test]
    fn expiry_and_strict_json() {
        let p = WrapParams {
            variant: BcryptVariant::TwoA,
            cost: 12,
            salt: Salt::from_bytes([1; 16]),
            wrapped_at: Timestamp::from_unix_seconds(1_000).unwrap(),
        };
        let at = |s| Timestamp::from_unix_seconds(s).unwrap();
        assert!(!p.expired(100, at(1_099)));
        assert!(p.expired(100, at(1_100)));
        assert!(!p.expired(u64::MAX, at(u64::from(u32::MAX))));
        let json = serde_json::to_value(p).unwrap();
        assert_eq!(
            serde_json::from_value::<WrapParams>(json.clone()).unwrap(),
            p
        );
        for (k, v) in [
            ("cost", serde_json::json!(3)),
            ("cost", serde_json::json!(17)),
            ("variant", serde_json::json!("2x")),
            ("salt", serde_json::json!("AAAA")),
            ("extra", serde_json::json!(1)),
        ] {
            let mut bad = json.clone();
            bad.as_object_mut().unwrap().insert(k.into(), v);
            assert!(serde_json::from_value::<WrapParams>(bad).is_err(), "{k}");
        }
        let start = serde_json::to_string(&p.start()).unwrap();
        assert_eq!(start, r#"{"cost":12,"salt":"AQEBAQEBAQEBAQEBAQEBAQ"}"#);
        assert!(
            serde_json::from_str::<BcryptStart>(r#"{"cost":2,"salt":"AQEBAQEBAQEBAQEBAQEBAQ"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<BcryptStart>("[12,\"AQEBAQEBAQEBAQEBAQEBAQ\"]").is_err());
    }
}
