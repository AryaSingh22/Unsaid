//! The stored user record (SPEC §7).
//!
//! S07 models `schnorr-v1` records only. The other SPEC §7 modes (`schnorr-bcrypt-wrap-v1`,
//! `legacy-bcrypt`, `opaque-v1`) and their fields arrive with S17–S19; until then a stored record
//! of another mode fails to decode instead of being misread.

use core::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use subtle::Choice;
use unsaid_core::encoding::{decode_array, encode};
use unsaid_core::{KdfParams, Mode, NormalizedUsername, PublicKey, Salt, Timestamp};

use crate::serde_util::{map_only_serde, normalized_username, string_enum};

/// A user's stable internal id: 16 random bytes, base64url in JSON (SPEC §7).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserId([u8; 16]);

impl UserId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wraps raw bytes (fresh output of the system RNG).
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Strict base64url decode of exactly 16 bytes.
    ///
    /// # Errors
    /// The core decoder's [`unsaid_core::Error`].
    pub fn from_base64(s: &str) -> Result<Self, unsaid_core::Error> {
        decode_array(s).map(Self)
    }

    /// base64url (no padding).
    pub fn to_base64(&self) -> String {
        encode(&self.0)
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserId({})", self.to_base64())
    }
}

impl Serialize for UserId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;

        impl Visitor<'_> for V {
            type Value = UserId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64url string encoding 16 bytes")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<UserId, E> {
                UserId::from_base64(v).map_err(E::custom)
            }
        }

        d.deserialize_str(V)
    }
}

/// A normalized email address (SPEC §7: "trimmed, lowercased").
///
/// **Rule (D-040, final in D-050):** trim Unicode whitespace, lowercase with Unicode case
/// mapping, then require 1–254 bytes, exactly one `@` with a non-empty part on each side, and no
/// whitespace or control characters. Input over 1016 bytes (4 × 254) is refused before any work.
/// Deliberately no further syntax or deliverability checks: the verification mail is the check.
/// Clients run the same rule through `unsaid-wasm`'s `normalizeEmail` (R2 M7).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NormalizedEmail(String);

impl NormalizedEmail {
    /// Longest accepted address in bytes (RFC 5321 path limit minus the angle brackets).
    pub const MAX_LEN: usize = 254;

    /// Normalizes and checks an email address.
    ///
    /// # Errors
    /// `None` if the address fails the rule above. (No reason: the caller answers `400`.)
    pub fn parse(input: &str) -> Option<Self> {
        if input.len() > 4 * Self::MAX_LEN {
            return None;
        }
        let email = input.trim().to_lowercase();
        if email.is_empty() || email.len() > Self::MAX_LEN {
            return None;
        }
        if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        let (local, domain) = email.split_once('@')?;
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return None;
        }
        Some(Self(email))
    }

    /// The normalized address.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for NormalizedEmail {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for NormalizedEmail {
    /// Accepts only an address already in normalized form (one stored encoding per value).
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;

        impl Visitor<'_> for V {
            type Value = NormalizedEmail;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a normalized email address")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<NormalizedEmail, E> {
                match NormalizedEmail::parse(v) {
                    Some(e) if e.0 == v => Ok(e),
                    _ => Err(E::custom("email is not in normalized form")),
                }
            }
        }

        d.deserialize_str(V)
    }
}

string_enum! {
    /// A record's `mode` (SPEC §3, §7). S07 knows `schnorr-v1` only (module docs).
    pub enum RecordMode {
        /// `"schnorr-v1"` (modes 1 and 2).
        SchnorrV1 = "schnorr-v1",
    }
}

impl RecordMode {
    /// The transcript `mode` for proofs against this record (SPEC §8.1).
    pub const fn proof_mode(&self) -> Mode {
        match self {
            Self::SchnorrV1 => Mode::SchnorrV1,
        }
    }
}

string_enum! {
    /// A record's `status` (SPEC §7, §10.2 OQ-16).
    pub enum Status {
        /// Can log in.
        Active = "active",
        /// Registered, email not yet verified (SPEC §9.1). `login/finish` always fails.
        PendingVerification = "pending_verification",
        /// Locked after too many failures (SPEC §10.4). `login/finish` always fails.
        Locked = "locked",
    }
}

impl Status {
    /// `1` iff active, as a [`Choice`] for the constant-time `equation_ok & is_real_record`
    /// (SPEC §8.3, §10.2).
    pub fn is_active(&self) -> Choice {
        Choice::from(u8::from(*self == Self::Active))
    }
}

/// A stored `schnorr-v1` user record (SPEC §7).
///
/// JSON is strict: only an object; unknown, missing or duplicate fields, a `record_version`
/// other than 1, a username or email not in normalized form, and every core-decoder failure are
/// errors. Anything accepted re-encodes to the same JSON value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct UserRecord {
    /// Always [`UserRecord::VERSION`].
    #[serde(deserialize_with = "record_version")]
    pub record_version: u32,
    /// The record mode.
    pub mode: RecordMode,
    /// `username_norm` (SPEC §7.1, D-039).
    #[serde(with = "normalized_username")]
    pub username: NormalizedUsername,
    /// Stable internal id.
    pub user_id: UserId,
    /// Per-record salt.
    pub salt: Salt,
    /// The record's KDF parameters.
    pub kdf: KdfParams,
    /// `X`.
    pub public_key: PublicKey,
    /// Normalized email (verification, reset, unlock; D-025).
    pub email: NormalizedEmail,
    /// Account status.
    pub status: Status,
    /// +1 on every swap; the compare-and-swap key (M5).
    pub record_rev: u64,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last update time.
    pub updated_at: Timestamp,
}

map_only_serde!(UserRecord, "a user record object");

impl UserRecord {
    /// The only `record_version` in v1.
    pub const VERSION: u32 = 1;
}

fn record_version<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let v = u32::deserialize(d)?;
    if v != UserRecord::VERSION {
        return Err(de::Error::custom("unsupported record_version"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use unsaid_core::{SecretKey, kdf_v1, normalize_username};

    fn record() -> UserRecord {
        let sk = SecretKey::from_scalar(curve25519_dalek::Scalar::from(7u64)).unwrap();
        UserRecord {
            record_version: 1,
            mode: RecordMode::SchnorrV1,
            username: normalize_username("alice").unwrap(),
            user_id: UserId::from_bytes([9; 16]),
            salt: Salt::from_bytes([1; 16]),
            kdf: kdf_v1(),
            public_key: sk.public_key(),
            email: NormalizedEmail::parse("alice@example.com").unwrap(),
            status: Status::Active,
            record_rev: 0,
            created_at: Timestamp::from_unix_seconds(1_800_000_000).unwrap(),
            updated_at: Timestamp::from_unix_seconds(1_800_000_000).unwrap(),
        }
    }

    #[test]
    fn json_round_trip() {
        let r = record();
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<UserRecord>(&json).unwrap(), r);
        assert!(json.starts_with(r#"{"record_version":1,"mode":"schnorr-v1","username":"alice""#));
    }

    #[test]
    fn json_rejects_second_encodings_and_bad_values() {
        let good: serde_json::Value = serde_json::to_value(record()).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
            let mut v = good.clone();
            f(v.as_object_mut().unwrap());
            serde_json::to_string(&v).unwrap()
        };
        let bad = [
            edit(&|m| {
                m.insert("record_version".into(), 2.into());
            }),
            edit(&|m| {
                m.insert("mode".into(), "opaque-v1".into());
            }),
            edit(&|m| {
                m.insert("mode".into(), serde_json::json!({"schnorr-v1": null}));
            }),
            edit(&|m| {
                m.insert("status".into(), serde_json::json!({"active": null}));
            }),
            edit(&|m| {
                m.insert("username".into(), "Alice".into());
            }),
            edit(&|m| {
                m.insert("email".into(), "Alice@example.com".into());
            }),
            edit(&|m| {
                m.insert("email".into(), " alice@example.com".into());
            }),
            edit(&|m| {
                m.insert("extra".into(), 0.into());
            }),
            edit(&|m| {
                m.remove("salt");
            }),
            edit(&|m| {
                m.insert("record_rev".into(), (-1).into());
            }),
            edit(&|m| {
                m.insert("user_id".into(), "AAAA".into());
            }),
        ];
        for b in &bad {
            assert!(serde_json::from_str::<UserRecord>(b).is_err(), "{b}");
        }
        // A JSON array of the fields (serde's derived second shape) is refused.
        let as_array: Vec<serde_json::Value> =
            good.as_object().unwrap().values().cloned().collect();
        assert!(serde_json::from_value::<UserRecord>(serde_json::Value::Array(as_array)).is_err());
        // Duplicate fields.
        let json = serde_json::to_string(&record()).unwrap();
        let dup = json.replacen("\"record_rev\":0", "\"record_rev\":0,\"record_rev\":1", 1);
        assert!(serde_json::from_str::<UserRecord>(&dup).is_err());
    }

    #[test]
    fn email_rule() {
        let ok = |s: &str| NormalizedEmail::parse(s).map(|e| e.0);
        assert_eq!(
            ok("  Alice@Example.COM \n").as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            ok("ÉLODIE@exemple.fr").as_deref(),
            Some("élodie@exemple.fr")
        );
        for bad in [
            "",
            "   ",
            "alice",
            "@example.com",
            "alice@",
            "a@b@c",
            "a b@c",
            "a\u{0}@b",
        ] {
            assert_eq!(ok(bad), None, "{bad:?}");
        }
        let long_local = "a".repeat(251);
        assert_eq!(ok(&format!("{long_local}@b.c")), None, "255 bytes");
        assert!(
            ok(&format!("{}@b.c", "a".repeat(250))).is_some(),
            "254 bytes"
        );
        assert_eq!(ok(&"a".repeat(2000)), None);
    }

    #[test]
    fn status_choice() {
        assert!(bool::from(Status::Active.is_active()));
        assert!(!bool::from(Status::PendingVerification.is_active()));
        assert!(!bool::from(Status::Locked.is_active()));
    }
}
