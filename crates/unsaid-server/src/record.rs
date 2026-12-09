//! The stored user record (SPEC §7).
//!
//! Modes: `schnorr-v1` (S07), `legacy-bcrypt` (S17, SPEC §9.6, D-024, D-054),
//! `schnorr-bcrypt-wrap-v1` (S18, SPEC §9.6 instant wrapping, D-055) and `opaque-v1` (S20a,
//! SPEC §11, D-063).
//!
//! The fields a record carries depend on its mode, and decoding enforces it: a `schnorr-v1`
//! record has `salt`, `kdf` and `public_key` and none of `legacy_hash`, `bcrypt`,
//! `opaque_record`; a `schnorr-bcrypt-wrap-v1` record has the same three plus `bcrypt`; a
//! `legacy-bcrypt` record has `legacy_hash` and none of the others; an `opaque-v1` record has
//! `opaque_record` and none of the others (SPEC §7: "schnorr modes only", "wrap mode only",
//! "opaque mode only").

use core::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use subtle::Choice;
use unsaid_core::encoding::{decode_array, encode};
use unsaid_core::{KdfParams, Mode, NormalizedUsername, PublicKey, Salt, Timestamp};

use crate::legacy::LegacyHash;
use crate::serde_util::{normalized_username, some_only, string_enum};
use crate::wrap::WrapParams;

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

/// An `opaque-v1` record's `opaque_record` (SPEC §7, §11): opaque-ke's serialized
/// `ServerRegistration` for `UnsaidOpaqueV1`, exactly [`OpaqueRecordBytes::LEN`] bytes, base64url
/// in JSON.
///
/// This crate does not depend on opaque-ke (D-063): it checks the length and the canonical
/// encoding only. The OPAQUE layer (`unsaid-opaque`'s `OpaqueRecord::from_bytes`, called by the
/// WASM exports) decodes the group elements strictly when the record is used, and a record that
/// fails there is a server-side error (`500`). The record holds no password-equivalent on its own
/// (offline guessing also needs the server's OPAQUE setup), but it contains the user's masking key,
/// so `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueRecordBytes(Box<[u8; OpaqueRecordBytes::LEN]>);

impl OpaqueRecordBytes {
    /// Length in bytes (opaque-ke 4.0.1 `ServerRegistration<UnsaidOpaqueV1>`, D-062).
    pub const LEN: usize = 192;

    /// Wraps raw bytes (the output of OPAQUE `register_finish`).
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(Box::new(bytes))
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Strict base64url decode of exactly [`Self::LEN`] bytes.
    ///
    /// # Errors
    /// The core decoder's [`unsaid_core::Error`].
    pub fn from_base64(s: &str) -> Result<Self, unsaid_core::Error> {
        decode_array(s).map(Self::from_bytes)
    }

    /// base64url (no padding).
    pub fn to_base64(&self) -> String {
        encode(self.0.as_slice())
    }
}

impl fmt::Debug for OpaqueRecordBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueRecordBytes(<redacted>)")
    }
}

impl Serialize for OpaqueRecordBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for OpaqueRecordBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;

        impl Visitor<'_> for V {
            type Value = OpaqueRecordBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64url string encoding an OPAQUE record")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<OpaqueRecordBytes, E> {
                OpaqueRecordBytes::from_base64(v).map_err(E::custom)
            }
        }

        d.deserialize_str(V)
    }
}

string_enum! {
    /// A record's `mode` (SPEC §3, §7). The modes known so far (module docs).
    pub enum RecordMode {
        /// `"schnorr-v1"` (modes 1 and 2).
        SchnorrV1 = "schnorr-v1",
        /// `"legacy-bcrypt"`: an imported account not yet migrated; it still holds its bcrypt
        /// hash and logs in once through `legacy/login` (SPEC §9.6, D-024).
        LegacyBcrypt = "legacy-bcrypt",
        /// `"schnorr-bcrypt-wrap-v1"`: a legacy account wrapped by `tools/migrate-bcrypt`; its key
        /// is derived from the old bcrypt digest (SPEC §9.6 instant wrapping, D-055).
        SchnorrBcryptWrapV1 = "schnorr-bcrypt-wrap-v1",
        /// `"opaque-v1"`: an OPAQUE account (SPEC §11, Mode 3); it holds `opaque_record` and logs
        /// in through `/opaque/login/*`, never with a Schnorr proof.
        OpaqueV1 = "opaque-v1",
    }
}

impl RecordMode {
    /// The transcript `mode` for proofs against this record (SPEC §8.1), or `None` for a mode
    /// with no Schnorr key (`legacy-bcrypt`, `opaque-v1`: proofs against it are checked against
    /// the dummy key in the `schnorr-v1` transcript and always fail, like an unknown user's).
    pub const fn proof_mode(&self) -> Option<Mode> {
        match self {
            Self::SchnorrV1 => Some(Mode::SchnorrV1),
            Self::SchnorrBcryptWrapV1 => Some(Mode::SchnorrBcryptWrapV1),
            Self::LegacyBcrypt | Self::OpaqueV1 => None,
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

    /// `1` iff locked, as a [`Choice`] for the constant-time unlock bit of `login/finish`
    /// (SPEC §10.2, D-093).
    pub fn is_locked(&self) -> Choice {
        Choice::from(u8::from(*self == Self::Locked))
    }
}

/// A stored user record (SPEC §7) of a mode listed in the module docs.
///
/// JSON is strict: only an object; unknown, missing or duplicate fields, a `record_version`
/// other than 1, a username or email not in normalized form, `null` for an optional field, fields
/// that do not match the mode (module docs), and every core-decoder failure are errors. Anything
/// accepted re-encodes to the same JSON value.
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
    /// Per-record salt (Schnorr modes only).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub salt: Option<Salt>,
    /// The record's KDF parameters (Schnorr modes only).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub kdf: Option<KdfParams>,
    /// `X` (Schnorr modes only).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_key: Option<PublicKey>,
    /// The imported bcrypt hash (`legacy-bcrypt` only); deleted by the upgrade (SPEC §9.6).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_hash: Option<LegacyHash>,
    /// The old hash's public bcrypt parameters and the wrap time (`schnorr-bcrypt-wrap-v1`
    /// only, SPEC §7, OQ-24, D-055).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub bcrypt: Option<WrapParams>,
    /// opaque-ke's `ServerRegistration` (`opaque-v1` only, SPEC §7, §11).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub opaque_record: Option<OpaqueRecordBytes>,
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

impl Serialize for UserRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // The inherent function generated by `remote = "Self"`.
        UserRecord::serialize(self, s)
    }
}

impl<'de> Deserialize<'de> for UserRecord {
    /// Only a JSON object (as `map_only_serde!`), whose fields then match its mode.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct MapOnly;

        impl<'de> Visitor<'de> for MapOnly {
            type Value = UserRecord;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a user record object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<UserRecord, A::Error> {
                let record = UserRecord::deserialize(de::value::MapAccessDeserializer::new(map))?;
                if !record.fields_match_mode() {
                    return Err(de::Error::custom("record fields do not match its mode"));
                }
                Ok(record)
            }
        }

        d.deserialize_map(MapOnly)
    }
}

impl UserRecord {
    /// The only `record_version` in v1.
    pub const VERSION: u32 = 1;

    /// The Schnorr parameters `(salt, kdf, X)`, for a record of a Schnorr mode.
    pub const fn schnorr(&self) -> Option<(Salt, KdfParams, PublicKey)> {
        match (self.salt, self.kdf, self.public_key) {
            (Some(salt), Some(kdf), Some(pk)) => Some((salt, kdf, pk)),
            _ => None,
        }
    }

    /// Whether the optional fields are exactly those of the mode (module docs).
    fn fields_match_mode(&self) -> bool {
        let schnorr = self.salt.is_some() && self.kdf.is_some() && self.public_key.is_some();
        let none = self.salt.is_none() && self.kdf.is_none() && self.public_key.is_none();
        let (hash, wrap) = (self.legacy_hash.is_some(), self.bcrypt.is_some());
        let opaque = self.opaque_record.is_some();
        match self.mode {
            RecordMode::SchnorrV1 => schnorr && !hash && !wrap && !opaque,
            RecordMode::SchnorrBcryptWrapV1 => schnorr && !hash && wrap && !opaque,
            RecordMode::LegacyBcrypt => none && hash && !wrap && !opaque,
            RecordMode::OpaqueV1 => none && !hash && !wrap && opaque,
        }
    }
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
            salt: Some(Salt::from_bytes([1; 16])),
            kdf: Some(kdf_v1()),
            public_key: Some(sk.public_key()),
            legacy_hash: None,
            bcrypt: None,
            opaque_record: None,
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
                m.insert("salt".into(), serde_json::Value::Null);
            }),
            // A schnorr-v1 record with a legacy hash, or a legacy record with a key.
            edit(&|m| {
                m.insert("legacy_hash".into(), LEGACY.into());
            }),
            edit(&|m| {
                m.insert("mode".into(), "legacy-bcrypt".into());
            }),
            edit(&|m| {
                m.insert("mode".into(), "legacy-bcrypt".into());
                m.insert("legacy_hash".into(), LEGACY.into());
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

    const LEGACY: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

    fn legacy_record() -> UserRecord {
        UserRecord {
            mode: RecordMode::LegacyBcrypt,
            salt: None,
            kdf: None,
            public_key: None,
            legacy_hash: LegacyHash::parse(LEGACY),
            ..record()
        }
    }

    #[test]
    fn legacy_record_shape() {
        let r = legacy_record();
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<UserRecord>(&json).unwrap(), r);
        assert!(json.contains(r#""mode":"legacy-bcrypt""#));
        assert!(json.contains(&format!(r#""legacy_hash":"{LEGACY}""#)));
        assert!(!json.contains("salt") && !json.contains("public_key") && !json.contains("kdf"));
        assert_eq!(r.schnorr(), None);
        assert!(record().schnorr().is_some());
        assert!(!format!("{r:?}").contains("EGdr"), "Debug redacts the hash");

        let good: serde_json::Value = serde_json::to_value(&r).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
            let mut v = good.clone();
            f(v.as_object_mut().unwrap());
            serde_json::to_string(&v).unwrap()
        };
        let bad = [
            edit(&|m| {
                m.remove("legacy_hash");
            }),
            edit(&|m| {
                m.insert("legacy_hash".into(), serde_json::Value::Null);
            }),
            edit(&|m| {
                m.insert("legacy_hash".into(), LEGACY.replace("$04$", "$03$").into());
            }),
            edit(&|m| {
                m.insert("legacy_hash".into(), LEGACY.replace("2b", "2x").into());
            }),
            edit(&|m| {
                m.insert("salt".into(), Salt::from_bytes([1; 16]).to_base64().into());
            }),
            edit(&|m| {
                m.insert("mode".into(), "schnorr-v1".into());
            }),
        ];
        for b in &bad {
            assert!(serde_json::from_str::<UserRecord>(b).is_err(), "{b}");
        }
    }

    #[test]
    fn wrap_record_shape() {
        let wrap = WrapParams {
            variant: crate::BcryptVariant::TwoY,
            cost: 10,
            salt: Salt::from_bytes([5; 16]),
            wrapped_at: Timestamp::from_unix_seconds(1_800_000_000).unwrap(),
        };
        let r = UserRecord {
            mode: RecordMode::SchnorrBcryptWrapV1,
            bcrypt: Some(wrap),
            ..record()
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<UserRecord>(&json).unwrap(), r);
        assert!(json.contains(r#""mode":"schnorr-bcrypt-wrap-v1""#));
        assert_eq!(r.mode.proof_mode(), Some(Mode::SchnorrBcryptWrapV1));
        assert!(r.schnorr().is_some());

        let good: serde_json::Value = serde_json::to_value(&r).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
            let mut v = good.clone();
            f(v.as_object_mut().unwrap());
            serde_json::to_string(&v).unwrap()
        };
        let bad = [
            // Wrap without its parameters, or with the old hash still there.
            edit(&|m| {
                m.remove("bcrypt");
            }),
            edit(&|m| {
                m.insert("bcrypt".into(), serde_json::Value::Null);
            }),
            edit(&|m| {
                m.insert("legacy_hash".into(), LEGACY.into());
            }),
            edit(&|m| {
                m.remove("public_key");
            }),
            // Another mode with wrap parameters.
            edit(&|m| {
                m.insert("mode".into(), "schnorr-v1".into());
            }),
            edit(&|m| {
                m.insert("mode".into(), "legacy-bcrypt".into());
                m.remove("salt");
                m.remove("kdf");
                m.remove("public_key");
                m.insert("legacy_hash".into(), LEGACY.into());
            }),
        ];
        for b in &bad {
            assert!(serde_json::from_str::<UserRecord>(b).is_err(), "{b}");
        }
    }

    #[test]
    fn opaque_record_shape() {
        let r = UserRecord {
            mode: RecordMode::OpaqueV1,
            salt: None,
            kdf: None,
            public_key: None,
            opaque_record: Some(OpaqueRecordBytes::from_bytes([3; OpaqueRecordBytes::LEN])),
            ..record()
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<UserRecord>(&json).unwrap(), r);
        assert!(json.contains(r#""mode":"opaque-v1""#));
        assert!(json.contains(r#""opaque_record":"AwMD"#));
        assert!(!json.contains("salt") && !json.contains("public_key") && !json.contains("kdf"));
        assert_eq!(r.mode.proof_mode(), None);
        assert_eq!(r.schnorr(), None);
        assert!(
            !format!("{r:?}").contains("AwMD"),
            "Debug redacts the record"
        );

        let good: serde_json::Value = serde_json::to_value(&r).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
            let mut v = good.clone();
            f(v.as_object_mut().unwrap());
            serde_json::to_string(&v).unwrap()
        };
        let short = encode(&[3u8; OpaqueRecordBytes::LEN - 1]);
        let long = encode(&[3u8; OpaqueRecordBytes::LEN + 1]);
        let bad = [
            edit(&|m| {
                m.remove("opaque_record");
            }),
            edit(&|m| {
                m.insert("opaque_record".into(), serde_json::Value::Null);
            }),
            edit(&|m| {
                m.insert("opaque_record".into(), short.clone().into());
            }),
            edit(&|m| {
                m.insert("opaque_record".into(), long.clone().into());
            }),
            // Padding is not canonical base64url.
            edit(&|m| {
                let s = m["opaque_record"].as_str().unwrap().to_owned();
                m.insert("opaque_record".into(), format!("{s}==").into());
            }),
            // Schnorr fields, a legacy hash or wrap parameters on an OPAQUE record.
            edit(&|m| {
                m.insert("salt".into(), Salt::from_bytes([1; 16]).to_base64().into());
            }),
            edit(&|m| {
                m.insert("legacy_hash".into(), LEGACY.into());
            }),
            // Another mode with an OPAQUE record.
            edit(&|m| {
                m.insert("mode".into(), "legacy-bcrypt".into());
                m.insert("legacy_hash".into(), LEGACY.into());
            }),
        ];
        for b in &bad {
            assert!(serde_json::from_str::<UserRecord>(b).is_err(), "{b}");
        }
        // A schnorr-v1 record that also carries an OPAQUE record.
        let mut both = serde_json::to_value(record()).unwrap();
        both.as_object_mut()
            .unwrap()
            .insert("opaque_record".into(), good["opaque_record"].clone());
        assert!(serde_json::from_value::<UserRecord>(both).is_err());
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
