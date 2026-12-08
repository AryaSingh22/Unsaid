//! Record decoding (SPEC §7, §16): the stored `UserRecord` of `unsaid-server` (`schnorr-v1`
//! since S07, D-037 (a); `legacy-bcrypt` with its `legacy_hash` since S17;
//! `schnorr-bcrypt-wrap-v1` with its `bcrypt` object since S18; `opaque-v1` with its
//! `opaque_record` since S20a), plus the `KdfParams` and
//! `Timestamp` field decoders on their own.
//!
//! Decoding must never panic; anything accepted must re-encode to JSON that decodes to the same
//! value, and the KDF window and the `NEW_RECORD` encoder must accept any decoded value without
//! panicking.
//!
//! Text oracle (R1 I2): anything accepted must be the *canonical* JSON of its value, i.e.
//! `to_value(decoded)` equals the input parsed as a plain `serde_json::Value`. A decoder that
//! accepts a second shape for one value (`"alg":{"argon2id":null}`, a JSON array of the record's
//! fields, `"status":{"active":null}`, a username or email not in normalized form) fails it.
//! (Whitespace, key order and string escapes are JSON syntax, not value encodings, and `Value`
//! ignores them.)
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use unsaid_core::{KdfParams, KdfWindow, NewRecord, Timestamp};
use unsaid_server::{LegacyHash, RecordMode, UserRecord};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let as_value = serde_json::from_str::<Value>(text).ok();
    if let Ok(record) = serde_json::from_str::<UserRecord>(text) {
        // The real record type is map-only (no array shortcut), so the oracle is unconditional.
        assert_eq!(
            Some(serde_json::to_value(&record).expect("to value")),
            as_value,
            "a record was accepted in a non-canonical shape"
        );
        let json = serde_json::to_string(&record).expect("serializes");
        assert_eq!(
            serde_json::from_str::<UserRecord>(&json).expect("re-decodes"),
            record
        );
        assert_eq!(record.record_version, UserRecord::VERSION);
        // The fields match the mode: exactly one kind of credential (a Schnorr key, a legacy
        // hash, an OPAQUE record), the mode's own; wrap parameters only on a wrap record.
        let kinds = [
            record.schnorr().is_some(),
            record.legacy_hash.is_some(),
            record.opaque_record.is_some(),
        ];
        assert_eq!(
            kinds.iter().filter(|k| **k).count(),
            1,
            "one credential kind"
        );
        let expected = match record.mode {
            RecordMode::SchnorrV1 | RecordMode::SchnorrBcryptWrapV1 => [true, false, false],
            RecordMode::LegacyBcrypt => [false, true, false],
            RecordMode::OpaqueV1 => [false, false, true],
        };
        assert_eq!(kinds, expected, "the credential matches the mode");
        assert_eq!(
            record.bcrypt.is_some(),
            record.mode == RecordMode::SchnorrBcryptWrapV1
        );
        if let Some(h) = &record.legacy_hash {
            assert_eq!(LegacyHash::parse(&h.to_mcf()).as_ref(), Some(h));
        }
        if let Some((salt, kdf, public_key)) = record.schnorr() {
            let _ = KdfWindow::DEFAULT.check(&kdf);
            let bytes = NewRecord {
                salt,
                kdf,
                public_key,
            }
            .to_bytes();
            // SPEC §8.1: 0x01 ‖ salt (16) ‖ u32_le m_kib ‖ u32_le t ‖ u32_le p ‖ public_key (32).
            let mut expected = vec![0x01];
            expected.extend_from_slice(salt.as_bytes());
            expected.extend_from_slice(&kdf.m_kib.to_le_bytes());
            expected.extend_from_slice(&kdf.t.to_le_bytes());
            expected.extend_from_slice(&kdf.p.to_le_bytes());
            expected.extend_from_slice(public_key.as_bytes());
            assert_eq!(bytes.as_slice(), expected.as_slice(), "NEW_RECORD layout");
        }
    }
    // The other record field decoders on the same input.
    if let Ok(kdf) = serde_json::from_str::<KdfParams>(text) {
        assert_eq!(
            Some(serde_json::to_value(kdf).expect("to value")),
            as_value,
            "a kdf object was accepted in a non-canonical shape"
        );
        let json = serde_json::to_string(&kdf).expect("serializes");
        assert_eq!(
            serde_json::from_str::<KdfParams>(&json).expect("re-decodes"),
            kdf
        );
    }
    if let Ok(t) = Timestamp::parse(text) {
        assert_eq!(t.to_string(), text, "timestamp encoding is unique");
    }
});
