//! Record decoding (SPEC §7, §16): the `{salt, kdf, public_key}` object that a stored record and a
//! change/upgrade `new` payload share, decoded with the strict core types.
//!
//! The stored-record type itself (with its id, username, timestamps and version) arrives with the
//! server in S07, which must extend this target (D-037). Decoding must never panic; anything
//! accepted must re-encode to an object that decodes to the same value, and the KDF window and the
//! `NEW_RECORD` encoder must accept any decoded value without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde::{Deserialize, Serialize};
use unsaid_core::{KdfParams, KdfWindow, NewRecord, PublicKey, Salt, Timestamp};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    salt: Salt,
    kdf: KdfParams,
    public_key: PublicKey,
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(record) = serde_json::from_str::<Record>(text) {
        let json = serde_json::to_string(&record).expect("serializes");
        assert_eq!(
            serde_json::from_str::<Record>(&json).expect("re-decodes"),
            record
        );
        let _ = KdfWindow::DEFAULT.check(&record.kdf);
        let bytes = NewRecord {
            salt: record.salt,
            kdf: record.kdf,
            public_key: record.public_key,
        }
        .to_bytes();
        // SPEC §8.1: 0x01 ‖ salt (16) ‖ u32_le m_kib ‖ u32_le t ‖ u32_le p ‖ public_key (32).
        let mut expected = vec![0x01];
        expected.extend_from_slice(record.salt.as_bytes());
        expected.extend_from_slice(&record.kdf.m_kib.to_le_bytes());
        expected.extend_from_slice(&record.kdf.t.to_le_bytes());
        expected.extend_from_slice(&record.kdf.p.to_le_bytes());
        expected.extend_from_slice(record.public_key.as_bytes());
        assert_eq!(bytes.as_slice(), expected.as_slice(), "NEW_RECORD layout");
    }
    // The other record field decoders on the same input.
    if let Ok(kdf) = serde_json::from_str::<KdfParams>(text) {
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
