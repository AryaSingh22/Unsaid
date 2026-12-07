//! Fixed-size base64url values (SPEC §7, §8.4, §8.5, §16; R1 M5): `Salt` (16), `ChallengeId`
//! (16), `Nonce` (32) and the session cookie `SessionToken` (32, 43 characters).
//!
//! Decoding must never panic, and anything accepted must re-encode to exactly the input text
//! (one encoding per value). The serde (JSON string) decoders of the public types must agree with
//! `from_base64`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use unsaid_core::{ChallengeId, Nonce, Salt, SessionToken};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    if let Ok(v) = Salt::from_base64(text) {
        assert_eq!(v.to_base64(), text, "salt encoding is unique");
    }
    if let Ok(v) = ChallengeId::from_base64(text) {
        assert_eq!(v.to_base64(), text, "challenge id encoding is unique");
    }
    if let Ok(v) = Nonce::from_base64(text) {
        assert_eq!(v.to_base64(), text, "nonce encoding is unique");
    }
    if let Ok(v) = SessionToken::from_base64(text) {
        assert_eq!(
            v.to_base64().as_str(),
            text,
            "session token encoding is unique"
        );
        assert_eq!(text.len(), SessionToken::ENCODED_LEN);
    }

    // JSON string form: accepted iff the bare text is, and to the same value.
    if let Ok(v) = serde_json::from_str::<Salt>(text) {
        let inner: String = serde_json::from_str(text).expect("a JSON string");
        assert_eq!(Salt::from_base64(&inner), Ok(v));
    }
    if let Ok(v) = serde_json::from_str::<ChallengeId>(text) {
        let inner: String = serde_json::from_str(text).expect("a JSON string");
        assert_eq!(ChallengeId::from_base64(&inner), Ok(v));
    }
    if let Ok(v) = serde_json::from_str::<Nonce>(text) {
        let inner: String = serde_json::from_str(text).expect("a JSON string");
        assert_eq!(Nonce::from_base64(&inner), Ok(v));
    }
});
