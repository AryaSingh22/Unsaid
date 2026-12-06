//! Point decoding (SPEC §8.3, §16): raw 32 bytes, base64url and JSON strings must never panic,
//! and anything accepted must be canonical and not the identity.
#![no_main]

use libfuzzer_sys::fuzz_target;
use unsaid_core::{Commitment, PublicKey};

fuzz_target!(|data: &[u8]| {
    if let Some(bytes) = data.get(..32).and_then(|b| <&[u8; 32]>::try_from(b).ok()) {
        check_raw(bytes);
    }
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(pk) = PublicKey::from_base64(s) {
            assert_eq!(pk.to_base64(), s, "base64url point encoding is unique");
            check_raw(pk.as_bytes());
        }
        if let Ok(r) = Commitment::from_base64(s) {
            assert_eq!(r.to_base64(), s, "base64url point encoding is unique");
        }
        if let Ok(pk) = serde_json::from_str::<PublicKey>(s) {
            check_raw(pk.as_bytes());
        }
        let _ = serde_json::from_str::<Commitment>(s);
    }
});

fn check_raw(bytes: &[u8; 32]) {
    match PublicKey::from_bytes(bytes) {
        Ok(pk) => {
            assert_eq!(pk.as_bytes(), bytes);
            assert_eq!(pk.as_point().compress().as_bytes(), bytes, "canonical");
            assert_ne!(bytes, &[0u8; 32], "identity rejected");
            assert_eq!(PublicKey::from_point(*pk.as_point()), Ok(pk));
            let r = Commitment::from_bytes(bytes).expect("same rules as PublicKey");
            assert_eq!(r.as_bytes(), bytes);
        }
        Err(_) => assert!(Commitment::from_bytes(bytes).is_err()),
    }
}
