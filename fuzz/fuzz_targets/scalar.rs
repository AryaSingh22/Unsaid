//! Scalar decoding (SPEC §8.3, §16): `s` must be accepted iff it is the canonical encoding of a
//! value below ℓ, never reduced; base64url and JSON forms must never panic.
#![no_main]

use curve25519_dalek::scalar::Scalar;
use libfuzzer_sys::fuzz_target;
use unsaid_core::Response;

fuzz_target!(|data: &[u8]| {
    if let Some(bytes) = data.get(..32).and_then(|b| <&[u8; 32]>::try_from(b).ok()) {
        check_raw(bytes);
    }
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(v) = Response::from_base64(s) {
            assert_eq!(v.to_base64(), s, "base64url scalar encoding is unique");
            check_raw(&v.to_bytes());
        }
        if let Ok(v) = serde_json::from_str::<Response>(s) {
            check_raw(&v.to_bytes());
        }
    }
});

fn check_raw(bytes: &[u8; 32]) {
    // Oracle: canonical ⇔ reducing mod ℓ changes nothing.
    let canonical = Scalar::from_bytes_mod_order(*bytes).to_bytes() == *bytes;
    match Response::from_bytes(bytes) {
        Ok(s) => {
            assert!(canonical, "non-canonical scalar accepted");
            assert_eq!(s.to_bytes(), *bytes);
        }
        Err(_) => assert!(!canonical, "canonical scalar rejected"),
    }
}
