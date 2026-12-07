//! Proof decoding and verification (SPEC §8.3, §16).
//!
//! Layout of the input: `R (32) ‖ s (32) ‖ nonce (32) ‖ challenge-id (16) ‖ selector (1) ‖ username`.
//! The username bytes go through `normalize_username` (D-039); if they are not a valid username,
//! `alice` is used, so the forgery check still runs.
//! A UTF-8 input of the form `<R base64url>.<s base64url>` is tried as well. Decoding must never
//! panic, and a proof the fuzzer builds must never verify (that would be a forgery).
#![no_main]

use curve25519_dalek::scalar::Scalar;
use libfuzzer_sys::fuzz_target;
use unsaid_core::{
    ChallengeId, Commitment, KdfParams, Mode, NewRecord, Nonce, Proof, ProofContext, PublicKey,
    Purpose, Response, Salt, SecretKey, WEB_UNBOUND, normalize_username, verify,
};

fn key() -> PublicKey {
    SecretKey::from_scalar(Scalar::from(0x5EED_u64))
        .expect("non-zero")
        .public_key()
}

fn fixed<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at + N)?.try_into().ok()
}

fuzz_target!(|data: &[u8]| {
    let pk = key();

    // Raw layout.
    if let (Some(r), Some(s)) = (fixed::<32>(data, 0), fixed::<32>(data, 32)) {
        let nonce = fixed::<32>(data, 64).unwrap_or([0; 32]);
        let challenge_id = fixed::<16>(data, 96).unwrap_or([0; 16]);
        let selector = data.get(112).copied().unwrap_or(0);
        let username = data
            .get(113..)
            .and_then(|u| core::str::from_utf8(u).ok())
            .and_then(|u| normalize_username(u).ok())
            .unwrap_or_else(|| normalize_username("alice").expect("valid username"));
        if let (Ok(r), Ok(s)) = (Commitment::from_bytes(&r), Response::from_bytes(&s)) {
            let new = NewRecord {
                salt: Salt::from_bytes(challenge_id),
                kdf: KdfParams::V1,
                public_key: pk,
            };
            let purpose = match selector % 3 {
                0 => Purpose::Login,
                1 => Purpose::ChangePassword(new),
                _ => Purpose::Upgrade(new),
            };
            let mode = if selector & 0x80 == 0 {
                Mode::SchnorrV1
            } else {
                Mode::SchnorrBcryptWrapV1
            };
            if let Ok(ctx) = ProofContext::new(
                purpose,
                b"example.com",
                &username,
                mode,
                WEB_UNBOUND,
                ChallengeId::from_bytes(challenge_id),
                Nonce::from_bytes(nonce),
            ) {
                assert!(
                    verify(&ctx, &pk, &Proof::new(r, s)).is_err(),
                    "forged proof"
                );
            }
        }
    }

    // Wire form.
    if let Ok(text) = core::str::from_utf8(data) {
        if let Some((r, s)) = text.split_once('.') {
            if let (Ok(r), Ok(s)) = (Commitment::from_base64(r), Response::from_base64(s)) {
                let alice = normalize_username("alice").expect("valid username");
                let ctx = ProofContext::new(
                    Purpose::Login,
                    b"example.com",
                    &alice,
                    Mode::SchnorrV1,
                    WEB_UNBOUND,
                    ChallengeId::from_bytes([0; 16]),
                    Nonce::from_bytes([0; 32]),
                )
                .expect("valid context");
                assert!(
                    verify(&ctx, &pk, &Proof::new(r, s)).is_err(),
                    "forged proof"
                );
            }
        }
    }
});
