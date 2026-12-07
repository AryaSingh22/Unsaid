//! Property tests (SPEC §16, card S06): prove/verify round-trips, and decoders that never panic
//! and never accept a non-canonical encoding.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use proptest::prelude::*;
use unsaid_core::encoding::{decode, decode_array, encode};
use unsaid_core::{
    ChallengeId, Commitment, KdfParams, KdfWindow, Mode, NewRecord, Nonce, NormalizedUsername,
    Proof, ProofContext, PublicKey, Purpose, Response, Salt, SecretKey, SessionToken, Timestamp,
    normalize_password, normalize_username, prove, verify,
};

// ---- strategies ----

/// A non-zero secret key from 64 random bytes (wide reduction, like the KDF).
fn secret_key() -> impl Strategy<Value = SecretKey> {
    prop::array::uniform32(any::<u8>())
        .prop_flat_map(|lo| prop::array::uniform32(any::<u8>()).prop_map(move |hi| (lo, hi)))
        .prop_filter_map("x = 0", |(lo, hi)| {
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(&lo);
            wide[32..].copy_from_slice(&hi);
            SecretKey::from_scalar(Scalar::from_bytes_mod_order_wide(&wide)).ok()
        })
}

fn public_key() -> impl Strategy<Value = PublicKey> {
    secret_key().prop_map(|sk| sk.public_key())
}

fn kdf_params() -> impl Strategy<Value = KdfParams> {
    (any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(m_kib, t, p)| KdfParams {
        m_kib,
        t,
        p,
        ..KdfParams::V1
    })
}

fn new_record() -> impl Strategy<Value = NewRecord> {
    (any::<[u8; 16]>(), kdf_params(), public_key()).prop_map(|(salt, kdf, pk)| NewRecord {
        salt: Salt::from_bytes(salt),
        kdf,
        public_key: pk,
    })
}

fn purpose() -> impl Strategy<Value = Purpose> {
    prop_oneof![
        Just(Purpose::Login),
        new_record().prop_map(Purpose::ChangePassword),
        new_record().prop_map(Purpose::Upgrade),
    ]
}

fn mode() -> impl Strategy<Value = Mode> {
    prop_oneof![Just(Mode::SchnorrV1), Just(Mode::SchnorrBcryptWrapV1)]
}

/// A normalized username (D-039): identifier characters from several scripts, mixed case,
/// up to 128 characters (≤ 256 bytes after normalization), kept only if it normalizes.
fn username() -> impl Strategy<Value = NormalizedUsername> {
    prop::string::string_regex("[A-Za-z0-9._àÉîõüßΩωЖж-]{1,128}")
        .unwrap()
        .prop_filter_map("normalizes", |s| normalize_username(&s).ok())
}

/// The fields of a context: realm, username, client binding; the byte fields non-empty.
fn ctx_bytes() -> impl Strategy<Value = (Vec<u8>, NormalizedUsername, Vec<u8>)> {
    (
        prop::collection::vec(any::<u8>(), 1..64),
        username(),
        prop::collection::vec(any::<u8>(), 1..64),
    )
}

#[derive(Debug, Clone)]
struct Statement {
    purpose: Purpose,
    realm: Vec<u8>,
    username: NormalizedUsername,
    mode: Mode,
    binding: Vec<u8>,
    challenge_id: [u8; 16],
    nonce: [u8; 32],
}

impl Statement {
    fn ctx(&self) -> ProofContext<'_> {
        ProofContext::new(
            self.purpose,
            &self.realm,
            &self.username,
            self.mode,
            &self.binding,
            ChallengeId::from_bytes(self.challenge_id),
            Nonce::from_bytes(self.nonce),
        )
        .unwrap()
    }
}

fn statement() -> impl Strategy<Value = Statement> {
    (
        purpose(),
        ctx_bytes(),
        mode(),
        any::<[u8; 16]>(),
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(purpose, (realm, username, binding), mode, challenge_id, nonce)| Statement {
                purpose,
                realm,
                username,
                mode,
                binding,
                challenge_id,
                nonce,
            },
        )
}

/// Strings made of base64url characters plus a few look-alikes, so the decoders see many
/// right-length, almost-valid inputs and not only junk.
fn base64ish(max: usize) -> impl Strategy<Value = String> {
    prop::string::string_regex(&format!("[A-Za-z0-9_\\-+/=. ]{{0,{max}}}")).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // ---- prove / verify ----

    #[test]
    fn prove_verify_round_trip(sk in secret_key(), st in statement()) {
        let pk = sk.public_key();
        let ctx = st.ctx();
        let proof = prove(&ctx, &sk, &pk);
        prop_assert_eq!(verify(&ctx, &pk, &proof), Ok(()));

        // Survives the wire encoding.
        let r = Commitment::from_base64(&proof.commitment().to_base64()).unwrap();
        let s = Response::from_base64(&proof.response().to_base64()).unwrap();
        prop_assert_eq!(verify(&ctx, &pk, &Proof::new(r, s)), Ok(()));
    }

    #[test]
    fn proof_fails_for_another_key(sk in secret_key(), other in public_key(), st in statement()) {
        let pk = sk.public_key();
        prop_assume!(other != pk);
        let ctx = st.ctx();
        let proof = prove(&ctx, &sk, &pk);
        prop_assert!(verify(&ctx, &other, &proof).is_err());
    }

    #[test]
    fn proof_fails_for_another_statement(sk in secret_key(), a in statement(), b in statement()) {
        let pk = sk.public_key();
        prop_assume!(
            a.purpose != b.purpose || a.realm != b.realm || a.username != b.username
                || a.mode != b.mode || a.binding != b.binding
                || a.challenge_id != b.challenge_id || a.nonce != b.nonce
        );
        let proof = prove(&a.ctx(), &sk, &pk);
        prop_assert!(verify(&b.ctx(), &pk, &proof).is_err());
    }

    #[test]
    fn random_proofs_do_not_verify(
        sk in secret_key(), st in statement(), r in public_key(), s in any::<[u8; 32]>()
    ) {
        let pk = sk.public_key();
        let r = Commitment::from_bytes(r.as_bytes()).unwrap();
        let s = Response::from_scalar(Scalar::from_bytes_mod_order(s));
        prop_assert!(verify(&st.ctx(), &pk, &Proof::new(r, s)).is_err());
    }

    // ---- point decoding ----

    #[test]
    fn random_bytes_decode_only_to_canonical_points(bytes in any::<[u8; 32]>()) {
        let pk = PublicKey::from_bytes(&bytes);
        let r = Commitment::from_bytes(&bytes);
        prop_assert_eq!(pk.is_ok(), r.is_ok());
        if let Ok(pk) = pk {
            // Canonical: the decoded point re-encodes to exactly the input, and is not the
            // identity.
            prop_assert_eq!(pk.as_bytes(), &bytes);
            prop_assert_eq!(pk.as_point().compress().to_bytes(), bytes);
            prop_assert_ne!(bytes, [0u8; 32]);
            // RFC 9496: a canonical encoding is a non-negative field element below 2^255.
            prop_assert_eq!(bytes[0] & 1, 0);
            prop_assert_eq!(bytes[31] & 0x80, 0);
        }
    }

    #[test]
    fn computed_points_round_trip(n in any::<[u8; 32]>()) {
        let p = RISTRETTO_BASEPOINT_POINT * Scalar::from_bytes_mod_order(n);
        let encoded = p.compress().to_bytes();
        match PublicKey::from_point(p) {
            Ok(pk) => {
                prop_assert_eq!(PublicKey::from_bytes(&encoded).unwrap(), pk);
                prop_assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);
            }
            Err(_) => prop_assert!(PublicKey::from_bytes(&encoded).is_err()),
        }
    }

    // ---- scalar decoding ----

    #[test]
    fn random_bytes_decode_only_to_canonical_scalars(bytes in any::<[u8; 32]>()) {
        let canonical = Scalar::from_bytes_mod_order(bytes).to_bytes() == bytes;
        match Response::from_bytes(&bytes) {
            Ok(s) => {
                prop_assert!(canonical);
                prop_assert_eq!(s.to_bytes(), bytes);
            }
            Err(_) => prop_assert!(!canonical),
        }
    }

    // ---- base64url and fixed-size values ----

    #[test]
    fn base64_round_trip(bytes in prop::collection::vec(any::<u8>(), 0..128)) {
        prop_assert_eq!(decode(&encode(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn base64_has_one_encoding_per_value(s in base64ish(64)) {
        // Whatever decodes re-encodes to the same string: no padding, no alternative alphabet,
        // no non-zero trailing bits.
        if let Ok(bytes) = decode(&s) {
            prop_assert_eq!(encode(&bytes), s);
        }
    }

    #[test]
    fn typed_decoders_never_panic_and_are_canonical(s in base64ish(90)) {
        if let Ok(v) = Salt::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = ChallengeId::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = Nonce::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = PublicKey::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = Commitment::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = Response::from_base64(&s) { prop_assert_eq!(v.to_base64(), s.clone()); }
        if let Ok(v) = SessionToken::from_base64(&s) {
            let encoded = v.to_base64();
            prop_assert_eq!(encoded.as_str(), s.as_str());
        }
        let _ = decode_array::<64>(&s);
    }

    #[test]
    fn any_string_never_panics_the_decoders(s in any::<String>()) {
        let _ = decode(&s);
        let _ = Salt::from_base64(&s);
        let _ = PublicKey::from_base64(&s);
        let _ = Response::from_base64(&s);
        let _ = SessionToken::from_base64(&s);
        if let Ok(t) = Timestamp::parse(&s) {
            prop_assert_eq!(t.to_string(), s.clone());
        }
        let _ = serde_json::from_str::<KdfParams>(&s);
        let _ = serde_json::from_str::<PublicKey>(&s);
        let _ = serde_json::from_str::<Response>(&s);
        let _ = serde_json::from_str::<Timestamp>(&s);
    }

    // ---- timestamps and KDF parameters ----

    #[test]
    fn timestamp_round_trip(secs in 0u64..=Timestamp::MAX.unix_seconds()) {
        let t = Timestamp::from_unix_seconds(secs).unwrap();
        let s = t.to_string();
        prop_assert_eq!(Timestamp::parse(&s).unwrap(), t);
        prop_assert_eq!(serde_json::from_str::<Timestamp>(&format!("\"{s}\"")).unwrap(), t);
    }

    #[test]
    fn kdf_params_json_round_trip_and_window(p in kdf_params()) {
        let json = serde_json::to_string(&p).unwrap();
        prop_assert_eq!(serde_json::from_str::<KdfParams>(&json).unwrap(), p);
        let inside = p.m_kib >= 19_456 && p.t >= 2 && p.p >= 1
            && p.m_kib <= 262_144 && p.t <= 10 && p.p <= 4;
        prop_assert_eq!(KdfWindow::DEFAULT.check(&p).is_ok(), inside);
    }

    // ---- normalization ----

    #[test]
    fn normalization_never_panics_and_is_idempotent(s in any::<String>()) {
        if let Ok(pw) = normalize_password(&s) {
            prop_assert!(!pw.as_bytes().is_empty() && pw.as_bytes().len() <= 256);
            let once = std::str::from_utf8(pw.as_bytes()).unwrap().to_owned();
            let twice = normalize_password(&once).unwrap();
            prop_assert_eq!(twice.as_bytes(), pw.as_bytes());
        }
        if let Ok(u) = normalize_username(&s) {
            prop_assert_eq!(normalize_username(u.as_str()).unwrap(), u);
        }
    }
}
