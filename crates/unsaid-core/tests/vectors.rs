//! Checks `test-vectors/v1.json` step by step (SPEC §16, D-037).
//!
//! Without features, every public step is recomputed from the inputs (normalization, `salt_in`,
//! Argon2id → `X`, `x·G == X`, `action`) and every proof must verify. With the test-only feature
//! `deterministic-rng` (which also needs `--cfg unsaid_test_vectors` in `RUSTFLAGS`, and in
//! `RUSTDOCFLAGS` for the doctests, D-038), `x` and the proof `(R, s)` must also match byte for
//! byte.

mod common {
    pub mod vector_schema;
}

use common::vector_schema::{Vector, VectorFile};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use unsaid_core::encoding::{decode, decode_array, encode};
use unsaid_core::{
    KdfWindow, Mode, NewRecord, Nonce, NormalizedUsername, Proof, ProofContext, Purpose,
    derive_keypair, kdf_salt_input, normalize_password, normalize_username, verify,
};

const V1_JSON: &str = include_str!("../../../test-vectors/v1.json");

fn load() -> VectorFile {
    serde_json::from_str(V1_JSON).expect("test-vectors/v1.json parses with the strict schema")
}

fn purpose_of(v: &Vector) -> Purpose {
    let new = v.new_record.as_ref().map(|n| NewRecord {
        salt: n.salt,
        kdf: n.kdf,
        public_key: n.public_key,
    });
    match (v.purpose.as_str(), new) {
        ("login", None) => Purpose::Login,
        ("change-password", Some(n)) => Purpose::ChangePassword(n),
        ("upgrade", Some(n)) => Purpose::Upgrade(n),
        other => panic!("{}: bad purpose/new_record {other:?}", v.name),
    }
}

fn mode_of(v: &Vector) -> Mode {
    let mode = match v.mode.as_str() {
        "schnorr-v1" => Mode::SchnorrV1,
        "schnorr-bcrypt-wrap-v1" => Mode::SchnorrBcryptWrapV1,
        other => panic!("{}: bad mode {other}", v.name),
    };
    assert_eq!(mode.as_bytes(), v.mode.as_bytes());
    mode
}

/// `username_norm` is `normalize_username(v.username)`, already checked against `v.username_norm`.
fn ctx_of<'a>(v: &'a Vector, username_norm: &'a NormalizedUsername) -> ProofContext<'a> {
    ProofContext::new(
        purpose_of(v),
        v.realm.as_bytes(),
        username_norm,
        mode_of(v),
        v.client_binding.as_bytes(),
        v.challenge_id,
        v.nonce,
    )
    .unwrap()
}

#[test]
fn file_meets_the_card() {
    let file = load();
    assert_eq!(file.protocol, "unsaid/v1/schnorr");
    assert!(file.vectors.len() >= 5, "card S06: at least 5 vectors");
    assert!(
        file.vectors.iter().any(|v| !v.password.is_ascii()),
        "card S06: Unicode passwords"
    );
    // At least one password whose normalization changes its bytes.
    assert!(
        file.vectors
            .iter()
            .any(|v| decode(&v.normalized_password).unwrap() != v.password.as_bytes())
    );
    for purpose in ["login", "change-password", "upgrade"] {
        assert!(
            file.vectors.iter().any(|v| v.purpose == purpose),
            "{purpose}"
        );
    }
    let mut names: Vec<_> = file.vectors.iter().map(|v| v.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), file.vectors.len(), "vector names are unique");
}

#[test]
fn every_step_matches() {
    for v in &load().vectors {
        let name = &v.name;

        // The input survived the file unchanged (no editor re-normalization).
        assert_eq!(
            encode(v.password.as_bytes()),
            v.password_utf8,
            "{name}: password_utf8"
        );

        // SPEC §5 / §7.1: normalization.
        let pw = normalize_password(&v.password).unwrap();
        assert_eq!(
            encode(pw.as_bytes()),
            v.normalized_password,
            "{name}: pw_bytes"
        );
        let username_norm = normalize_username(&v.username).unwrap();
        assert_eq!(
            username_norm.as_str(),
            v.username_norm,
            "{name}: username_norm"
        );

        // SPEC §6: salt_in, then Argon2id → (x, X).
        let salt_in = kdf_salt_input(v.realm.as_bytes(), &username_norm, &v.salt).unwrap();
        assert_eq!(encode(&salt_in), v.salt_in, "{name}: salt_in");
        assert_eq!(
            KdfWindow::DEFAULT.check(&v.kdf),
            Ok(()),
            "{name}: kdf window"
        );
        let (sk, pk) = derive_keypair(
            &pw,
            v.realm.as_bytes(),
            &username_norm,
            &v.salt,
            &v.kdf,
            &KdfWindow::DEFAULT,
        )
        .unwrap();
        assert_eq!(pk, v.public_key, "{name}: X");

        // x → X, independently of the KDF.
        let x = Option::<Scalar>::from(Scalar::from_canonical_bytes(
            decode_array::<32>(&v.x).unwrap(),
        ))
        .expect("x is canonical");
        assert_eq!(
            (RISTRETTO_BASEPOINT_POINT * x).compress().to_bytes(),
            *v.public_key.as_bytes(),
            "{name}: x·G"
        );

        // SPEC §8.1: action.
        let purpose = purpose_of(v);
        assert_eq!(purpose.as_bytes(), v.purpose.as_bytes(), "{name}: purpose");
        let action = purpose.action();
        assert_eq!(
            encode(action.as_ref().map_or(&[][..], |a| a.as_slice())),
            v.action,
            "{name}: action"
        );

        // SPEC §8.3: the proof verifies, and only in its own context.
        let ctx = ctx_of(v, &username_norm);
        let proof = Proof::new(v.commitment, v.response.clone());
        assert_eq!(verify(&ctx, &pk, &proof), Ok(()), "{name}: verify");
        let mut other_nonce = *v.nonce.as_bytes();
        other_nonce[0] ^= 1;
        let wrong = ProofContext::new(
            purpose,
            v.realm.as_bytes(),
            &username_norm,
            mode_of(v),
            v.client_binding.as_bytes(),
            v.challenge_id,
            Nonce::from_bytes(other_nonce),
        )
        .unwrap();
        assert!(verify(&wrong, &pk, &proof).is_err(), "{name}: other nonce");

        #[cfg(feature = "deterministic-rng")]
        deterministic::check(v, &ctx, &sk, &pk);
        #[cfg(not(feature = "deterministic-rng"))]
        drop(sk);
    }
}

#[cfg(feature = "deterministic-rng")]
mod deterministic {
    use super::*;
    use unsaid_core::deterministic::{expose_secret_key_bytes, prove_with_seed};
    use unsaid_core::{PublicKey, SecretKey};

    /// `x` and `(R, s)` byte for byte (SPEC §16: fixed RNG seeds).
    pub(super) fn check(v: &Vector, ctx: &ProofContext<'_>, sk: &SecretKey, pk: &PublicKey) {
        let name = &v.name;
        assert_eq!(encode(&*expose_secret_key_bytes(sk)), v.x, "{name}: x");
        let seed = decode_array::<32>(&v.rng_seed).unwrap();
        let proof = prove_with_seed(ctx, sk, pk, &seed);
        assert_eq!(*proof.commitment(), v.commitment, "{name}: R");
        assert_eq!(
            proof.response().to_bytes(),
            v.response.to_bytes(),
            "{name}: s"
        );
    }
}
