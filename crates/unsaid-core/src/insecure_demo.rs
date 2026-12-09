//! **Attack lab only** (SPEC §14 panel 4, D-072): what goes wrong when a Schnorr nonce repeats.
//!
//! With the `insecure-demo` feature, [`crate::prove`] skips the hedged nonce of SPEC §8.2 and uses
//! [`fixed_nonce`] for every proof. Two proofs `(R, s₁)`, `(R, s₂)` for the same key then share
//! `R = r·G`, and since `sᵢ = r + cᵢ·x`:
//!
//! ```text
//! s₁ − s₂ = (c₁ − c₂)·x   ⇒   x = (s₁ − s₂) / (c₁ − c₂)
//! ```
//!
//! [`recover_secret_key`] does that division. The challenges `cᵢ` come from the public transcript
//! (SPEC §8.1), which includes `X`, so the attacker needs the two login transcripts (what a reader
//! of login requests and answers sees) and the public key.
//!
//! lib.rs refuses this module in a build without debug assertions and without
//! `--cfg unsaid_insecure_demo`; CI checks that the release WASM does not contain it (CLAUDE.md
//! rule 7). The real prover never reuses a nonce: even with a broken RNG, the hedged nonce
//! depends on the transcript, whose challenge id and nonce are fresh for every login.

use curve25519_dalek::scalar::Scalar;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::transcript::{challenge, statement_transcript};
use crate::{Error, Proof, ProofContext, PublicKey, SecretKey};

/// The one nonce every proof of an `insecure-demo` build uses. 32 ASCII bytes, reduced mod ℓ;
/// not zero, so `R` is never the identity.
const FIXED_NONCE: [u8; 32] = *b"unsaid insecure-demo: fixed r !!";

/// The fixed nonce `r` that [`crate::prove`] uses in an `insecure-demo` build.
pub(crate) fn fixed_nonce() -> Zeroizing<Scalar> {
    Zeroizing::new(Scalar::from_bytes_mod_order(FIXED_NONCE))
}

/// Recovers `x` from two proofs for `pk` that reused one nonce (SPEC §14 panel 4).
///
/// Each proof comes with the context it answered (the public values of its login). Returns the
/// secret key only if it really is `pk`'s: `x·G == X`.
///
/// # Errors
/// [`Error::InvalidProof`] if the two commitments differ (no nonce reuse to exploit), if the two
/// challenges are equal (the same login twice: nothing to divide by), or if the result is not
/// `pk`'s key (a proof that does not verify for `pk`). [`Error::ZeroScalar`] if the result is
/// zero.
pub fn recover_secret_key(
    first: (&ProofContext<'_>, &Proof),
    second: (&ProofContext<'_>, &Proof),
    pk: &PublicKey,
) -> Result<SecretKey, Error> {
    let (ctx1, p1) = first;
    let (ctx2, p2) = second;
    // Public values only: branching on them is fine.
    if p1.commitment() != p2.commitment() {
        return Err(Error::InvalidProof);
    }
    let c1 = challenge(statement_transcript(&ctx1.fields(pk)), p1.commitment());
    let c2 = challenge(statement_transcript(&ctx2.fields(pk)), p2.commitment());
    let dc = c1 - c2;
    if bool::from(dc.ct_eq(&Scalar::ZERO)) {
        return Err(Error::InvalidProof);
    }
    let mut x = (p1.response().as_scalar() - p2.response().as_scalar()) * dc.invert();
    let sk = SecretKey::from_scalar(x);
    x.zeroize();
    let sk = sk?;
    if sk.public_key() != *pk {
        return Err(Error::InvalidProof);
    }
    Ok(sk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ChallengeId, Mode, Nonce, Purpose, WEB_UNBOUND, normalize_username, prove, verify,
    };

    fn ctx<'a>(user: &'a crate::NormalizedUsername, n: u8) -> ProofContext<'a> {
        ProofContext::new(
            Purpose::Login,
            b"example.com",
            user,
            Mode::SchnorrV1,
            WEB_UNBOUND,
            ChallengeId::from_bytes([n; 16]),
            Nonce::from_bytes([n.wrapping_add(100); 32]),
        )
        .unwrap()
    }

    fn keypair(n: u64) -> (SecretKey, PublicKey) {
        let sk = SecretKey::from_scalar(Scalar::from(n)).unwrap();
        let pk = sk.public_key();
        (sk, pk)
    }

    #[test]
    fn every_proof_reuses_the_fixed_nonce() {
        let user = normalize_username("alice").unwrap();
        let (sk, pk) = keypair(0xdead_beef);
        let a = prove(&ctx(&user, 1), &sk, &pk);
        let b = prove(&ctx(&user, 2), &sk, &pk);
        assert_eq!(a.commitment(), b.commitment());
        assert_ne!(a.response().to_bytes(), b.response().to_bytes());
        // The proofs still verify: the server cannot tell.
        assert_eq!(verify(&ctx(&user, 1), &pk, &a), Ok(()));
        assert_eq!(verify(&ctx(&user, 2), &pk, &b), Ok(()));
    }

    #[test]
    fn two_proofs_reveal_x_and_the_recovered_key_logs_in() {
        let user = normalize_username("alice").unwrap();
        let (sk, pk) = keypair(0x1234_5678_9abc);
        let a = prove(&ctx(&user, 1), &sk, &pk);
        let b = prove(&ctx(&user, 2), &sk, &pk);
        let stolen = recover_secret_key((&ctx(&user, 1), &a), (&ctx(&user, 2), &b), &pk).unwrap();
        assert_eq!(stolen.public_key(), pk);
        assert!(bool::from(stolen.as_scalar().ct_eq(sk.as_scalar())));
        // A fresh challenge, answered with the recovered key, verifies.
        let fresh = prove(&ctx(&user, 3), &stolen, &pk);
        assert_eq!(verify(&ctx(&user, 3), &pk, &fresh), Ok(()));
    }

    #[test]
    fn recovery_refuses_what_is_not_a_nonce_reuse_pair() {
        let user = normalize_username("alice").unwrap();
        let (sk, pk) = keypair(42);
        let (_, other_pk) = keypair(43);
        let a = prove(&ctx(&user, 1), &sk, &pk);
        let b = prove(&ctx(&user, 2), &sk, &pk);
        // The same login twice: c₁ = c₂.
        assert!(matches!(
            recover_secret_key((&ctx(&user, 1), &a), (&ctx(&user, 1), &a), &pk),
            Err(Error::InvalidProof)
        ));
        // The wrong public key: the result is not its key.
        assert!(matches!(
            recover_secret_key((&ctx(&user, 1), &a), (&ctx(&user, 2), &b), &other_pk),
            Err(Error::InvalidProof)
        ));
        // Different commitments (what an honest prover always sends).
        let other = Proof::new(
            crate::Commitment::from_point(other_pk.as_point().to_owned()).unwrap(),
            b.response().to_owned(),
        );
        assert!(matches!(
            recover_secret_key((&ctx(&user, 1), &a), (&ctx(&user, 2), &other), &pk),
            Err(Error::InvalidProof)
        ));
    }
}
