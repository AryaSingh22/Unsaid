//! Schnorr proof of knowledge of `x` with `X = x·G` (SPEC §8.2, §8.3).
//!
//! ```text
//! prover:   r = hedged nonce (transcript ‖ x ‖ OsRng);  R = r·G;  c = H(…, R);  s = r + c·x
//! verifier: c = H(…, R);  accept iff s·G == R + c·X
//! ```
//!
//! Both sides derive `c` from the one transcript builder in [`crate::transcript`].
//! The server-side steps of §8.3 that need state (atomic challenge consume, username/purpose
//! checks, binding allow-list, dummy key, `is_real_record`) belong to `unsaid-server` (S07).

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use merlin::Transcript;
use rand_core::{CryptoRng, OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::transcript::{Fields, challenge, statement_transcript};
use crate::{Commitment, Error, ProofContext, PublicKey, Response, SecretKey};

/// A Schnorr proof `(R, s)` (SPEC §8.2). Both parts are public and already strictly decoded:
/// `R` is a canonical non-identity point and `s` a canonical scalar.
#[derive(Clone, Debug)]
pub struct Proof {
    commitment: Commitment,
    response: Response,
}

impl Proof {
    /// Assembles a proof from its decoded parts (the verifier's entry point).
    pub const fn new(commitment: Commitment, response: Response) -> Self {
        Self {
            commitment,
            response,
        }
    }

    /// The commitment `R`.
    pub const fn commitment(&self) -> &Commitment {
        &self.commitment
    }

    /// The response `s`.
    pub const fn response(&self) -> &Response {
        &self.response
    }
}

/// Proves knowledge of `sk` for `pk` in context `ctx` (SPEC §8.2), with a hedged nonce seeded
/// from the transcript, `x`, and the operating system RNG.
///
/// `pk` must be `sk`'s public key (the one [`crate::derive_keypair`] returned); a mismatched pair
/// produces a proof that verifies for no key. The nonce `r` and the product `c·x` are zeroized
/// before returning.
pub fn prove(ctx: &ProofContext<'_>, sk: &SecretKey, pk: &PublicKey) -> Proof {
    prove_with_rng(ctx, sk, pk, &mut OsRng)
}

/// [`prove`] with an explicit outer RNG. Crate-internal: tests use it to show that a broken RNG
/// alone cannot repeat a nonce, and the test-only `deterministic-rng` feature uses it for the
/// SPEC §16 vectors (`crate::deterministic`, D-037).
pub(crate) fn prove_with_rng<R: RngCore + CryptoRng>(
    ctx: &ProofContext<'_>,
    sk: &SecretKey,
    pk: &PublicKey,
    rng: &mut R,
) -> Proof {
    let t = statement_transcript(&ctx.fields(pk));
    let x = sk.as_scalar();
    #[cfg(not(feature = "insecure-demo"))]
    let r = hedged_nonce(&t, x, rng);
    // Attack lab only (SPEC §14 panel 4, D-072): the same `r` for every proof, so two proofs
    // reveal `x`. lib.rs refuses this feature in release builds (CLAUDE.md rule 7).
    #[cfg(feature = "insecure-demo")]
    let r = {
        let _ = rng;
        crate::insecure_demo::fixed_nonce()
    };
    let commitment = Commitment::from_nonzero_nonce(&r);
    let c = challenge(t, &commitment);
    let mut cx = c * x;
    #[expect(
        clippy::op_ref,
        reason = "by reference on purpose: `*r + cx` would copy `r` out of its `Zeroizing` (R1 M1)"
    )]
    let response = Response::from_scalar(&*r + &cx);
    cx.zeroize();
    Proof {
        commitment,
        response,
    }
}

/// SPEC §8.2: `rng = t.build_rng().rekey_with_witness_bytes(b"x", x).finalize(OsRng)`,
/// `r = Scalar::random(rng)`. `t` is the transcript after `action` (`build_rng` works on a copy
/// of its state). `r = 0` would make `R` the identity and reveal `x = s/c`, so it is redrawn;
/// branching on that public, probability-2⁻²⁵² event is allowed (as for `x = 0`, SPEC §6).
///
/// `Scalar::random` is inlined as what it is in curve25519-dalek 4 (64 bytes from the RNG, reduced
/// wide), so the 64-byte buffer, which is as sensitive as `r`, can be zeroized (R1 M1). The
/// output is byte-identical; the test vectors check it.
#[cfg_attr(
    feature = "insecure-demo",
    expect(
        dead_code,
        reason = "replaced by the fixed nonce of the attack lab build (D-072)"
    )
)]
fn hedged_nonce<R: RngCore + CryptoRng>(
    t: &Transcript,
    x: &Scalar,
    rng: &mut R,
) -> Zeroizing<Scalar> {
    let mut nonce_rng = t
        .build_rng()
        .rekey_with_witness_bytes(b"x", x.as_bytes())
        .finalize(rng);
    loop {
        let mut wide = Zeroizing::new([0u8; 64]);
        nonce_rng.fill_bytes(&mut *wide);
        let r = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        if !bool::from(r.ct_eq(&Scalar::ZERO)) {
            return r;
        }
    }
}

/// Verifies `proof` for `pk` in context `ctx` (SPEC §8.3: the equation step).
///
/// The caller supplies `ctx` from the consumed challenge and the request (the server rebuilds
/// `ACTION` from the request's `new` payload by constructing the [`crate::Purpose`]), and `pk`
/// from the stored record or the dummy key (§10.2).
///
/// # Errors
/// [`Error::InvalidProof`] if `s·G ≠ R + c·X`; [`Error::IdentityPoint`] if `R` is the identity
/// (unreachable through the public decoders). Network callers must map every error to the
/// generic 401 (SPEC §10.1).
pub fn verify(ctx: &ProofContext<'_>, pk: &PublicKey, proof: &Proof) -> Result<(), Error> {
    verify_fields(&ctx.fields(pk), pk, proof)
}

/// The verification equation over raw transcript fields. `pk` is the key in the equation;
/// `f.public_key` is the key in the transcript (equal outside tests).
pub(crate) fn verify_fields(f: &Fields<'_>, pk: &PublicKey, proof: &Proof) -> Result<(), Error> {
    let r = proof.commitment.as_point();
    if r.is_identity() {
        return Err(Error::IdentityPoint);
    }
    let c = challenge(statement_transcript(f), &proof.commitment);
    // s·G − c·X == R  ⇔  s·G == R + c·X. Variable time is fine: every input is public (§8.3).
    let lhs = RistrettoPoint::vartime_double_scalar_mul_basepoint(
        &-c,
        pk.as_point(),
        proof.response.as_scalar(),
    );
    if bool::from(lhs.ct_eq(r)) {
        Ok(())
    } else {
        Err(Error::InvalidProof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transcript::NEW_RECORD_LEN;
    use crate::{
        ChallengeId, KdfParams, KdfWindow, Mode, NewRecord, Nonce, NormalizedUsername, Purpose,
        Salt, WEB_UNBOUND, derive_keypair, normalize_password, normalize_username,
    };
    use curve25519_dalek::constants::{RISTRETTO_BASEPOINT_COMPRESSED, RISTRETTO_BASEPOINT_POINT};
    use std::sync::LazyLock;

    const REALM: &[u8] = b"example.com";
    static USER: LazyLock<NormalizedUsername> =
        LazyLock::new(|| normalize_username("alice").unwrap());

    /// A broken RNG: always zero.
    struct ZeroRng;

    impl RngCore for ZeroRng {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            dest.fill(0);
            Ok(())
        }
    }

    impl CryptoRng for ZeroRng {}

    fn keypair(n: u64) -> (SecretKey, PublicKey) {
        let sk = SecretKey::from_scalar(Scalar::from(n)).unwrap();
        let pk = sk.public_key();
        (sk, pk)
    }

    fn new_record(n: u64) -> NewRecord {
        NewRecord {
            salt: Salt::from_bytes([9; 16]),
            kdf: KdfParams::V1,
            public_key: keypair(n).1,
        }
    }

    fn ctx_with(purpose: Purpose, nonce: u8) -> ProofContext<'static> {
        ProofContext::new(
            purpose,
            REALM,
            &USER,
            Mode::SchnorrV1,
            WEB_UNBOUND,
            ChallengeId::from_bytes([1; 16]),
            Nonce::from_bytes([nonce; 32]),
        )
        .unwrap()
    }

    fn login_ctx() -> ProofContext<'static> {
        ctx_with(Purpose::Login, 2)
    }

    fn change_ctx() -> ProofContext<'static> {
        ctx_with(Purpose::ChangePassword(new_record(100)), 2)
    }

    /// A valid change-password proof (non-empty action) and its key.
    fn honest() -> (ProofContext<'static>, PublicKey, Proof) {
        let (sk, pk) = keypair(0x1234_5678);
        let ctx = change_ctx();
        let proof = prove(&ctx, &sk, &pk);
        (ctx, pk, proof)
    }

    fn other_point(n: u64) -> RistrettoPoint {
        RISTRETTO_BASEPOINT_POINT * Scalar::from(n)
    }

    // ---- happy path ----

    #[test]
    fn happy_path_verifies_for_every_purpose_and_mode() {
        let (sk, pk) = keypair(42);
        for purpose in [
            Purpose::Login,
            Purpose::ChangePassword(new_record(5)),
            Purpose::Upgrade(new_record(5)),
        ] {
            for mode in [Mode::SchnorrV1, Mode::SchnorrBcryptWrapV1] {
                let ctx = ProofContext::new(
                    purpose,
                    REALM,
                    &USER,
                    mode,
                    WEB_UNBOUND,
                    ChallengeId::from_bytes([3; 16]),
                    Nonce::from_bytes([4; 32]),
                )
                .unwrap();
                let proof = prove(&ctx, &sk, &pk);
                assert_eq!(verify(&ctx, &pk, &proof), Ok(()), "{purpose:?} {mode:?}");
            }
        }
    }

    #[test]
    fn happy_path_with_derived_keypair() {
        // S05 builds on S04: a key pair from the real KDF proves and verifies.
        let pw = normalize_password("correct horse battery staple").unwrap();
        let (sk, pk) = derive_keypair(
            &pw,
            REALM,
            &USER,
            &Salt::from_bytes([7; 16]),
            &KdfParams::V1,
            &KdfWindow::DEFAULT,
        )
        .unwrap();
        let ctx = login_ctx();
        let proof = prove(&ctx, &sk, &pk);
        assert_eq!(verify(&ctx, &pk, &proof), Ok(()));
    }

    #[test]
    fn proof_survives_wire_round_trip() {
        let (ctx, pk, proof) = honest();
        let r = Commitment::from_base64(&proof.commitment().to_base64()).unwrap();
        let s = Response::from_base64(&proof.response().to_base64()).unwrap();
        assert_eq!(verify(&ctx, &pk, &Proof::new(r, s)), Ok(()));
    }

    #[test]
    fn matches_an_independent_spec_transcript() {
        // Rebuilds §8.1 from the SPEC text with merlin directly, so a typo in a label or a
        // reordered field in `statement_transcript` fails here.
        let (ctx, pk, proof) = honest();
        let new = new_record(100).to_bytes();
        let mut t = Transcript::new(b"unsaid/v1/schnorr");
        t.append_message(b"purpose", b"change-password");
        t.append_message(b"group", b"ristretto255");
        t.append_message(b"generator", RISTRETTO_BASEPOINT_COMPRESSED.as_bytes());
        t.append_message(b"realm", b"example.com");
        t.append_message(b"username", b"alice");
        t.append_message(b"mode", b"schnorr-v1");
        t.append_message(b"public-key", pk.as_bytes());
        t.append_message(b"client-binding", b"web-unbound");
        t.append_message(b"challenge-id", &[1; 16]);
        t.append_message(b"nonce", &[2; 32]);
        t.append_message(b"action", &new);
        t.append_message(b"commitment", proof.commitment().as_bytes());
        let mut wide = [0u8; 64];
        t.challenge_bytes(b"challenge", &mut wide);
        let c = Scalar::from_bytes_mod_order_wide(&wide);

        let lhs = RISTRETTO_BASEPOINT_POINT * proof.response().as_scalar();
        let rhs = proof.commitment().as_point() + c * pk.as_point();
        assert_eq!(lhs, rhs);
        assert_eq!(new.len(), NEW_RECORD_LEN);
        assert_eq!(verify(&ctx, &pk, &proof), Ok(()));

        // Login: the action is the empty string, still framed.
        let (sk, pk) = keypair(77);
        let login = login_ctx();
        let proof = prove(&login, &sk, &pk);
        let mut t = Transcript::new(b"unsaid/v1/schnorr");
        t.append_message(b"purpose", b"login");
        t.append_message(b"group", b"ristretto255");
        t.append_message(b"generator", RISTRETTO_BASEPOINT_COMPRESSED.as_bytes());
        t.append_message(b"realm", b"example.com");
        t.append_message(b"username", b"alice");
        t.append_message(b"mode", b"schnorr-v1");
        t.append_message(b"public-key", pk.as_bytes());
        t.append_message(b"client-binding", b"web-unbound");
        t.append_message(b"challenge-id", &[1; 16]);
        t.append_message(b"nonce", &[2; 32]);
        t.append_message(b"action", b"");
        t.append_message(b"commitment", proof.commitment().as_bytes());
        t.challenge_bytes(b"challenge", &mut wide);
        let c = Scalar::from_bytes_mod_order_wide(&wide);
        assert_eq!(
            RISTRETTO_BASEPOINT_POINT * proof.response().as_scalar(),
            proof.commitment().as_point() + c * pk.as_point()
        );
    }

    // ---- hedged nonce (§8.2) ----

    #[test]
    fn nonce_follows_spec_construction() {
        // With a fixed outer RNG the nonce is exactly §8.2's construction.
        let (sk, pk) = keypair(99);
        let ctx = login_ctx();
        let proof = prove_with_rng(&ctx, &sk, &pk, &mut ZeroRng);

        let t = statement_transcript(&ctx.fields(&pk));
        let mut rng = t
            .build_rng()
            .rekey_with_witness_bytes(b"x", Scalar::from(99u64).as_bytes())
            .finalize(&mut ZeroRng);
        let r = Scalar::random(&mut rng);
        assert_eq!(
            proof.commitment().as_point(),
            &(RISTRETTO_BASEPOINT_POINT * r)
        );
        let c = challenge(t, proof.commitment());
        assert_eq!(proof.response().as_scalar(), &(r + c * Scalar::from(99u64)));
    }

    #[test]
    fn broken_rng_alone_does_not_repeat_nonces() {
        // Same key, same all-zero RNG, different server nonce → different R.
        let (sk, pk) = keypair(99);
        let a = prove_with_rng(&ctx_with(Purpose::Login, 2), &sk, &pk, &mut ZeroRng);
        let b = prove_with_rng(&ctx_with(Purpose::Login, 3), &sk, &pk, &mut ZeroRng);
        assert_ne!(a.commitment(), b.commitment());
        // Same everything except the key → different R as well.
        let (sk2, pk2) = keypair(100);
        let c = prove_with_rng(&ctx_with(Purpose::Login, 2), &sk2, &pk2, &mut ZeroRng);
        assert_ne!(a.commitment(), c.commitment());
    }

    #[test]
    fn os_rng_gives_fresh_nonces_for_the_same_context() {
        let (sk, pk) = keypair(99);
        let ctx = login_ctx();
        let a = prove(&ctx, &sk, &pk);
        let b = prove(&ctx, &sk, &pk);
        assert_ne!(a.commitment(), b.commitment());
        assert_eq!(verify(&ctx, &pk, &a), Ok(()));
        assert_eq!(verify(&ctx, &pk, &b), Ok(()));
    }

    // ---- one tamper test per transcript field (11), at the raw-field level ----
    //
    // The proof is honest; the verifier's transcript differs in exactly one field. The equation
    // still uses the real key, so only the transcript binding can make these fail.

    macro_rules! tampered {
        ($f:ident => $edit:expr) => {{
            let (ctx, pk, proof) = honest();
            let mut $f: Fields<'_> = ctx.fields(&pk);
            assert_eq!(verify_fields(&$f, &pk, &proof), Ok(()), "baseline");
            $edit;
            verify_fields(&$f, &pk, &proof)
        }};
    }

    #[test]
    fn tamper_purpose() {
        assert_eq!(
            tampered!(f => f.purpose = b"upgrade"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_group() {
        assert_eq!(
            tampered!(f => f.group = b"ristretto256"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_generator() {
        let g2 = other_point(2).compress();
        let g2 = *g2.as_bytes();
        assert_eq!(tampered!(f => f.generator = &g2), Err(Error::InvalidProof));
    }

    #[test]
    fn tamper_realm() {
        assert_eq!(
            tampered!(f => f.realm = b"example.org"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_username() {
        assert_eq!(
            tampered!(f => f.username = b"alicf"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_mode() {
        assert_eq!(
            tampered!(f => f.mode = b"schnorr-bcrypt-wrap-v1"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_public_key() {
        let other = *keypair(5).1.as_bytes();
        assert_eq!(
            tampered!(f => f.public_key = &other),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_client_binding() {
        assert_eq!(
            tampered!(f => f.client_binding = b"ext:evil"),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_challenge_id() {
        assert_eq!(
            tampered!(f => f.challenge_id = &[0xFF; 16]),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_nonce() {
        assert_eq!(
            tampered!(f => f.nonce = &[0xFF; 32]),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn tamper_action() {
        let substituted = new_record(101).to_bytes();
        assert_eq!(
            tampered!(f => f.action = &substituted),
            Err(Error::InvalidProof)
        );
        // Dropping the action (a change proof replayed as if it were a login) fails too.
        assert_eq!(tampered!(f => f.action = b""), Err(Error::InvalidProof));
    }

    // ---- the same tampering through the public API ----

    #[test]
    fn tampered_context_fails_through_public_api() {
        let (ctx, pk, proof) = honest();
        let base = (
            *ctx.purpose(),
            ctx.realm(),
            ctx.username(),
            ctx.mode(),
            ctx.client_binding(),
            *ctx.challenge_id(),
            *ctx.nonce(),
        );
        let new = new_record(100);
        let bob = normalize_username("bob").unwrap();
        let variants: [ProofContext<'_>; 8] = [
            // purpose (same action, other purpose)
            ProofContext::new(
                Purpose::Upgrade(new),
                base.1,
                base.2,
                base.3,
                base.4,
                base.5,
                base.6,
            ),
            // action (substituted new record)
            ProofContext::new(
                Purpose::ChangePassword(new_record(101)),
                base.1,
                base.2,
                base.3,
                base.4,
                base.5,
                base.6,
            ),
            ProofContext::new(
                base.0,
                b"example.org",
                base.2,
                base.3,
                base.4,
                base.5,
                base.6,
            ),
            ProofContext::new(base.0, base.1, &bob, base.3, base.4, base.5, base.6),
            ProofContext::new(
                base.0,
                base.1,
                base.2,
                Mode::SchnorrBcryptWrapV1,
                base.4,
                base.5,
                base.6,
            ),
            ProofContext::new(base.0, base.1, base.2, base.3, b"ext:abc", base.5, base.6),
            ProofContext::new(
                base.0,
                base.1,
                base.2,
                base.3,
                base.4,
                ChallengeId::from_bytes([0xEE; 16]),
                base.6,
            ),
            ProofContext::new(
                base.0,
                base.1,
                base.2,
                base.3,
                base.4,
                base.5,
                Nonce::from_bytes([0xEE; 32]),
            ),
        ]
        .map(Result::unwrap);
        for (i, v) in variants.iter().enumerate() {
            assert_eq!(
                verify(v, &pk, &proof),
                Err(Error::InvalidProof),
                "variant {i}"
            );
        }
        // A login context cannot accept a change-password proof.
        assert_eq!(verify(&login_ctx(), &pk, &proof), Err(Error::InvalidProof));
    }

    // ---- tampered R, tampered s, wrong key, identity R ----

    #[test]
    fn tampered_commitment_fails() {
        let (ctx, pk, proof) = honest();
        let r2 = Commitment::from_point(proof.commitment().as_point() + RISTRETTO_BASEPOINT_POINT)
            .unwrap();
        let forged = Proof::new(r2, proof.response().clone());
        assert_eq!(verify(&ctx, &pk, &forged), Err(Error::InvalidProof));
    }

    #[test]
    fn tampered_response_fails() {
        let (ctx, pk, proof) = honest();
        let s2 = Response::from_scalar(proof.response().as_scalar() + Scalar::ONE);
        let forged = Proof::new(*proof.commitment(), s2);
        assert_eq!(verify(&ctx, &pk, &forged), Err(Error::InvalidProof));
        let zero = Proof::new(*proof.commitment(), Response::from_scalar(Scalar::ZERO));
        assert_eq!(verify(&ctx, &pk, &zero), Err(Error::InvalidProof));
    }

    #[test]
    fn wrong_public_key_fails() {
        let (ctx, _pk, proof) = honest();
        let (_, wrong) = keypair(0x1234_5679);
        assert_eq!(verify(&ctx, &wrong, &proof), Err(Error::InvalidProof));
        // A prover who passes a key that is not its own produces a useless proof.
        let (sk, _) = keypair(8);
        let mismatched = prove(&ctx, &sk, &wrong);
        assert_eq!(verify(&ctx, &wrong, &mismatched), Err(Error::InvalidProof));
    }

    #[test]
    fn identity_commitment_rejected() {
        // The decoders refuse R = identity, so no `Proof` can carry it from the wire.
        assert_eq!(Commitment::from_bytes(&[0; 32]), Err(Error::IdentityPoint));
        assert_eq!(
            Commitment::from_base64(&crate::encoding::encode(&[0; 32])),
            Err(Error::IdentityPoint)
        );
        assert_eq!(
            Commitment::from_point(RistrettoPoint::default()),
            Err(Error::IdentityPoint)
        );
        // Defence in depth (§8.3): an identity R built inside the crate (r = 0) is refused
        // before the equation is evaluated.
        let (ctx, pk, proof) = honest();
        let identity = Commitment::from_nonzero_nonce(&Scalar::ZERO);
        let forged = Proof::new(identity, proof.response().clone());
        assert_eq!(verify(&ctx, &pk, &forged), Err(Error::IdentityPoint));
    }
}
