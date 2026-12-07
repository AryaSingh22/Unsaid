//! Test-only deterministic proving for the SPEC §16 test vectors (feature `deterministic-rng`).
//!
//! **Never in a release build** (CLAUDE.md rule 7): the crate refuses to compile with this feature
//! unless debug assertions are on *and* the build opts in with `RUSTFLAGS="--cfg unsaid_test_vectors"`.
//! CI checks that release builds with it fail, with the guard's message (D-037, D-038).
//!
//! The hedged nonce of SPEC §8.2 is
//! `t.build_rng().rekey_with_witness_bytes(b"x", x).finalize(outer_rng)`. Merlin's `finalize`
//! reads exactly 32 bytes from `outer_rng`, once. Here those 32 bytes are a fixed `rng_seed`, so a
//! proof becomes a pure function of the context, the key pair and the seed. Everything else
//! (transcript, `r = 0` redraw, `s = r + c·x`) is the production code path.

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::schnorr::prove_with_rng;
use crate::{Proof, ProofContext, PublicKey, SecretKey};

/// An "RNG" that returns the seed bytes, repeated. For test vectors only: it is the definition of
/// the outer RNG that `test-vectors/v1.json` documents.
struct SeedRng {
    seed: [u8; 32],
    pos: usize,
}

impl RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            // `pos` stays in 0..32, so the lookup always hits.
            *byte = self.seed.get(self.pos).copied().unwrap_or(0);
            self.pos = (self.pos + 1) % self.seed.len();
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Not cryptographically random. The marker is needed by merlin's `finalize`; this type is
// private to a test-only feature that cannot be compiled into a release build.
impl CryptoRng for SeedRng {}

/// [`crate::prove`] with the outer RNG replaced by `rng_seed` (SPEC §16 test vectors).
///
/// The output is deterministic: the same context, key pair and seed always give the same `(R, s)`.
/// Never use this outside tests: a repeated seed weakens the hedge to "transcript ‖ x" only.
pub fn prove_with_seed(
    ctx: &ProofContext<'_>,
    sk: &SecretKey,
    pk: &PublicKey,
    rng_seed: &[u8; 32],
) -> Proof {
    prove_with_rng(
        ctx,
        sk,
        pk,
        &mut SeedRng {
            seed: *rng_seed,
            pos: 0,
        },
    )
}

/// The canonical encoding of `x`, for writing and checking test vectors only (SPEC §16 lists `x`
/// as a vector step). Production code has no way to read `x` (D-033).
pub fn expose_secret_key_bytes(sk: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(sk.as_scalar().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ChallengeId, Mode, Nonce, NormalizedUsername, Purpose, WEB_UNBOUND, normalize_username,
        verify,
    };
    use curve25519_dalek::scalar::Scalar;
    use std::sync::LazyLock;

    static ALICE: LazyLock<NormalizedUsername> =
        LazyLock::new(|| normalize_username("alice").unwrap());

    fn ctx() -> ProofContext<'static> {
        ProofContext::new(
            Purpose::Login,
            b"example.com",
            &ALICE,
            Mode::SchnorrV1,
            WEB_UNBOUND,
            ChallengeId::from_bytes([1; 16]),
            Nonce::from_bytes([2; 32]),
        )
        .unwrap()
    }

    #[test]
    fn seed_rng_repeats_the_seed() {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut rng = SeedRng { seed, pos: 0 };
        let mut out = [0u8; 70];
        rng.fill_bytes(&mut out);
        for (i, b) in out.iter().enumerate() {
            assert_eq!(*b as usize, i % 32);
        }
    }

    #[test]
    fn same_seed_same_proof_different_seed_different_proof() {
        let sk = SecretKey::from_scalar(Scalar::from(7u64)).unwrap();
        let pk = sk.public_key();
        let a = prove_with_seed(&ctx(), &sk, &pk, &[5; 32]);
        let b = prove_with_seed(&ctx(), &sk, &pk, &[5; 32]);
        let c = prove_with_seed(&ctx(), &sk, &pk, &[6; 32]);
        assert_eq!(a.commitment(), b.commitment());
        assert_eq!(a.response().to_bytes(), b.response().to_bytes());
        assert_ne!(a.commitment(), c.commitment());
        for p in [a, b, c] {
            assert_eq!(verify(&ctx(), &pk, &p), Ok(()));
        }
    }

    #[test]
    fn exposes_x() {
        let sk = SecretKey::from_scalar(Scalar::from(7u64)).unwrap();
        assert_eq!(*expose_secret_key_bytes(&sk), Scalar::from(7u64).to_bytes());
    }
}
