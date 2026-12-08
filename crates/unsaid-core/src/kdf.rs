//! Argon2id key derivation: password → `(x, X)` (SPEC §6, D-022, D-035).
//!
//! ```text
//! salt_in = "unsaid/v1/salt" ‖ u32_le(len REALM) ‖ REALM ‖ u32_le(len USERNAME_NORM) ‖ USERNAME_NORM ‖ salt
//! kdf_out = Argon2id(pw_bytes, salt_in, m_kib, t, p, output_len = 64)   // version 0x13
//! x       = Scalar::from_bytes_mod_order_wide(kdf_out); reject x = 0
//! X       = x·G
//! ```
//!
//! The parameter window is checked before any work is done. `kdf_out`, the local copy of `x` and
//! the Argon2 working memory are zeroized before this module returns.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use curve25519_dalek::scalar::Scalar;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    BcryptDigest, Error, KdfAlgorithm, KdfParams, KdfWindow, NormalizedPassword,
    NormalizedUsername, PublicKey, Salt, SecretKey,
};

/// Argon2id output length in bytes (SPEC §6). 64 bytes are reduced wide, which avoids the bias
/// of reducing 32 bytes modulo ℓ.
pub const KDF_OUTPUT_LEN: usize = 64;

/// Domain-separation prefix of `salt_in` (SPEC §6).
const SALT_DOMAIN: &[u8] = b"unsaid/v1/salt";

/// Builds the Argon2id salt input `salt_in` of SPEC §6 (D-022):
/// `"unsaid/v1/salt" ‖ u32_le(len realm) ‖ realm ‖ u32_le(len username_norm) ‖ username_norm ‖ salt`.
///
/// `realm` is the deployment's permanent `REALM` (the same bytes as in the transcript, SPEC §8.1).
/// `username_norm` comes from [`crate::normalize_username`], so it is never empty and at most
/// [`crate::MAX_NORMALIZED_LEN`] bytes (D-039). The result is not secret; it is exposed for test
/// vectors (SPEC §16).
///
/// # Errors
/// [`Error::EmptyString`] if `realm` is empty; [`Error::TooLong`] if `realm` does not fit a `u32`
/// length.
pub fn kdf_salt_input(
    realm: &[u8],
    username_norm: &NormalizedUsername,
    salt: &Salt,
) -> Result<Vec<u8>, Error> {
    let username_norm = username_norm.as_bytes();
    if realm.is_empty() {
        return Err(Error::EmptyString);
    }
    let realm_len = u32::try_from(realm.len()).map_err(|_| Error::TooLong)?;
    let username_len = u32::try_from(username_norm.len()).map_err(|_| Error::TooLong)?;
    let salt = salt.as_bytes();
    let capacity = [
        SALT_DOMAIN.len(),
        4,
        realm.len(),
        4,
        username_norm.len(),
        salt.len(),
    ]
    .iter()
    .try_fold(0usize, |acc, &n| acc.checked_add(n))
    .ok_or(Error::TooLong)?;

    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(SALT_DOMAIN);
    out.extend_from_slice(&realm_len.to_le_bytes());
    out.extend_from_slice(realm);
    out.extend_from_slice(&username_len.to_le_bytes());
    out.extend_from_slice(username_norm);
    out.extend_from_slice(salt);
    Ok(out)
}

/// Derives the user's key pair `(x, X = x·G)` from a normalized password (SPEC §6).
///
/// Steps, in order:
/// 1. `window.check(kdf)`: outside the accepted window nothing is derived (SPEC §6, D-022);
/// 2. build `salt_in` ([`kdf_salt_input`]);
/// 3. 64-byte Argon2id (version 0x13) with the record's `m_kib`, `t`, `p`;
/// 4. `x = Scalar::from_bytes_mod_order_wide(kdf_out)`; `x = 0` is a KDF failure;
/// 5. `X = x·G`.
///
/// `kdf_out`, the local copy of `x` and Argon2's working memory are zeroized before returning.
/// The memory is allocated fallibly, so a parameter set the device cannot afford returns
/// [`Error::KdfFailed`] instead of aborting.
///
/// # Errors
/// [`Error::KdfParamsOutOfWindow`]; the errors of [`kdf_salt_input`]; [`Error::KdfFailed`] if
/// Argon2 fails (for example, out of memory) or `x` reduces to zero.
pub fn derive_keypair(
    pw: &NormalizedPassword,
    realm: &[u8],
    username_norm: &NormalizedUsername,
    salt: &Salt,
    kdf: &KdfParams,
    window: &KdfWindow,
) -> Result<(SecretKey, PublicKey), Error> {
    derive_from(pw.as_bytes(), realm, username_norm, salt, kdf, window)
}

/// Derives the key pair of a `schnorr-bcrypt-wrap-v1` record (SPEC §9.6 "instant wrapping"):
/// exactly [`derive_keypair`] with the bcrypt digest `h` as the Argon2id password input instead
/// of a normalized password. Used by the migration tool (with `h` decoded from the stored hash)
/// and by the client at login (with `h` = [`crate::bcrypt_digest`] of the password as typed).
///
/// # Errors
/// As [`derive_keypair`].
pub fn derive_wrapped_keypair(
    h: &BcryptDigest,
    realm: &[u8],
    username_norm: &NormalizedUsername,
    salt: &Salt,
    kdf: &KdfParams,
    window: &KdfWindow,
) -> Result<(SecretKey, PublicKey), Error> {
    derive_from(h.as_bytes(), realm, username_norm, salt, kdf, window)
}

/// The shared body of [`derive_keypair`] and [`derive_wrapped_keypair`] (steps 1–5 above).
fn derive_from(
    input: &[u8],
    realm: &[u8],
    username_norm: &NormalizedUsername,
    salt: &Salt,
    kdf: &KdfParams,
    window: &KdfWindow,
) -> Result<(SecretKey, PublicKey), Error> {
    window.check(kdf)?;
    let salt_in = kdf_salt_input(realm, username_norm, salt)?;

    let mut kdf_out = Zeroizing::new([0u8; KDF_OUTPUT_LEN]);
    argon2id(input, &salt_in, kdf, &mut kdf_out)?;

    let mut x = Scalar::from_bytes_mod_order_wide(&kdf_out);
    let secret = SecretKey::from_scalar(x);
    x.zeroize();
    // SPEC §6: x = 0 is astronomically unlikely; it is reported as a KDF failure.
    let secret = secret.map_err(|_| Error::KdfFailed)?;
    let public = secret.public_key();
    Ok((secret, public))
}

/// Runs Argon2 (version 0x13) into `out`, with working memory that is zeroized on every path.
///
/// `argon2` 0.6's own `hash_password_into` frees its block memory without wiping it, so the
/// blocks are allocated here and passed to `hash_password_into_with_memory` (D-035).
fn argon2id(
    pw: &[u8],
    salt_in: &[u8],
    kdf: &KdfParams,
    out: &mut [u8; KDF_OUTPUT_LEN],
) -> Result<(), Error> {
    let algorithm = match kdf.alg {
        KdfAlgorithm::Argon2id => Algorithm::Argon2id,
    };
    let params =
        Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KDF_OUTPUT_LEN)).map_err(|_| Error::KdfFailed)?;
    let block_count = params.block_count();
    let argon2 = Argon2::new(algorithm, Version::V0x13, params);

    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| Error::KdfFailed)?;
    memory.resize(block_count, Block::default());

    argon2
        .hash_password_into_with_memory(pw, salt_in, out, memory.as_mut_slice())
        .map_err(|_| Error::KdfFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_NORMALIZED_LEN, normalize_password, normalize_username};
    use std::sync::LazyLock;

    const REALM: &[u8] = b"example.com";
    static USER: LazyLock<NormalizedUsername> =
        LazyLock::new(|| normalize_username("alice").unwrap());

    fn user(s: &str) -> NormalizedUsername {
        normalize_username(s).unwrap()
    }

    fn salt(b: u8) -> Salt {
        Salt::from_bytes([b; 16])
    }

    fn params(m_kib: u32, t: u32, p: u32) -> KdfParams {
        KdfParams {
            alg: KdfAlgorithm::Argon2id,
            m_kib,
            t,
            p,
        }
    }

    fn derive(
        pw: &str,
        realm: &[u8],
        user: &NormalizedUsername,
        salt: &Salt,
        kdf: &KdfParams,
    ) -> PublicKey {
        let pw = normalize_password(pw).unwrap();
        let (sk, pk) = derive_keypair(&pw, realm, user, salt, kdf, &KdfWindow::DEFAULT).unwrap();
        assert_eq!(sk.public_key(), pk, "X must equal x·G");
        pk
    }

    fn baseline() -> PublicKey {
        derive("correct horse", REALM, &USER, &salt(1), &KdfParams::V1)
    }

    #[test]
    fn salt_input_layout() {
        let mut expected = b"unsaid/v1/salt".to_vec();
        expected.extend_from_slice(&[11, 0, 0, 0]);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[5, 0, 0, 0]);
        expected.extend_from_slice(b"alice");
        expected.extend_from_slice(&[0xAB; 16]);
        assert_eq!(kdf_salt_input(REALM, &USER, &salt(0xAB)).unwrap(), expected);
    }

    #[test]
    fn salt_input_is_injective_across_field_boundaries() {
        // Without length prefixes these two would concatenate to the same bytes.
        let a = kdf_salt_input(b"ab", &user("c"), &salt(0)).unwrap();
        let b = kdf_salt_input(b"a", &user("bc"), &salt(0)).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn salt_input_rejects_bad_realm_and_takes_longest_username() {
        assert_eq!(
            kdf_salt_input(b"", &USER, &salt(0)),
            Err(Error::EmptyString)
        );
        // An empty or over-long username cannot be built (D-039): `normalize_username` refuses
        // it (normalize.rs tests). The longest one it accepts is accepted here.
        let longest = user(&"a".repeat(MAX_NORMALIZED_LEN));
        assert_eq!(longest.as_bytes().len(), MAX_NORMALIZED_LEN);
        assert!(kdf_salt_input(REALM, &longest, &salt(0)).is_ok());
    }

    // ---- card S04 "Done when" ----

    #[test]
    fn same_inputs_same_public_key() {
        assert_eq!(baseline(), baseline());
    }

    #[test]
    fn different_password_different_key() {
        let other = derive("correct horsf", REALM, &USER, &salt(1), &KdfParams::V1);
        assert_ne!(other, baseline());
    }

    #[test]
    fn different_salt_different_key() {
        let other = derive("correct horse", REALM, &USER, &salt(2), &KdfParams::V1);
        assert_ne!(other, baseline());
    }

    #[test]
    fn different_realm_or_username_different_key() {
        // D-022: the same salt and password under another realm or username give another key.
        let base = baseline();
        assert_ne!(
            derive(
                "correct horse",
                b"example.org",
                &USER,
                &salt(1),
                &KdfParams::V1
            ),
            base
        );
        assert_ne!(
            derive(
                "correct horse",
                REALM,
                &user("bob"),
                &salt(1),
                &KdfParams::V1
            ),
            base
        );
    }

    #[test]
    fn different_params_different_key() {
        let base = baseline();
        for kdf in [
            params(19_457, 2, 1),
            params(19_456, 3, 1),
            params(19_456, 2, 2),
        ] {
            assert_ne!(
                derive("correct horse", REALM, &USER, &salt(1), &kdf),
                base,
                "{kdf:?}"
            );
        }
    }

    #[test]
    fn out_of_window_params_rejected_before_deriving() {
        let pw = normalize_password("correct horse").unwrap();
        // Below the floor: cheap enough to run, so a missing check would return Ok.
        for kdf in [params(8, 1, 1), params(19_455, 2, 1), params(19_456, 1, 1)] {
            assert!(matches!(
                derive_keypair(&pw, REALM, &USER, &salt(1), &kdf, &KdfWindow::DEFAULT),
                Err(Error::KdfParamsOutOfWindow)
            ));
        }
        // Above a configured ceiling.
        let window = KdfWindow::with_ceiling(KdfParams::V1).unwrap();
        assert!(matches!(
            derive_keypair(&pw, REALM, &USER, &salt(1), &params(19_456, 3, 1), &window),
            Err(Error::KdfParamsOutOfWindow)
        ));
        // Above the default ceiling: rejected without allocating 4 TiB.
        assert!(matches!(
            derive_keypair(
                &pw,
                REALM,
                &USER,
                &salt(1),
                &params(u32::MAX, 2, 1),
                &KdfWindow::DEFAULT
            ),
            Err(Error::KdfParamsOutOfWindow)
        ));
    }

    #[test]
    fn wrapped_key_is_argon2id_over_the_bcrypt_digest() {
        // SPEC §9.6: x = wide_reduce(Argon2id(h_bytes, salt_in(realm, username, salt), kdf_v1)).
        let h = crate::bcrypt_digest(b"correct horse", 4, &[3; 16]).unwrap();
        let (sk, pk) = derive_wrapped_keypair(
            &h,
            REALM,
            &USER,
            &salt(1),
            &KdfParams::V1,
            &KdfWindow::DEFAULT,
        )
        .unwrap();
        assert_eq!(sk.public_key(), pk);
        let salt_in = kdf_salt_input(REALM, &USER, &salt(1)).unwrap();
        let mut out = [0u8; KDF_OUTPUT_LEN];
        argon2id(h.as_bytes(), &salt_in, &KdfParams::V1, &mut out).unwrap();
        let x = SecretKey::from_scalar(Scalar::from_bytes_mod_order_wide(&out)).unwrap();
        assert_eq!(x.public_key(), pk);
        // Not the key of the password itself (the wrap input is `h`, not the password).
        assert_ne!(pk, baseline());
        // The window is checked first, as for every derivation.
        assert!(matches!(
            derive_wrapped_keypair(
                &h,
                REALM,
                &USER,
                &salt(1),
                &params(8, 1, 1),
                &KdfWindow::DEFAULT
            ),
            Err(Error::KdfParamsOutOfWindow)
        ));
    }

    #[test]
    fn caller_managed_memory_matches_argon2_default_path() {
        // Our zeroized-memory wrapper must not change the Argon2 output.
        let salt_in = kdf_salt_input(REALM, &USER, &salt(1)).unwrap();
        let mut ours = [0u8; KDF_OUTPUT_LEN];
        argon2id(b"correct horse", &salt_in, &KdfParams::V1, &mut ours).unwrap();
        let mut reference = [0u8; KDF_OUTPUT_LEN];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(19_456, 2, 1, Some(KDF_OUTPUT_LEN)).unwrap(),
        )
        .hash_password_into(b"correct horse", &salt_in, &mut reference)
        .unwrap();
        assert_eq!(ours, reference);
    }
}
