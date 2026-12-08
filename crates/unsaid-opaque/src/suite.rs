//! Ciphersuite, key-stretching function and the protocol inputs Unsaid binds into every run.

use core::fmt;

use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::{CipherSuite, Identifiers, Ristretto255, TripleDh};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::OpaqueError;

/// The Unsaid OPAQUE v1 ciphersuite (SPEC §4, §11; D-062):
/// Ristretto255 OPRF (RFC 9497, SHA-512), TripleDH over Ristretto255 with SHA-512, and Argon2id
/// with `kdf_v1` parameters as the key-stretching function.
///
/// Changing any type here changes every stored `opaque_record`; it needs a new mode
/// (`opaque-v2`), a DECISIONS entry and a protocol version bump.
pub struct UnsaidOpaqueV1;

impl CipherSuite for UnsaidOpaqueV1 {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = KdfV1Ksf;
}

/// `kdf_v1` Argon2id memory cost in KiB (SPEC §6).
pub const KDF_V1_M_KIB: u32 = 19456;
/// `kdf_v1` Argon2id iterations (SPEC §6).
pub const KDF_V1_T: u32 = 2;
/// `kdf_v1` Argon2id parallelism (SPEC §6).
pub const KDF_V1_P: u32 = 1;

/// Largest accepted `pw_bytes` length (SPEC §5 step 3).
pub const MAX_PASSWORD_BYTES: usize = 256;

/// OPAQUE `context` string (RFC 9807 §6.1) bound into the key exchange on both sides. A mismatch
/// makes login fail; it separates Unsaid OPAQUE runs from any other OPAQUE deployment.
pub const CONTEXT: &[u8] = b"unsaid/opaque-v1";

/// Domain-separation prefix of the OPAQUE credential identifier (see [`credential_identifier`]).
const CREDENTIAL_ID_LABEL: &[u8] = b"unsaid/v1/opaque-credential";

/// Argon2id with the `kdf_v1` parameters, used as the OPAQUE key-stretching function.
///
/// It only configures opaque-ke's own `Ksf` implementation for `argon2::Argon2` (which stretches
/// the OPRF output with a fixed all-zero salt, as RFC 9807 allows: the OPRF output is already
/// unique per user and server). It adds no cryptography.
#[derive(Clone, Copy, Default)]
pub struct KdfV1Ksf;

impl Ksf for KdfV1Ksf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let params = Params::new(KDF_V1_M_KIB, KDF_V1_T, KDF_V1_P, None)
            .map_err(|_| InternalError::KsfError)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        <Argon2<'_> as Ksf>::hash(&argon2, input)
    }
}

/// The 64-byte OPAQUE session key both sides derive on success (SHA-512 output).
///
/// Secret: zeroized on drop, no `Debug` output, compare only with [`SessionKey::ct_eq`].
pub struct SessionKey(Zeroizing<Vec<u8>>);

impl SessionKey {
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }

    /// The raw key bytes. Never log them.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

/// Validates `pw_bytes` length (SPEC §5 step 3). Length is public, so branching is fine.
pub(crate) fn check_password(pw_bytes: &[u8]) -> Result<(), OpaqueError> {
    if pw_bytes.is_empty() || pw_bytes.len() > MAX_PASSWORD_BYTES {
        return Err(OpaqueError::InvalidInput);
    }
    Ok(())
}

/// Validates the realm and normalized username used as OPAQUE identifiers: non-empty and within
/// opaque-ke's `u16` length limit.
pub(crate) fn check_identity(realm: &str, username_norm: &str) -> Result<(), OpaqueError> {
    let ok = |s: &str| !s.is_empty() && s.len() <= usize::from(u16::MAX);
    if ok(realm) && ok(username_norm) {
        Ok(())
    } else {
        Err(OpaqueError::InvalidInput)
    }
}

/// OPAQUE identifiers bound into the envelope and the key exchange: `client = username_norm`,
/// `server = REALM`. The client therefore also authenticates the server's identity (SPEC §11
/// mutual authentication).
pub(crate) fn identifiers<'a>(realm: &'a str, username_norm: &'a str) -> Identifiers<'a> {
    Identifiers {
        client: Some(username_norm.as_bytes()),
        server: Some(realm.as_bytes()),
    }
}

/// OPAQUE `credential_identifier` (selects the per-user OPRF key):
///
/// ```text
/// b"unsaid/v1/opaque-credential"
///   || u32_le(len(REALM)) || REALM || u32_le(len(USERNAME_NORM)) || USERNAME_NORM
/// ```
///
/// Same framing as the Schnorr KDF salt (SPEC §6, D-022). Depends only on public values known
/// before the record lookup, so real and unknown users take the same path.
pub(crate) fn credential_identifier(realm: &str, username_norm: &str) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(CREDENTIAL_ID_LABEL.len() + 8 + realm.len() + username_norm.len());
    out.extend_from_slice(CREDENTIAL_ID_LABEL);
    for part in [realm.as_bytes(), username_norm.as_bytes()] {
        // check_identity bounds both lengths by u16::MAX, so this never saturates.
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Domain-separation prefix of a fake credential identifier (see [`fake_credential_identifier`]).
const FAKE_CREDENTIAL_ID_LABEL: &[u8] = b"unsaid/v1/opaque-fake-credential";

/// The credential identifier of a **fake** OPRF key (R4 C1, D-066):
///
/// ```text
/// b"unsaid/v1/opaque-fake-credential" || fake_id
/// ```
///
/// `fake_id` is the caller's secret per-name value (`HMAC-SHA256(server_secret,
/// "unsaid/opaque-fake-cred/" || username_norm)`). The label differs from
/// [`credential_identifier`]'s at byte 17, so no fake identifier equals a real one and no login
/// ever uses the key it selects.
pub(crate) fn fake_credential_identifier(fake_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FAKE_CREDENTIAL_ID_LABEL.len() + fake_id.len());
    out.extend_from_slice(FAKE_CREDENTIAL_ID_LABEL);
    out.extend_from_slice(fake_id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use opaque_ke::generic_array::typenum::U64;

    #[test]
    fn ksf_is_argon2id_with_kdf_v1_params() {
        let input = GenericArray::<u8, U64>::clone_from_slice(&[7u8; 64]);
        let got = KdfV1Ksf.hash(input).unwrap();

        // Independent computation straight from the argon2 crate: Argon2id v1.3,
        // m = 19456 KiB, t = 2, p = 1, zero salt, 64-byte output.
        let params = Params::new(19456, 2, 1, None).unwrap();
        let mut want = [0u8; 64];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(&[7u8; 64], &[0u8; 16], &mut want)
            .unwrap();
        assert_eq!(got.as_slice(), &want);
        assert_ne!(got.as_slice(), &[7u8; 64]);
    }

    #[test]
    fn credential_identifier_is_length_framed() {
        // "ab"+"c" and "a"+"bc" must not collide.
        assert_ne!(
            credential_identifier("ab", "c"),
            credential_identifier("a", "bc")
        );
        let id = credential_identifier("r", "u");
        let mut want = CREDENTIAL_ID_LABEL.to_vec();
        want.extend_from_slice(&[1, 0, 0, 0, b'r', 1, 0, 0, 0, b'u']);
        assert_eq!(id, want);
    }

    #[test]
    fn fake_credential_identifier_never_equals_a_real_one() {
        let fake = fake_credential_identifier(&[0x41; 32]);
        let mut want = FAKE_CREDENTIAL_ID_LABEL.to_vec();
        want.extend_from_slice(&[0x41; 32]);
        assert_eq!(fake, want);
        // The two labels diverge inside the shared prefix, so neither framing can produce the other.
        let real = credential_identifier("r", "u");
        assert!(!real.starts_with(FAKE_CREDENTIAL_ID_LABEL));
        assert!(!fake.starts_with(CREDENTIAL_ID_LABEL));
    }

    #[test]
    fn input_windows() {
        assert_eq!(check_password(b""), Err(OpaqueError::InvalidInput));
        assert_eq!(check_password(&[b'a'; 257]), Err(OpaqueError::InvalidInput));
        assert_eq!(check_password(&[b'a'; 256]), Ok(()));
        assert_eq!(check_identity("", "u"), Err(OpaqueError::InvalidInput));
        assert_eq!(check_identity("r", ""), Err(OpaqueError::InvalidInput));
        assert_eq!(check_identity("r", "u"), Ok(()));
    }

    #[test]
    fn session_key_debug_is_redacted() {
        let k = SessionKey::from_slice(&[0xAB; 64]);
        assert_eq!(format!("{k:?}"), "SessionKey(<redacted>)");
    }
}
