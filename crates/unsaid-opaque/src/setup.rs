//! `opaque_server_setup` (SPEC §7.2): OPRF seed + server static keypair + dummy public key.

use core::fmt;

use opaque_ke::ServerSetup;
use zeroize::Zeroizing;

use crate::codec::{decode_exact, zeroizing_copy};
use crate::error::OpaqueError;
use crate::suite::UnsaidOpaqueV1;
use crate::{CryptoRng, RngCore};

/// The server's long-term OPAQUE secret. Generated once ([`OpaqueServerSetup::generate`]),
/// stored as a server secret (env / secret file / KMS), **never** in the user DB, and loaded at
/// start-up with [`OpaqueServerSetup::from_bytes`].
///
/// It has no useful `Debug` output and must never be logged (CLAUDE.md rule 3).
pub struct OpaqueServerSetup(pub(crate) ServerSetup<UnsaidOpaqueV1>);

impl OpaqueServerSetup {
    /// Serialized length in bytes (64-byte OPRF seed, 32-byte private key, 32-byte dummy public
    /// key).
    pub const LEN: usize = 128;

    /// Generates a fresh setup from a cryptographic RNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(ServerSetup::new(rng))
    }

    /// Loads a setup from its secret bytes. Strict: exactly [`Self::LEN`] bytes in canonical form.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OpaqueError> {
        decode_exact(bytes, ServerSetup::<UnsaidOpaqueV1>::deserialize, |s| {
            zeroizing_copy(s.serialize())
        })
        .map(Self)
    }

    /// Secret bytes for storage in the secret store. Zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        zeroizing_copy(self.0.serialize())
    }
}

impl fmt::Debug for OpaqueServerSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueServerSetup(<redacted>)")
    }
}
