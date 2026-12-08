//! The bcrypt digest `h` of `schnorr-bcrypt-wrap-v1` (SPEC §9.6 "instant wrapping", D-055).
//!
//! A wrapped record keeps no password hash: its key is derived from `h`, the raw 23-byte bcrypt
//! digest of the legacy hash, so at login the client recomputes `h` from the password as typed
//! and continues as SPEC §8.2 with `h` as the KDF input ([`crate::derive_wrapped_keypair`]).
//! After wrapping, `h` is **login-equivalent**: [`BcryptDigest`] is zeroized on drop, has a
//! redacted `Debug` and no `Clone` (CLAUDE.md rules 3–4).
//!
//! bcrypt itself comes from the `bcrypt` crate without default features (D-054): only its raw
//! EksBlowfish function `bcrypt(cost, salt, input) -> [u8; 24]`. The NUL terminator and the
//! 72-byte truncation of the reference implementation are applied here, so that function's
//! preconditions (cost below 32, 1–72 input bytes) hold by construction and nothing can panic.
//! `unsaid-server` checks `legacy/login` passwords with the same function (SPEC §9.6 lazy path).

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// Lowest accepted bcrypt cost (bcrypt's own minimum).
pub const BCRYPT_MIN_COST: u32 = 4;

/// Highest accepted bcrypt cost: SPEC §6 "Wrap mode: the client also requires
/// `4 ≤ bcrypt.cost ≤ 16`" (D-021), so a server cannot make a client run an unbounded bcrypt.
pub const BCRYPT_MAX_COST: u32 = 16;

/// bcrypt reads at most this many key bytes (the password and its NUL terminator).
const BCRYPT_MAX_KEY: usize = 72;

/// The raw 23-byte bcrypt digest `h` (SPEC §9.6): the last 31 characters of a modular-crypt
/// string, decoded. In wrap mode it is the KDF input, so it is login-equivalent: zeroized on
/// drop, redacted `Debug`, no `Clone`, no serde.
pub struct BcryptDigest(Zeroizing<[u8; 23]>);

impl BcryptDigest {
    /// Length in bytes.
    pub const LEN: usize = 23;

    /// Wraps digest bytes (for example decoded from a stored hash by the migration tool). The
    /// caller should wipe its own copy.
    pub fn from_bytes(bytes: [u8; 23]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The digest bytes, for the KDF.
    pub(crate) fn as_bytes(&self) -> &[u8; 23] {
        &self.0
    }

    /// Constant-time comparison with stored digest bytes (the `legacy/login` check).
    pub fn ct_eq_bytes(&self, other: &[u8; 23]) -> Choice {
        self.0.as_slice().ct_eq(other.as_slice())
    }
}

impl fmt::Debug for BcryptDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BcryptDigest(<redacted>)")
    }
}

/// `h = bcrypt(password, cost, salt)`, truncated to the 23 bytes a modular-crypt string stores.
///
/// `password` is the raw bytes as typed, **not** normalized (SPEC §5 exception, §9.6): legacy
/// hashes were computed over them. As in the reference implementation, bcrypt reads the bytes
/// plus a NUL terminator, cut at 72 bytes, so bytes past the 72nd make no difference.
///
/// # Errors
/// [`Error::BcryptCostOutOfRange`] if `cost` is outside
/// [`BCRYPT_MIN_COST`]`..=`[`BCRYPT_MAX_COST`]; nothing is computed then.
pub fn bcrypt_digest(password: &[u8], cost: u32, salt: &[u8; 16]) -> Result<BcryptDigest, Error> {
    if !(BCRYPT_MIN_COST..=BCRYPT_MAX_COST).contains(&cost) {
        return Err(Error::BcryptCostOutOfRange);
    }
    let mut key = Zeroizing::new([0u8; BCRYPT_MAX_KEY]);
    let n = password.len().min(BCRYPT_MAX_KEY);
    if let (Some(dst), Some(src)) = (key.get_mut(..n), password.get(..n)) {
        dst.copy_from_slice(src);
    }
    // `n + 1` bytes: the password and its NUL, unless that would exceed 72 (always ≥ 1).
    let used = (n + 1).min(BCRYPT_MAX_KEY);
    let input = key.get(..used).unwrap_or(&[0]);
    let mut out = Zeroizing::new(bcrypt::bcrypt(cost, *salt, input));
    let mut h = [0u8; BcryptDigest::LEN];
    if let Some(src) = out.get(..BcryptDigest::LEN) {
        h.copy_from_slice(src);
    }
    out.zeroize();
    let digest = BcryptDigest::from_bytes(h);
    h.zeroize();
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An arbitrary salt. The published modular-crypt vectors are checked end to end in
    /// `unsaid-server`'s `legacy.rs`, which parses them.
    const SALT: [u8; 16] = [
        0x18, 0x68, 0x6d, 0x8e, 0xb2, 0x96, 0xc7, 0xe1, 0x5c, 0xf6, 0xf1, 0xa2, 0x61, 0x7d, 0x07,
        0x41,
    ];

    fn digest_of(pw: &[u8], cost: u32, salt: &[u8; 16]) -> [u8; 23] {
        *bcrypt_digest(pw, cost, salt).unwrap().as_bytes()
    }

    #[test]
    fn matches_the_reference_function() {
        // The crate's own hash of the same input: our NUL and truncation handling is the
        // reference's (`bcrypt::hash_with_salt` is not built without default features, so the
        // raw function is called with the NUL appended by hand).
        let mut input = b"correctbatteryhorsestapler".to_vec();
        input.push(0);
        let reference = bcrypt::bcrypt(4, SALT, &input);
        assert_eq!(
            digest_of(b"correctbatteryhorsestapler", 4, &SALT),
            reference[..23]
        );
        assert_ne!(
            digest_of(b"correctbatteryhorsestaple", 4, &SALT),
            reference[..23]
        );
    }

    #[test]
    fn truncates_at_72_bytes_and_accepts_empty() {
        let long = [b'a'; 100];
        assert_eq!(digest_of(&long, 4, &SALT), digest_of(&long[..72], 4, &SALT));
        assert_ne!(
            digest_of(&long[..72], 4, &SALT),
            digest_of(&long[..71], 4, &SALT)
        );
        // Empty is bcrypt of a lone NUL; the client refuses empty passwords before this.
        let _ = digest_of(b"", 4, &SALT);
    }

    #[test]
    fn cost_window() {
        for bad in [0, 3, 17, 31, 32, u32::MAX] {
            assert_eq!(
                bcrypt_digest(b"pw", bad, &SALT).unwrap_err(),
                Error::BcryptCostOutOfRange
            );
        }
        assert!(bcrypt_digest(b"pw", BCRYPT_MIN_COST, &SALT).is_ok());
    }

    #[test]
    fn digest_is_redacted_and_compares_in_constant_time() {
        let d = bcrypt_digest(b"pw", 4, &SALT).unwrap();
        assert_eq!(format!("{d:?}"), "BcryptDigest(<redacted>)");
        let bytes = *d.as_bytes();
        assert!(bool::from(d.ct_eq_bytes(&bytes)));
        let mut other = bytes;
        other[22] ^= 1;
        assert!(!bool::from(d.ct_eq_bytes(&other)));
    }
}
