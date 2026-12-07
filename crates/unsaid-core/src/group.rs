//! Ristretto255 values: [`PublicKey`] `X`, [`Commitment`] `R`, [`Response`] `s`, [`SecretKey`] `x`
//! (SPEC §4, §6, §8.3).
//!
//! Decoding rules (SPEC §8.3): points must be canonical Ristretto255 encodings and not the
//! identity; scalars must be canonical (`Scalar::from_canonical_bytes`, never a reducing
//! constructor).

use core::fmt;

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::encoding::{FixedBytesVisitor, decode_array, encode};

/// Decodes a canonical, non-identity Ristretto255 point. Branches only on public data.
fn decode_point(bytes: [u8; 32]) -> Result<RistrettoPoint, Error> {
    let point = CompressedRistretto(bytes)
        .decompress()
        .ok_or(Error::NonCanonicalPoint)?;
    if point.is_identity() {
        return Err(Error::IdentityPoint);
    }
    Ok(point)
}

macro_rules! public_point {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy)]
        pub struct $name {
            point: RistrettoPoint,
            bytes: [u8; 32],
        }

        impl $name {
            /// Encoded length in bytes.
            pub const LEN: usize = 32;

            /// Decodes a canonical Ristretto255 encoding; rejects non-canonical encodings and
            /// the identity.
            pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
                decode_point(*bytes).map(|point| Self { point, bytes: *bytes })
            }

            /// Strict base64url decode followed by [`Self::from_bytes`].
            pub fn from_base64(s: &str) -> Result<Self, Error> {
                Self::from_bytes(&decode_array(s)?)
            }

            /// Wraps a computed point; rejects the identity.
            pub fn from_point(point: RistrettoPoint) -> Result<Self, Error> {
                if point.is_identity() {
                    return Err(Error::IdentityPoint);
                }
                Ok(Self { point, bytes: point.compress().to_bytes() })
            }

            /// The decoded point.
            pub const fn as_point(&self) -> &RistrettoPoint {
                &self.point
            }

            /// The canonical 32-byte encoding.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.bytes
            }

            /// base64url (no padding) encoding.
            pub fn to_base64(&self) -> String {
                encode(&self.bytes)
            }
        }

        // Encodings are canonical, so equal bytes ⇔ equal points.
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.bytes == other.bytes
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.to_base64())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_base64())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let bytes = deserializer.deserialize_str(FixedBytesVisitor::<32>::new())?;
                Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
            }
        }
    };
}

public_point!(
    /// A user's public key `X = x·G`: canonical, non-identity Ristretto255 point (SPEC §6, §7).
    PublicKey
);

public_point!(
    /// The prover's commitment `R = r·G`: canonical, non-identity Ristretto255 point (SPEC §8.2).
    Commitment
);

impl Commitment {
    /// `R = r·G` for the prover's nonce. The caller guarantees `r ≠ 0`, so `R` is never the
    /// identity in the prime-order group (the same argument as [`SecretKey::public_key`]).
    pub(crate) fn from_nonzero_nonce(r: &Scalar) -> Self {
        // Constant-time fixed-base multiply with the precomputed table (R1 M1).
        let point = RistrettoPoint::mul_base(r);
        Self {
            point,
            bytes: point.compress().to_bytes(),
        }
    }
}

/// The prover's response `s = r + c·x` (SPEC §8.2), a canonical scalar.
///
/// `s` is sent on the wire, but CLAUDE.md rule 3 forbids printing it, so `Debug` is redacted and
/// the value is zeroized on drop.
#[derive(Clone)]
pub struct Response(Scalar);

impl Response {
    /// Encoded length in bytes.
    pub const LEN: usize = 32;

    /// Decodes a canonical scalar; rejects values ≥ ℓ (no reduction).
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes))
            .map(Self)
            .ok_or(Error::NonCanonicalScalar)
    }

    /// Strict base64url decode followed by [`Self::from_bytes`].
    pub fn from_base64(s: &str) -> Result<Self, Error> {
        Self::from_bytes(&decode_array(s)?)
    }

    /// Wraps a computed scalar.
    pub const fn from_scalar(s: Scalar) -> Self {
        Self(s)
    }

    /// The scalar.
    pub const fn as_scalar(&self) -> &Scalar {
        &self.0
    }

    /// The canonical 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// base64url (no padding) encoding.
    pub fn to_base64(&self) -> String {
        encode(self.0.as_bytes())
    }
}

impl ConstantTimeEq for Response {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for Response {}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Response(<redacted>)")
    }
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for Response {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserializer.deserialize_str(FixedBytesVisitor::<32>::new())?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// A user's secret key `x` (SPEC §6): a non-zero scalar, zeroized on drop.
///
/// Deliberately has no serde support, no `Clone`, no byte accessor and a redacted `Debug`:
/// `x` never leaves the client process and is never logged (CLAUDE.md rules 3–4).
pub struct SecretKey(Scalar);

impl SecretKey {
    /// Wraps `x`; rejects zero (SPEC §6). The zero test uses `subtle`; branching on its
    /// public, negligible-probability result is allowed (SPEC §6, M15).
    ///
    /// `Scalar` is `Copy`: the caller should zeroize its own copy.
    pub fn from_scalar(x: Scalar) -> Result<Self, Error> {
        if bool::from(x.ct_eq(&Scalar::ZERO)) {
            return Err(Error::ZeroScalar);
        }
        Ok(Self(x))
    }

    /// `x` itself, for the prover only (SPEC §8.2; D-033 foresaw this crate-internal access).
    pub(crate) const fn as_scalar(&self) -> &Scalar {
        &self.0
    }

    /// `X = x·G`. Never the identity: `x ≠ 0` in a prime-order group.
    pub fn public_key(&self) -> PublicKey {
        // By reference, so `x` is not copied out (R1 M1); constant-time fixed-base multiply.
        let point = RistrettoPoint::mul_base(&self.0);
        PublicKey {
            point,
            bytes: point.compress().to_bytes(),
        }
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;

    /// ℓ = 2^252 + 27742317777372353535851937790883648493, little-endian.
    const ELL: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn sample_point() -> RistrettoPoint {
        RISTRETTO_BASEPOINT_POINT * Scalar::from(42u64)
    }

    #[test]
    fn point_round_trip() {
        let pk = PublicKey::from_point(sample_point()).unwrap();
        assert_eq!(PublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);
        assert_eq!(pk.as_point(), &sample_point());
        let r = Commitment::from_point(sample_point()).unwrap();
        assert_eq!(Commitment::from_base64(&r.to_base64()).unwrap(), r);
    }

    #[test]
    fn rejects_non_canonical_points() {
        // Non-canonical field encodings (≥ p or high bit set) and negative field elements,
        // the classes listed in RFC 9496 §4.3.1.
        let bad = [
            "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p itself
            "0100000000000000000000000000000000000000000000000000000000000000",
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for hex in bad {
            let bytes = hex32(hex);
            assert_eq!(
                PublicKey::from_bytes(&bytes),
                Err(Error::NonCanonicalPoint),
                "{hex}"
            );
            assert_eq!(
                Commitment::from_base64(&encode(&bytes)),
                Err(Error::NonCanonicalPoint),
                "{hex}"
            );
        }
        // A valid encoding with one bit flipped is not accepted as the same or any point.
        let mut flipped = *PublicKey::from_point(sample_point()).unwrap().as_bytes();
        flipped[31] |= 0x80;
        assert_eq!(
            PublicKey::from_bytes(&flipped),
            Err(Error::NonCanonicalPoint)
        );
    }

    #[test]
    fn rejects_identity_point() {
        assert_eq!(PublicKey::from_bytes(&[0; 32]), Err(Error::IdentityPoint));
        assert_eq!(Commitment::from_bytes(&[0; 32]), Err(Error::IdentityPoint));
        assert_eq!(
            PublicKey::from_base64(&encode(&[0; 32])),
            Err(Error::IdentityPoint)
        );
        assert_eq!(
            Commitment::from_point(RistrettoPoint::default()),
            Err(Error::IdentityPoint)
        );
        let json = format!("\"{}\"", encode(&[0; 32]));
        assert!(serde_json::from_str::<PublicKey>(&json).is_err());
    }

    #[test]
    fn point_wrong_length_and_bad_base64() {
        let good = PublicKey::from_point(sample_point()).unwrap().to_base64();
        assert_eq!(
            PublicKey::from_base64(&good[..42]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            PublicKey::from_base64(&format!("{good}A")),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            PublicKey::from_base64(&encode(&[1; 31])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            PublicKey::from_base64(&encode(&[1; 33])),
            Err(Error::InvalidLength)
        );
        let bad = format!("+{}", &good[1..]);
        assert_eq!(PublicKey::from_base64(&bad), Err(Error::InvalidBase64));
    }

    #[test]
    fn rejects_non_canonical_scalars() {
        let mut ell_plus_one = ELL;
        ell_plus_one[0] += 1;
        let mut high_bit = [0u8; 32];
        high_bit[31] = 0x80;
        for bytes in [ELL, ell_plus_one, [0xff; 32], high_bit] {
            assert!(matches!(
                Response::from_bytes(&bytes),
                Err(Error::NonCanonicalScalar)
            ));
            assert!(matches!(
                Response::from_base64(&encode(&bytes)),
                Err(Error::NonCanonicalScalar)
            ));
            let json = format!("\"{}\"", encode(&bytes));
            assert!(serde_json::from_str::<Response>(&json).is_err());
        }
        // ℓ − 1 and 0 are canonical.
        let mut ell_minus_one = ELL;
        ell_minus_one[0] -= 1;
        assert_eq!(
            Response::from_bytes(&ell_minus_one).unwrap().to_bytes(),
            ell_minus_one
        );
        assert!(Response::from_bytes(&[0; 32]).is_ok());
    }

    #[test]
    fn response_round_trip_and_wrong_length() {
        let s = Response::from_scalar(Scalar::from(7u64));
        let back = Response::from_base64(&s.to_base64()).unwrap();
        assert!(bool::from(back.ct_eq(&s)));
        assert_eq!(back.as_scalar(), &Scalar::from(7u64));
        let json = serde_json::to_string(&s).unwrap();
        assert!(bool::from(
            serde_json::from_str::<Response>(&json).unwrap().ct_eq(&s)
        ));
        assert!(matches!(
            Response::from_base64(&encode(&[0; 31])),
            Err(Error::InvalidLength)
        ));
        // Padded 32-byte encoding (44 chars): wrong length.
        assert!(matches!(
            Response::from_base64(&format!("{}=", encode(&[0; 32]))),
            Err(Error::InvalidLength)
        ));
        // 43 chars whose last is '=': right length, bad base64.
        assert!(matches!(
            Response::from_base64(&format!("{}=", "A".repeat(42))),
            Err(Error::InvalidBase64)
        ));
    }

    #[test]
    fn secret_key_rejects_zero() {
        assert!(matches!(
            SecretKey::from_scalar(Scalar::ZERO),
            Err(Error::ZeroScalar)
        ));
    }

    #[test]
    fn secret_key_public_key() {
        let x = Scalar::from(42u64);
        let sk = SecretKey::from_scalar(x).unwrap();
        assert_eq!(
            sk.public_key(),
            PublicKey::from_point(sample_point()).unwrap()
        );
    }

    #[test]
    fn debug_never_prints_secrets() {
        let sk = SecretKey::from_scalar(Scalar::from(42u64)).unwrap();
        assert_eq!(format!("{sk:?}"), "SecretKey(<redacted>)");
        let s = Response::from_scalar(Scalar::from(42u64));
        assert_eq!(format!("{s:?}"), "Response(<redacted>)");
        assert!(!format!("{s:#?}").contains(&s.to_base64()));
    }
}
