//! Strict base64url without padding (RFC 4648 §5), the only byte encoding in JSON and in the
//! database (SPEC §7, §8.5).
//!
//! Decoding rejects padding, the standard alphabet's `+` and `/`, whitespace, any other byte
//! outside the alphabet, and non-zero trailing bits, so every byte string has exactly one
//! accepted encoding.

use core::fmt;
use core::marker::PhantomData;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::Error;

/// Encodes `bytes` as base64url without padding.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Length of the unpadded base64url encoding of `n` bytes (16 → 22, 32 → 43, 64 → 86).
pub const fn encoded_len(n: usize) -> usize {
    (n * 4).div_ceil(3)
}

/// Decodes strict base64url without padding into a new vector.
///
/// For fixed-size values use [`decode_array`] or the typed decoders, which check the length
/// before decoding.
pub fn decode(s: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::InvalidBase64)
}

/// Decodes strict base64url without padding that must encode exactly `N` bytes.
pub fn decode_array<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    decode_into(s, &mut out)?;
    Ok(out)
}

/// Decodes into `out`, which must be filled exactly. No heap allocation, so a secret can be
/// decoded straight into its zeroizing home. On error `out` may hold partial data; the caller
/// owns its cleanup.
pub(crate) fn decode_into(s: &str, out: &mut [u8]) -> Result<(), Error> {
    if s.len() != encoded_len(out.len()) {
        return Err(Error::InvalidLength);
    }
    let written = URL_SAFE_NO_PAD
        .decode_slice(s, out)
        .map_err(|_| Error::InvalidBase64)?;
    if written != out.len() {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// serde visitor for a base64url string that encodes exactly `N` bytes. Checks the length
/// before decoding and does not allocate.
pub(crate) struct FixedBytesVisitor<const N: usize>(PhantomData<[u8; N]>);

impl<const N: usize> FixedBytesVisitor<N> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<const N: usize> serde::de::Visitor<'_> for FixedBytesVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a base64url string without padding encoding {N} bytes")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        decode_array(v).map_err(E::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_lengths() {
        assert_eq!(encoded_len(16), 22);
        assert_eq!(encoded_len(32), 43);
        assert_eq!(encoded_len(64), 86);
        for n in 0..100 {
            assert_eq!(encode(&vec![0xA5; n]).len(), encoded_len(n));
        }
    }

    #[test]
    fn round_trip() {
        for n in 0..70u8 {
            let bytes: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(decode(&encode(&bytes)).unwrap(), bytes);
        }
        let arr = [7u8; 32];
        assert_eq!(decode_array::<32>(&encode(&arr)).unwrap(), arr);
    }

    #[test]
    fn rejects_padding() {
        // 32 bytes padded: 43 chars + "=".
        let padded = format!("{}=", encode(&[1u8; 32]));
        assert_eq!(decode(&padded), Err(Error::InvalidBase64));
        assert_eq!(decode("AA=="), Err(Error::InvalidBase64));
        assert_eq!(decode_array::<32>(&padded), Err(Error::InvalidLength));
    }

    #[test]
    fn rejects_standard_alphabet_and_junk() {
        let good = encode(&[0u8; 32]);
        for bad in ['+', '/', ' ', '\n', '.', '=', '\0'] {
            let mut s = good.clone();
            s.replace_range(5..6, &bad.to_string());
            assert_eq!(decode(&s), Err(Error::InvalidBase64), "char {bad:?}");
            assert_eq!(
                decode_array::<32>(&s),
                Err(Error::InvalidBase64),
                "char {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_non_ascii_of_right_byte_length() {
        // "é" is two UTF-8 bytes: 41 ASCII chars + "é" = 43 bytes.
        let s = format!("{}é", "A".repeat(41));
        assert_eq!(s.len(), 43);
        assert_eq!(decode_array::<32>(&s), Err(Error::InvalidBase64));
    }

    #[test]
    fn rejects_non_zero_trailing_bits() {
        // 32 bytes → 43 chars; the last char carries 4 data bits and 2 trailing zero bits.
        let good = encode(&[0u8; 32]);
        assert!(good.ends_with('A'));
        let bad = format!("{}B", &good[..42]);
        assert_eq!(decode(&bad), Err(Error::InvalidBase64));
        assert_eq!(decode_array::<32>(&bad), Err(Error::InvalidBase64));
        // 1 byte → 2 chars; "AB" has non-zero trailing bits.
        assert_eq!(decode("AB"), Err(Error::InvalidBase64));
    }

    #[test]
    fn rejects_wrong_lengths() {
        for n in [0usize, 1, 31, 33, 64] {
            assert_eq!(
                decode_array::<32>(&encode(&vec![0u8; n])),
                Err(Error::InvalidLength),
                "{n} bytes"
            );
        }
        // Impossible unpadded length (len % 4 == 1).
        assert_eq!(decode("A"), Err(Error::InvalidBase64));
        assert_eq!(decode_array::<0>(""), Ok([]));
    }
}
