//! Public fixed-size random values: [`Salt`], [`ChallengeId`], [`Nonce`] (SPEC §7, §8.4).
//!
//! None of these is secret, so they are `Copy` and their `Debug` shows the base64url form.

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Error;
use crate::encoding::{FixedBytesVisitor, decode_array, encode};

macro_rules! public_bytes {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Length in bytes.
            pub const LEN: usize = $len;

            /// Wraps raw bytes (e.g. fresh output of the system RNG).
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Strict base64url (no padding) decode; the input must encode exactly
            #[doc = concat!(stringify!($len), " bytes.")]
            pub fn from_base64(s: &str) -> Result<Self, Error> {
                decode_array(s).map(Self)
            }

            /// base64url (no padding) encoding.
            pub fn to_base64(&self) -> String {
                encode(&self.0)
            }
        }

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
                deserializer
                    .deserialize_str(FixedBytesVisitor::<$len>::new())
                    .map(Self)
            }
        }
    };
}

public_bytes!(
    /// Per-record KDF salt: 16 random bytes (SPEC §6, §7).
    Salt,
    16
);

public_bytes!(
    /// Login/change challenge identifier: 16 random bytes (SPEC §8.4).
    ChallengeId,
    16
);

public_bytes!(
    /// Server challenge nonce: 32 random bytes, enters the transcript (SPEC §8.1, §8.4).
    Nonce,
    32
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_round_trip() {
        let salt = Salt::from_bytes([1; 16]);
        assert_eq!(salt.to_base64().len(), 22);
        assert_eq!(Salt::from_base64(&salt.to_base64()), Ok(salt));

        let id = ChallengeId::from_bytes([2; 16]);
        assert_eq!(ChallengeId::from_base64(&id.to_base64()), Ok(id));

        let nonce = Nonce::from_bytes([3; 32]);
        assert_eq!(nonce.to_base64().len(), 43);
        assert_eq!(Nonce::from_base64(&nonce.to_base64()), Ok(nonce));
    }

    #[test]
    fn wrong_lengths() {
        assert_eq!(
            Salt::from_base64(&encode(&[0; 15])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Salt::from_base64(&encode(&[0; 17])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Salt::from_base64(&encode(&[0; 32])),
            Err(Error::InvalidLength)
        );
        assert_eq!(ChallengeId::from_base64(""), Err(Error::InvalidLength));
        assert_eq!(
            Nonce::from_base64(&encode(&[0; 16])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Nonce::from_base64(&encode(&[0; 31])),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            Nonce::from_base64(&encode(&[0; 33])),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn bad_base64() {
        let mut s = Salt::from_bytes([0; 16]).to_base64();
        s.replace_range(0..1, "+");
        assert_eq!(Salt::from_base64(&s), Err(Error::InvalidBase64));
        // 16 bytes → 22 chars; last char has 4 trailing zero bits. "AAA...B" sets one.
        let s = format!("{}B", "A".repeat(21));
        assert_eq!(Salt::from_base64(&s), Err(Error::InvalidBase64));
    }

    #[test]
    fn serde_json() {
        let nonce = Nonce::from_bytes([0xAB; 32]);
        let json = serde_json::to_string(&nonce).unwrap();
        assert_eq!(json, format!("\"{}\"", nonce.to_base64()));
        assert_eq!(serde_json::from_str::<Nonce>(&json).unwrap(), nonce);

        // Escaped JSON strings still decode (serde_json hands an owned str to visit_str).
        let escaped = format!(
            "\"\\u0041{}\"",
            &ChallengeId::from_bytes([0; 16]).to_base64()[1..]
        );
        assert_eq!(
            serde_json::from_str::<ChallengeId>(&escaped).unwrap(),
            ChallengeId::from_bytes([0; 16])
        );

        for bad in [
            "\"\"",
            "\"AAAA\"",
            "123",
            "null",
            "[0,1,2]",
            "\"AAAAAAAAAAAAAAAAAAAAAA==\"",
        ] {
            assert!(serde_json::from_str::<Salt>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_shows_base64() {
        let id = ChallengeId::from_bytes([0; 16]);
        assert_eq!(
            format!("{id:?}"),
            format!("ChallengeId({})", id.to_base64())
        );
    }
}
