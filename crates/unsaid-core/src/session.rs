//! The session token carried in the session cookie (SPEC §8.5, §10.5).

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::encoding::{decode_into, encoded_len};

/// A 32-byte session token. The cookie value is its base64url encoding without padding
/// (43 characters, SPEC §8.5).
///
/// A bearer secret (CLAUDE.md rules 3–4): zeroized on drop, redacted `Debug`, constant-time
/// equality, no `Clone`, no serde (it travels only in the cookie header).
pub struct SessionToken([u8; 32]);

impl SessionToken {
    /// Length in bytes.
    pub const LEN: usize = 32;
    /// Length of the cookie value in characters.
    pub const ENCODED_LEN: usize = encoded_len(32);

    /// Wraps fresh random bytes. The caller should zeroize its own copy.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decodes a cookie value: strict base64url, exactly 43 characters. Decodes in place, so no
    /// unzeroized copy of the token is left behind.
    pub fn from_base64(s: &str) -> Result<Self, Error> {
        let mut token = Self([0u8; 32]);
        decode_into(s, &mut token.0)?;
        Ok(token)
    }

    /// The cookie value, zeroized when dropped.
    pub fn to_base64(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(Self::ENCODED_LEN));
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }

    /// The raw bytes, for hashing before storage (SPEC §4: SHA-256 token hashing). Do not log.
    pub const fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ConstantTimeEq for SessionToken {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl Drop for SessionToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SessionToken {}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::encode;

    #[test]
    fn cookie_value_round_trip() {
        let token = SessionToken::from_bytes([0x5A; 32]);
        let cookie = token.to_base64();
        assert_eq!(cookie.len(), 43);
        assert_eq!(SessionToken::ENCODED_LEN, 43);
        let back = SessionToken::from_base64(&cookie).unwrap();
        assert!(bool::from(back.ct_eq(&token)));
        assert_eq!(back.expose_bytes(), &[0x5A; 32]);
        assert!(!bool::from(back.ct_eq(&SessionToken::from_bytes([0; 32]))));
    }

    #[test]
    fn rejects_bad_cookie_values() {
        let good = encode(&[1; 32]);
        for (bad, err) in [
            (format!("{good}="), Error::InvalidLength),
            (good[..42].to_string(), Error::InvalidLength),
            (encode(&[1; 33]), Error::InvalidLength),
            (format!("/{}", &good[1..]), Error::InvalidBase64),
            (format!("{}B", "A".repeat(42)), Error::InvalidBase64),
        ] {
            assert!(
                matches!(SessionToken::from_base64(&bad), Err(e) if e == err),
                "{bad}"
            );
        }
    }

    #[test]
    fn debug_is_redacted() {
        let token = SessionToken::from_bytes([0x5A; 32]);
        let dbg = format!("{token:?}");
        assert_eq!(dbg, "SessionToken(<redacted>)");
        assert!(!dbg.contains(token.to_base64().as_str()));
    }
}
