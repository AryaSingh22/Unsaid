//! Email verification (SPEC §9.1, D-028, D-050): the token, its stored hash, and the one mail
//! every `register` queues.
//!
//! A token is 32 bytes from the OS RNG. Only its SHA-256 is stored; the token itself exists in
//! memory only until the mail is built, travels only in the URL fragment of the emailed link,
//! and comes back once in `POST /verify {token}`. [`VerificationToken`] is zeroized on drop and
//! its `Debug` is redacted (CLAUDE.md rules 3–4).

use core::fmt;

use sha2::{Digest, Sha256};
use unsaid_core::NormalizedUsername;
use unsaid_core::encoding::{decode_array, encode};
use zeroize::{Zeroize, Zeroizing};

use crate::record::NormalizedEmail;

/// How long a `pending_verification` record and its token live (SPEC §9.1: 24 h).
pub const PENDING_TTL_SECS: u64 = 24 * 60 * 60;

/// The most registration mails (any [`RegistrationMail`] kind) one address gets per window
/// (SPEC §10.4, R3 I4, D-059: 3). Further `register` requests for it queue nothing and still
/// answer `202`.
pub const REGISTRATION_MAILS_PER_WINDOW: u32 = 3;

/// The registration mail window (SPEC §10.4: one hour). A window starts at the first request
/// for an address after the previous window ended.
pub const REGISTRATION_MAIL_WINDOW_SECS: u64 = 60 * 60;

/// An email verification token: 32 random bytes, base64url (43 chars) in the link and in
/// `POST /verify`. Zeroized on drop; redacted `Debug`; no `Clone`, no serde.
pub struct VerificationToken([u8; 32]);

impl VerificationToken {
    /// Length in bytes.
    pub const LEN: usize = 32;

    /// Wraps fresh output of the system RNG. The caller should wipe its own copy.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Strict base64url decode of exactly 32 bytes (no padding, canonical trailing bits).
    ///
    /// # Errors
    /// The core decoder's [`unsaid_core::Error`].
    pub fn from_base64(s: &str) -> Result<Self, unsaid_core::Error> {
        let bytes = Zeroizing::new(decode_array::<32>(s)?);
        Ok(Self(*bytes))
    }

    /// base64url (no padding), wiped on drop.
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(&self.0))
    }

    /// SHA-256 of the token bytes: the only form that is stored.
    pub fn hash(&self) -> VerificationTokenHash {
        VerificationTokenHash(Sha256::digest(self.0).into())
    }
}

impl Drop for VerificationToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for VerificationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerificationToken(<redacted>)")
    }
}

/// SHA-256 of a [`VerificationToken`]: the stored lookup key. Not a secret on its own (the
/// token cannot be recovered from it), so it is `Copy` and printable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerificationTokenHash([u8; 32]);

impl VerificationTokenHash {
    /// The raw hash.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// base64url (no padding), as stored.
    pub fn to_base64(&self) -> String {
        encode(&self.0)
    }
}

/// The one mail a `register` queues (SPEC §9.1, §10.3, D-050). Always addressed to the email in
/// the request, never to anyone else; which variant it is must never change the response, its
/// headers, its timing or the log line.
#[derive(Debug)]
pub enum RegistrationMail {
    /// The record was created (or replaced a pending one): the verification link.
    Verify {
        /// The address to verify.
        to: NormalizedEmail,
        /// The username being registered, so the mailbox owner can tell whose registration it is.
        username: NormalizedUsername,
        /// The token for the link fragment (`https://app/verify#t=<token>`).
        token: VerificationToken,
    },
    /// The address already belongs to an active or locked account: "someone tried to register
    /// with your address".
    AccountExists {
        /// The account's address.
        to: NormalizedEmail,
    },
    /// The address is free but the username is held by another record.
    UsernameTaken {
        /// The registrant's address.
        to: NormalizedEmail,
        /// The username that was not available.
        username: NormalizedUsername,
    },
}

impl RegistrationMail {
    /// The recipient: always the email of the request.
    pub const fn to(&self) -> &NormalizedEmail {
        match self {
            Self::Verify { to, .. }
            | Self::AccountExists { to }
            | Self::UsernameTaken { to, .. } => to,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trip_hash_and_redaction() {
        let t = VerificationToken::from_bytes([7; 32]);
        let b64 = t.to_base64();
        assert_eq!(b64.len(), 43);
        let back = VerificationToken::from_base64(&b64).unwrap();
        assert_eq!(back.hash(), t.hash());
        // SHA-256 of 32 bytes of 0x07, base64url.
        let expected: [u8; 32] = Sha256::digest([7u8; 32]).into();
        assert_eq!(t.hash().as_bytes(), &expected);
        let dbg = format!("{t:?}");
        assert!(!dbg.contains(b64.as_str()), "{dbg}");
        assert!(dbg.contains("redacted"));
    }

    #[test]
    fn token_decoding_is_strict() {
        let good = VerificationToken::from_bytes([0; 32]).to_base64();
        for bad in [
            String::new(),
            good[..42].to_owned(),
            format!("{}=", good.as_str()),
            format!("{}A", good.as_str()),
            // Non-canonical trailing bits.
            format!("{}B", &good[..42]),
            good.replace('A', "+"),
        ] {
            assert!(VerificationToken::from_base64(&bad).is_err(), "{bad}");
        }
    }
}
