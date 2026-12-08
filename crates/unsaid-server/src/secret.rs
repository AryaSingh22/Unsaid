//! `server_secret` and what is derived from it (SPEC §7.2, §10.2).

use core::fmt;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha512};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use unsaid_core::{NormalizedUsername, Salt};
use zeroize::Zeroizing;

use crate::error::{InternalFault, ServerError};
use crate::record::NormalizedEmail;

const FAKE_SALT_LABEL: &[u8] = b"unsaid/fake-salt/";
const FAKE_KEY_LABEL: &[u8] = b"unsaid/fake-key/";
const LOG_USER_LABEL: &[u8] = b"unsaid/log-user/";
const OPAQUE_FAKE_CRED_LABEL: &[u8] = b"unsaid/opaque-fake-cred/";

/// The 32-byte `server_secret` (SPEC §7.2). Never stored in the user DB.
///
/// Zeroized on drop; no `Clone`, no serde, redacted `Debug`, no accessor (CLAUDE.md rules 3–4).
pub struct ServerSecret(Zeroizing<[u8; 32]>);

impl ServerSecret {
    /// Length in bytes.
    pub const LEN: usize = 32;

    /// Takes ownership of the secret bytes (loaded from the environment, a secret file or a KMS).
    /// The caller should wipe its own copy.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// `HMAC-SHA256(server_secret, "unsaid/fake-salt/" || username_norm)[0..16]` (SPEC §10.2):
    /// the stable fake salt of an unknown username.
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] only if HMAC refuses the key, which it never does for a
    /// 32-byte key.
    pub fn fake_salt(&self, username: &NormalizedUsername) -> Result<Salt, ServerError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(FAKE_SALT_LABEL);
        mac.update(username.as_bytes());
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        let (head, _) = out
            .split_first_chunk::<16>()
            .ok_or(ServerError::Internal(InternalFault::Invariant))?;
        Ok(Salt::from_bytes(*head))
    }

    /// `HMAC-SHA256(server_secret, "unsaid/log-user/" || username_norm)` (SPEC §10.6, D-029):
    /// the user reference for every pre-auth log event, computed whether or not the user exists,
    /// so a log reader cannot tell which usernames exist. Without `server_secret` the reference
    /// cannot be linked to a username, even by guessing names.
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] only if HMAC refuses the key (never, see above).
    pub fn log_user_ref(&self, username: &NormalizedUsername) -> Result<[u8; 32], ServerError> {
        self.log_ref(username.as_bytes())
    }

    /// `HMAC-SHA256(server_secret, "unsaid/log-user/" || email_norm)`: the user reference of a
    /// `password/reset/request` log event (SPEC §10.6: "email for reset requests"), computed
    /// whether or not the address belongs to an account.
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] only if HMAC refuses the key (never, see above).
    pub fn log_email_ref(&self, email: &NormalizedEmail) -> Result<[u8; 32], ServerError> {
        self.log_ref(email.as_str().as_bytes())
    }

    /// `HMAC-SHA256(server_secret, "unsaid/opaque-fake-cred/" || username_norm)` (SPEC §11,
    /// R4 C1, D-066): the per-name value behind the fake OPRF key `/opaque/register/start` uses
    /// for a taken name, so that route is no oracle for the account's real login key. Stable, so
    /// repeated queries for one name look alike; without `server_secret` it cannot be linked to
    /// the name. Zeroized on drop.
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] only if HMAC refuses the key (never, see above).
    pub fn opaque_fake_credential_id(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Zeroizing<[u8; 32]>, ServerError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(OPAQUE_FAKE_CRED_LABEL);
        mac.update(username.as_bytes());
        Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
    }

    fn log_ref(&self, value: &[u8]) -> Result<[u8; 32], ServerError> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(LOG_USER_LABEL);
        mac.update(value);
        Ok(mac.finalize().into_bytes().into())
    }

    /// `X_dummy = RistrettoPoint::from_uniform_bytes(HMAC-SHA512(server_secret,
    /// "unsaid/fake-key/" || username_norm))` (SPEC §10.2): the key an unknown username's proof
    /// is verified against. Nobody, including holders of `server_secret`, knows its discrete log.
    ///
    /// The identity (probability 2⁻²⁵²) is replaced by the base point with a constant-time
    /// select, so the result is always a valid key and no input takes a different path
    /// (R1 hand-off). The unknown-user path always fails anyway (SPEC §10.2).
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] only if HMAC refuses the key (never, see above).
    pub fn dummy_key(&self, username: &NormalizedUsername) -> Result<RistrettoPoint, ServerError> {
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(FAKE_KEY_LABEL);
        mac.update(username.as_bytes());
        let wide: [u8; 64] = mac.finalize().into_bytes().into();
        Ok(non_identity(RistrettoPoint::from_uniform_bytes(&wide)))
    }
}

/// `p`, or the base point if `p` is the identity; constant time.
fn non_identity(p: RistrettoPoint) -> RistrettoPoint {
    let is_identity = p.ct_eq(&RistrettoPoint::identity());
    RistrettoPoint::conditional_select(&p, &RISTRETTO_BASEPOINT_POINT, is_identity)
}

impl fmt::Debug for ServerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerSecret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unsaid_core::normalize_username;

    fn user(s: &str) -> NormalizedUsername {
        normalize_username(s).unwrap()
    }

    #[test]
    fn fake_salt_matches_spec_formula() {
        let secret = ServerSecret::from_bytes([7; 32]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[7; 32]).unwrap();
        mac.update(b"unsaid/fake-salt/alice");
        let full = mac.finalize().into_bytes();
        assert_eq!(
            secret
                .fake_salt(&user("alice"))
                .unwrap()
                .as_bytes()
                .as_slice(),
            &full[..16]
        );
    }

    #[test]
    fn derivations_are_stable_and_separated() {
        let a = ServerSecret::from_bytes([1; 32]);
        let b = ServerSecret::from_bytes([2; 32]);
        let (alice, bob) = (user("alice"), user("bob"));
        assert_eq!(a.fake_salt(&alice).unwrap(), a.fake_salt(&alice).unwrap());
        assert_eq!(
            a.fake_salt(&user("ALICE")).unwrap(),
            a.fake_salt(&alice).unwrap()
        );
        assert_ne!(a.fake_salt(&alice).unwrap(), a.fake_salt(&bob).unwrap());
        assert_ne!(a.fake_salt(&alice).unwrap(), b.fake_salt(&alice).unwrap());
        assert_eq!(a.dummy_key(&alice).unwrap(), a.dummy_key(&alice).unwrap());
        assert_ne!(a.dummy_key(&alice).unwrap(), a.dummy_key(&bob).unwrap());
        assert_ne!(a.dummy_key(&alice).unwrap(), b.dummy_key(&alice).unwrap());
        assert_ne!(a.dummy_key(&alice).unwrap(), RistrettoPoint::identity());
    }

    #[test]
    fn log_user_ref_matches_spec_formula() {
        let secret = ServerSecret::from_bytes([9; 32]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[9; 32]).unwrap();
        mac.update(b"unsaid/log-user/alice");
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(secret.log_user_ref(&user("Alice")).unwrap(), full);
        // Domain-separated from the fake salt, and keyed.
        assert_ne!(
            &secret.log_user_ref(&user("alice")).unwrap()[..16],
            secret
                .fake_salt(&user("alice"))
                .unwrap()
                .as_bytes()
                .as_slice()
        );
        assert_ne!(
            secret.log_user_ref(&user("alice")).unwrap(),
            ServerSecret::from_bytes([8; 32])
                .log_user_ref(&user("alice"))
                .unwrap()
        );
    }

    #[test]
    fn opaque_fake_credential_id_matches_spec_formula() {
        let secret = ServerSecret::from_bytes([5; 32]);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&[5; 32]).unwrap();
        mac.update(b"unsaid/opaque-fake-cred/alice");
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(
            *secret.opaque_fake_credential_id(&user("Alice")).unwrap(),
            full
        );
        // Per name, keyed, and separated from the log reference.
        assert_ne!(
            *secret.opaque_fake_credential_id(&user("alice")).unwrap(),
            *secret.opaque_fake_credential_id(&user("bob")).unwrap()
        );
        assert_ne!(
            *secret.opaque_fake_credential_id(&user("alice")).unwrap(),
            *ServerSecret::from_bytes([6; 32])
                .opaque_fake_credential_id(&user("alice"))
                .unwrap()
        );
        assert_ne!(
            *secret.opaque_fake_credential_id(&user("alice")).unwrap(),
            secret.log_user_ref(&user("alice")).unwrap()
        );
    }

    #[test]
    fn dummy_key_matches_spec_formula() {
        let secret = ServerSecret::from_bytes([3; 32]);
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(&[3; 32]).unwrap();
        mac.update(b"unsaid/fake-key/alice");
        let wide: [u8; 64] = mac.finalize().into_bytes().into();
        assert_eq!(
            secret.dummy_key(&user("alice")).unwrap(),
            RistrettoPoint::from_uniform_bytes(&wide)
        );
    }

    #[test]
    fn identity_is_replaced_by_the_base_point() {
        assert_eq!(
            non_identity(RistrettoPoint::identity()),
            RISTRETTO_BASEPOINT_POINT
        );
        let p = RISTRETTO_BASEPOINT_POINT + RISTRETTO_BASEPOINT_POINT;
        assert_eq!(non_identity(p), p);
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(
            format!("{:?}", ServerSecret::from_bytes([0xAB; 32])),
            "ServerSecret(<redacted>)"
        );
    }
}
