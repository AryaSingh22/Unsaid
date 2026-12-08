//! `server_secret` and what is derived from it (SPEC §7.2, §10.2).

use core::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::traits::Identity;
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use sha2::{Sha256, Sha512};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use unsaid_core::{NormalizedUsername, Salt};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AuthFault, InternalFault, ServerError};
use crate::record::NormalizedEmail;

const FAKE_SALT_LABEL: &[u8] = b"unsaid/fake-salt/";
const FAKE_KEY_LABEL: &[u8] = b"unsaid/fake-key/";
const LOG_USER_LABEL: &[u8] = b"unsaid/log-user/";
const OPAQUE_FAKE_CRED_LABEL: &[u8] = b"unsaid/opaque-fake-cred/";
const OPAQUE_STATE_KEY_LABEL: &[u8] = b"unsaid/opaque-state-key/v1";

/// Bytes a sealed OPAQUE login state adds to the state: a 24-byte random nonce before it and a
/// 16-byte Poly1305 tag after it (R4 I1, D-067).
pub const SEALED_STATE_OVERHEAD: usize = 24 + 16;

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
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_slice())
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
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(OPAQUE_FAKE_CRED_LABEL);
        mac.update(username.as_bytes());
        Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
    }

    /// The XChaCha20-Poly1305 cipher keyed with
    /// `HMAC-SHA256(server_secret, "unsaid/opaque-state-key/v1")` (R4 I1, D-067). The derived key
    /// and its copy are wiped here; the cipher wipes its own copy on drop.
    fn opaque_state_cipher(&self) -> Result<XChaCha20Poly1305, ServerError> {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_slice())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        mac.update(OPAQUE_STATE_KEY_LABEL);
        let derived: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
        let mut key = Key::default();
        key.copy_from_slice(derived.as_slice());
        let cipher = XChaCha20Poly1305::new(&key);
        key.as_mut_slice().zeroize();
        Ok(cipher)
    }

    /// Seals a server OPAQUE login state for the challenge store (R4 I1, D-067):
    /// `nonce (24) || XChaCha20-Poly1305(key, nonce, aad, state) || tag (16)`, with a fresh random
    /// nonce and the key derived from `server_secret` (see `opaque_state_cipher`). `aad` binds the
    /// state to its challenge (id, purpose, username, record revision): whoever can read the store
    /// learns nothing from it (the expected client MAC included), and a state moved to another
    /// challenge does not open.
    ///
    /// # Errors
    /// [`InternalFault::Invariant`] if HMAC refuses the key or the cipher refuses the length
    /// (neither happens for a 32-byte key and a state far below 256 GiB).
    pub fn seal_opaque_state<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        aad: &[u8],
        state: &[u8],
    ) -> Result<Vec<u8>, ServerError> {
        let cipher = self.opaque_state_cipher()?;
        let mut nonce = XNonce::default();
        rng.fill_bytes(nonce.as_mut_slice());
        let mut out = Vec::with_capacity(state.len() + SEALED_STATE_OVERHEAD);
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(state);
        let body = out
            .get_mut(nonce.len()..)
            .ok_or(ServerError::Internal(InternalFault::Invariant))?;
        let tag = cipher
            .encrypt_inout_detached(&nonce, aad, body.into())
            .map_err(|_| ServerError::Internal(InternalFault::Invariant))?;
        out.extend_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Opens a state sealed by [`ServerSecret::seal_opaque_state`] with the same `aad`.
    ///
    /// # Errors
    /// [`AuthFault::OpaqueStateRejected`] (the uniform 401) for anything that does not open: too
    /// short, a wrong tag, another challenge's `aad`, or another `server_secret`.
    /// [`InternalFault::Invariant`] only if HMAC refuses the key (never).
    pub fn open_opaque_state(
        &self,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ServerError> {
        let cipher = self.opaque_state_cipher()?;
        let rejected = || ServerError::from(AuthFault::OpaqueStateRejected);
        let (nonce, rest) = sealed.split_first_chunk::<24>().ok_or_else(rejected)?;
        let (body, tag) = rest.split_last_chunk::<16>().ok_or_else(rejected)?;
        let nonce = XNonce::from(*nonce);
        let tag = Tag::from(*tag);
        let mut plain = Zeroizing::new(body.to_vec());
        cipher
            .decrypt_inout_detached(&nonce, aad, plain.as_mut_slice().into(), &tag)
            .map_err(|_| rejected())?;
        Ok(plain)
    }

    fn log_ref(&self, value: &[u8]) -> Result<[u8; 32], ServerError> {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_slice())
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
        let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(self.0.as_slice())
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
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&[7; 32]).unwrap();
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
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&[9; 32]).unwrap();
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
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&[5; 32]).unwrap();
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
    fn opaque_state_seals_and_opens_only_under_its_aad() {
        let secret = ServerSecret::from_bytes([4; 32]);
        let state = [0xC3u8; 128];
        let sealed = secret
            .seal_opaque_state(&mut rand_core::OsRng, b"aad-1", &state)
            .unwrap();
        assert_eq!(sealed.len(), state.len() + SEALED_STATE_OVERHEAD);
        // Ciphertext: the state does not appear, and two seals differ (fresh nonce).
        assert!(!sealed.windows(16).any(|w| w == [0xC3; 16]));
        let again = secret
            .seal_opaque_state(&mut rand_core::OsRng, b"aad-1", &state)
            .unwrap();
        assert_ne!(sealed, again);
        assert_eq!(
            secret
                .open_opaque_state(b"aad-1", &sealed)
                .unwrap()
                .as_slice(),
            state
        );

        let rejected = ServerError::from(AuthFault::OpaqueStateRejected);
        // Another challenge's aad, another secret, any flipped bit, truncation: rejected.
        assert_eq!(
            secret.open_opaque_state(b"aad-2", &sealed).unwrap_err(),
            rejected
        );
        assert_eq!(
            ServerSecret::from_bytes([5; 32])
                .open_opaque_state(b"aad-1", &sealed)
                .unwrap_err(),
            rejected
        );
        for i in [0, 23, 24, 100, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(
                secret.open_opaque_state(b"aad-1", &bad).unwrap_err(),
                rejected
            );
        }
        for len in [0, 23, 39, sealed.len() - 1] {
            assert_eq!(
                secret
                    .open_opaque_state(b"aad-1", &sealed[..len])
                    .unwrap_err(),
                rejected
            );
        }
        // An empty state (40 bytes sealed) round-trips too.
        let empty = secret
            .seal_opaque_state(&mut rand_core::OsRng, b"", b"")
            .unwrap();
        assert!(secret.open_opaque_state(b"", &empty).unwrap().is_empty());
    }

    #[test]
    fn opaque_state_key_matches_spec_formula() {
        // Independent: XChaCha20-Poly1305 under HMAC-SHA256(secret, "unsaid/opaque-state-key/v1").
        let secret = ServerSecret::from_bytes([6; 32]);
        let sealed = secret
            .seal_opaque_state(&mut rand_core::OsRng, b"aad", b"state")
            .unwrap();
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&[6; 32]).unwrap();
        mac.update(b"unsaid/opaque-state-key/v1");
        let key: [u8; 32] = mac.finalize().into_bytes().into();
        let cipher = XChaCha20Poly1305::new(&Key::from(key));
        let nonce = XNonce::try_from(&sealed[..24]).unwrap();
        let tag = Tag::try_from(&sealed[sealed.len() - 16..]).unwrap();
        let mut body = sealed[24..sealed.len() - 16].to_vec();
        cipher
            .decrypt_inout_detached(&nonce, b"aad", body.as_mut_slice().into(), &tag)
            .unwrap();
        assert_eq!(body, b"state");
    }

    #[test]
    fn dummy_key_matches_spec_formula() {
        let secret = ServerSecret::from_bytes([3; 32]);
        let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(&[3; 32]).unwrap();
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
