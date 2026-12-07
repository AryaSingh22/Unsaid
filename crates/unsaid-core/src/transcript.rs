//! The v1 Schnorr transcript (SPEC §8.1) and the public context it binds.
//!
//! ```text
//! t = Transcript::new(b"unsaid/v1/schnorr")
//! purpose · group · generator · realm · username · mode · public-key · client-binding
//!         · challenge-id · nonce · action · commitment
//! c = wide_reduce(t.challenge_bytes(b"challenge", 64))
//! ```
//!
//! Prover and verifier both build the transcript with [`statement_transcript`] (every field up to
//! and including `action`) followed by [`challenge`] (appends `commitment`, draws `c`). There is
//! no second copy of the labels anywhere in the crate. The v1 transcript is frozen: adding,
//! removing or reordering a field is a new protocol version (SPEC §8.1, D-018).

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED;
use curve25519_dalek::scalar::Scalar;
use merlin::Transcript;

use crate::{
    ChallengeId, Commitment, Error, KdfAlgorithm, KdfParams, Nonce, NormalizedUsername, PublicKey,
    Salt,
};

/// Merlin protocol label of the v1 Schnorr transcript (SPEC §8.1).
const PROTOCOL_LABEL: &[u8] = b"unsaid/v1/schnorr";

/// Group name bound into the transcript (SPEC §8.1).
const GROUP_NAME: &[u8] = b"ristretto255";

/// Client binding of a plain web client (SPEC §8.1, §13.3). The verifier substitutes it when the
/// request carries no binding (SPEC §8.3).
pub const WEB_UNBOUND: &[u8] = b"web-unbound";

/// Length of the `NEW_RECORD` action encoding (SPEC §8.1).
pub const NEW_RECORD_LEN: usize = 61;

/// `NEW_RECORD`'s algorithm byte for Argon2id (SPEC §8.1).
const ALG_ARGON2ID: u8 = 0x01;

/// The `new` payload of a password change or upgrade (SPEC §8.1, §9.3, §9.5): the record the
/// proof authorizes. All fields are public.
///
/// Building it does not check the KDF window; the server must call
/// [`crate::KdfWindow::check`] on `kdf` before storing the record (SPEC §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewRecord {
    /// The new record's KDF salt.
    pub salt: Salt,
    /// The new record's KDF parameters.
    pub kdf: KdfParams,
    /// The new public key `X'`.
    pub public_key: PublicKey,
}

impl NewRecord {
    /// The fixed 61-byte `ACTION` encoding (SPEC §8.1, D-020):
    /// `0x01 (argon2id) ‖ salt (16) ‖ u32_le(m_kib) ‖ u32_le(t) ‖ u32_le(p) ‖ public_key (32)`.
    pub fn to_bytes(&self) -> [u8; NEW_RECORD_LEN] {
        let alg = match self.kdf.alg {
            KdfAlgorithm::Argon2id => ALG_ARGON2ID,
        };
        let bytes = core::iter::once(alg)
            .chain(self.salt.as_bytes().iter().copied())
            .chain(self.kdf.m_kib.to_le_bytes())
            .chain(self.kdf.t.to_le_bytes())
            .chain(self.kdf.p.to_le_bytes())
            .chain(self.public_key.as_bytes().iter().copied());
        // 1 + 16 + 4 + 4 + 4 + 32 = 61: every byte of `out` is written exactly once.
        let mut out = [0u8; NEW_RECORD_LEN];
        for (dst, src) in out.iter_mut().zip(bytes) {
            *dst = src;
        }
        out
    }
}

/// What a proof authorizes (SPEC §8.1 `purpose`, `action`; D-020).
///
/// The `new` record travels with the purpose that needs it, so a login proof can never carry an
/// action and a change or upgrade proof can never lack one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `purpose = b"login"`, `ACTION = b""`.
    Login,
    /// `purpose = b"change-password"`, `ACTION = NEW_RECORD` of the new record.
    ChangePassword(NewRecord),
    /// `purpose = b"upgrade"`, `ACTION = NEW_RECORD` of the upgraded record.
    Upgrade(NewRecord),
}

impl Purpose {
    /// The `purpose` transcript value.
    pub const fn as_bytes(&self) -> &'static [u8] {
        match self {
            Self::Login => b"login",
            Self::ChangePassword(_) => b"change-password",
            Self::Upgrade(_) => b"upgrade",
        }
    }

    /// The `action` transcript value: `None` means the empty string (login).
    pub fn action(&self) -> Option<[u8; NEW_RECORD_LEN]> {
        match self {
            Self::Login => None,
            Self::ChangePassword(new) | Self::Upgrade(new) => Some(new.to_bytes()),
        }
    }
}

/// The record mode the proof is made for (SPEC §3, §8.1 `mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// `b"schnorr-v1"` (modes 1 and 2).
    SchnorrV1,
    /// `b"schnorr-bcrypt-wrap-v1"` (instant bcrypt wrapping, SPEC §9.6).
    SchnorrBcryptWrapV1,
}

impl Mode {
    /// The `mode` transcript value.
    pub const fn as_bytes(&self) -> &'static [u8] {
        match self {
            Self::SchnorrV1 => b"schnorr-v1",
            Self::SchnorrBcryptWrapV1 => b"schnorr-bcrypt-wrap-v1",
        }
    }
}

/// Every public value of the statement except the public key and the commitment
/// (SPEC §8.1, §15.3). Both prover and verifier build one and pass it to
/// [`crate::prove`] / [`crate::verify`].
///
/// All fields are public data; none is secret.
#[derive(Clone, Debug)]
pub struct ProofContext<'a> {
    purpose: Purpose,
    realm: &'a [u8],
    username: &'a NormalizedUsername,
    mode: Mode,
    client_binding: &'a [u8],
    challenge_id: ChallengeId,
    nonce: Nonce,
    /// `purpose.action()`, computed once so the transcript can borrow it.
    action: Option<[u8; NEW_RECORD_LEN]>,
}

impl<'a> ProofContext<'a> {
    /// Builds a context.
    ///
    /// - `realm`: the deployment's `REALM`; the client takes it from its own configuration,
    ///   never from a server response (SPEC §8.1, OQ-4).
    /// - `username`: the normalized username ([`crate::normalize_username`]; never empty and at
    ///   most [`crate::MAX_NORMALIZED_LEN`] bytes, D-039).
    /// - `client_binding`: §13.3's binding, or [`WEB_UNBOUND`] in plain web mode. An absent
    ///   binding must be mapped to [`WEB_UNBOUND`] by the caller (SPEC §8.3), so empty is refused.
    /// - `challenge_id`, `nonce`: from the server's challenge (SPEC §8.4).
    ///
    /// # Errors
    /// [`Error::EmptyString`] if `realm` or `client_binding` is empty; [`Error::TooLong`] if
    /// `realm` or `client_binding` does not fit a `u32` length (Merlin's frame length).
    pub fn new(
        purpose: Purpose,
        realm: &'a [u8],
        username: &'a NormalizedUsername,
        mode: Mode,
        client_binding: &'a [u8],
        challenge_id: ChallengeId,
        nonce: Nonce,
    ) -> Result<Self, Error> {
        if realm.is_empty() || client_binding.is_empty() {
            return Err(Error::EmptyString);
        }
        if u32::try_from(realm.len()).is_err() || u32::try_from(client_binding.len()).is_err() {
            return Err(Error::TooLong);
        }
        Ok(Self {
            purpose,
            realm,
            username,
            mode,
            client_binding,
            challenge_id,
            nonce,
            action: purpose.action(),
        })
    }

    /// The purpose (and, for change/upgrade, the record it authorizes).
    pub const fn purpose(&self) -> &Purpose {
        &self.purpose
    }

    /// The realm.
    pub const fn realm(&self) -> &'a [u8] {
        self.realm
    }

    /// The normalized username.
    pub const fn username(&self) -> &'a NormalizedUsername {
        self.username
    }

    /// The record mode.
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// The client binding.
    pub const fn client_binding(&self) -> &'a [u8] {
        self.client_binding
    }

    /// The challenge id.
    pub const fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// The server nonce.
    pub const fn nonce(&self) -> &Nonce {
        &self.nonce
    }

    /// The raw transcript values for this context and public key, in §8.1 order.
    pub(crate) fn fields<'b>(&'b self, public_key: &'b PublicKey) -> Fields<'b> {
        Fields {
            purpose: self.purpose.as_bytes(),
            group: GROUP_NAME,
            generator: RISTRETTO_BASEPOINT_COMPRESSED.as_bytes(),
            realm: self.realm,
            username: self.username.as_bytes(),
            mode: self.mode.as_bytes(),
            public_key: public_key.as_bytes(),
            client_binding: self.client_binding,
            challenge_id: self.challenge_id.as_bytes(),
            nonce: self.nonce.as_bytes(),
            action: self.action.as_ref().map_or(&[][..], |a| a.as_slice()),
        }
    }
}

/// The eleven statement values of SPEC §8.1, as raw bytes, in transcript order.
///
/// Only [`ProofContext::fields`] builds one outside tests; tests edit single fields to show that
/// each one is bound (card S05).
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a> {
    pub(crate) purpose: &'a [u8],
    pub(crate) group: &'a [u8],
    pub(crate) generator: &'a [u8],
    pub(crate) realm: &'a [u8],
    pub(crate) username: &'a [u8],
    pub(crate) mode: &'a [u8],
    pub(crate) public_key: &'a [u8],
    pub(crate) client_binding: &'a [u8],
    pub(crate) challenge_id: &'a [u8],
    pub(crate) nonce: &'a [u8],
    pub(crate) action: &'a [u8],
}

/// The transcript after `action`, before `commitment` (SPEC §8.1). The prover seeds its hedged
/// nonce from this state (SPEC §8.2); both sides then call [`challenge`].
pub(crate) fn statement_transcript(f: &Fields<'_>) -> Transcript {
    let mut t = Transcript::new(PROTOCOL_LABEL);
    t.append_message(b"purpose", f.purpose);
    t.append_message(b"group", f.group);
    t.append_message(b"generator", f.generator);
    t.append_message(b"realm", f.realm);
    t.append_message(b"username", f.username);
    t.append_message(b"mode", f.mode);
    t.append_message(b"public-key", f.public_key);
    t.append_message(b"client-binding", f.client_binding);
    t.append_message(b"challenge-id", f.challenge_id);
    t.append_message(b"nonce", f.nonce);
    t.append_message(b"action", f.action);
    t
}

/// Appends `commitment` and draws `c = from_bytes_mod_order_wide(challenge_bytes(64))`
/// (SPEC §8.1, OQ-3).
pub(crate) fn challenge(mut t: Transcript, commitment: &Commitment) -> Scalar {
    t.append_message(b"commitment", commitment.as_bytes());
    let mut wide = [0u8; 64];
    t.challenge_bytes(b"challenge", &mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_NORMALIZED_LEN, normalize_username};
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    use std::sync::LazyLock;

    static ALICE: LazyLock<NormalizedUsername> =
        LazyLock::new(|| normalize_username("alice").unwrap());

    fn pk(n: u64) -> PublicKey {
        PublicKey::from_point(RISTRETTO_BASEPOINT_POINT * Scalar::from(n)).unwrap()
    }

    fn new_record() -> NewRecord {
        NewRecord {
            salt: Salt::from_bytes([0xAA; 16]),
            kdf: KdfParams {
                alg: KdfAlgorithm::Argon2id,
                m_kib: 0x0102_0304,
                t: 5,
                p: 0x0A0B_0C0D,
            },
            public_key: pk(7),
        }
    }

    fn ctx(purpose: Purpose) -> Result<ProofContext<'static>, Error> {
        ProofContext::new(
            purpose,
            b"example.com",
            &ALICE,
            Mode::SchnorrV1,
            WEB_UNBOUND,
            ChallengeId::from_bytes([1; 16]),
            Nonce::from_bytes([2; 32]),
        )
    }

    #[test]
    fn new_record_layout() {
        let nr = new_record();
        let mut expected = vec![0x01];
        expected.extend_from_slice(&[0xAA; 16]);
        expected.extend_from_slice(&[0x04, 0x03, 0x02, 0x01]);
        expected.extend_from_slice(&[5, 0, 0, 0]);
        expected.extend_from_slice(&[0x0D, 0x0C, 0x0B, 0x0A]);
        expected.extend_from_slice(pk(7).as_bytes());
        assert_eq!(expected.len(), NEW_RECORD_LEN);
        assert_eq!(nr.to_bytes().as_slice(), expected.as_slice());
    }

    #[test]
    fn purpose_and_mode_labels() {
        let nr = new_record();
        assert_eq!(Purpose::Login.as_bytes(), b"login");
        assert_eq!(Purpose::ChangePassword(nr).as_bytes(), b"change-password");
        assert_eq!(Purpose::Upgrade(nr).as_bytes(), b"upgrade");
        assert_eq!(Purpose::Login.action(), None);
        assert_eq!(Purpose::Upgrade(nr).action(), Some(nr.to_bytes()));
        assert_eq!(Mode::SchnorrV1.as_bytes(), b"schnorr-v1");
        assert_eq!(
            Mode::SchnorrBcryptWrapV1.as_bytes(),
            b"schnorr-bcrypt-wrap-v1"
        );
    }

    #[test]
    fn fields_follow_the_context() {
        let key = pk(3);
        let login = ctx(Purpose::Login).unwrap();
        let f = login.fields(&key);
        assert_eq!(f.purpose, b"login");
        assert_eq!(f.group, b"ristretto255");
        assert_eq!(f.generator, RISTRETTO_BASEPOINT_POINT.compress().as_bytes());
        assert_eq!(f.realm, b"example.com");
        assert_eq!(f.username, b"alice");
        assert_eq!(f.mode, b"schnorr-v1");
        assert_eq!(f.public_key, key.as_bytes());
        assert_eq!(f.client_binding, b"web-unbound");
        assert_eq!(f.challenge_id, &[1; 16]);
        assert_eq!(f.nonce, &[2; 32]);
        assert!(f.action.is_empty());

        let change = ctx(Purpose::ChangePassword(new_record())).unwrap();
        assert_eq!(change.fields(&key).action, new_record().to_bytes());
    }

    #[test]
    fn context_rejects_bad_lengths() {
        let id = ChallengeId::from_bytes([0; 16]);
        let n = Nonce::from_bytes([0; 32]);
        let make = |realm: &[u8], user: &NormalizedUsername, binding: &[u8]| {
            ProofContext::new(Purpose::Login, realm, user, Mode::SchnorrV1, binding, id, n)
                .map(|_| ())
        };
        assert_eq!(make(b"", &ALICE, WEB_UNBOUND), Err(Error::EmptyString));
        assert_eq!(make(b"example.com", &ALICE, b""), Err(Error::EmptyString));
        // An empty or over-long username cannot be built (D-039): `normalize_username` refuses
        // it (normalize.rs tests). The longest one it accepts is accepted here.
        let longest = normalize_username(&"a".repeat(MAX_NORMALIZED_LEN)).unwrap();
        assert_eq!(longest.as_bytes().len(), MAX_NORMALIZED_LEN);
        assert_eq!(make(b"example.com", &longest, WEB_UNBOUND), Ok(()));
    }

    #[test]
    fn challenge_depends_on_commitment() {
        let key = pk(3);
        let c = ctx(Purpose::Login).unwrap();
        let t = statement_transcript(&c.fields(&key));
        let r1 = Commitment::from_point(RISTRETTO_BASEPOINT_POINT * Scalar::from(11u64)).unwrap();
        let r2 = Commitment::from_point(RISTRETTO_BASEPOINT_POINT * Scalar::from(12u64)).unwrap();
        assert_ne!(challenge(t.clone(), &r1), challenge(t.clone(), &r2));
        assert_eq!(challenge(t.clone(), &r1), challenge(t, &r1));
    }
}
