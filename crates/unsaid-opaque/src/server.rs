//! Server side: registration and login state machines.

use core::fmt;

use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration,
};
use zeroize::Zeroizing;

use crate::codec::{decode_exact, zeroizing_copy};
use crate::error::OpaqueError;
use crate::setup::OpaqueServerSetup;
use crate::suite::{
    CONTEXT, SessionKey, UnsaidOpaqueV1, check_identity, credential_identifier,
    fake_credential_identifier, identifiers,
};
use crate::{CryptoRng, RngCore};

/// A user's stored OPAQUE record (`opaque_record` in SPEC §7: opaque-ke's `ServerRegistration`).
///
/// Holds no password-equivalent on its own (offline guessing also needs the server setup), but
/// it still contains the user's masking key, so it has no `Debug` output.
pub struct OpaqueRecord(ServerRegistration<UnsaidOpaqueV1>);

impl OpaqueRecord {
    /// Serialized length in bytes.
    pub const LEN: usize = 192;

    /// Decodes a record read from the user DB. Strict.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OpaqueError> {
        decode_exact(
            bytes,
            ServerRegistration::<UnsaidOpaqueV1>::deserialize,
            |r| zeroizing_copy(r.serialize()),
        )
        .map(Self)
    }

    /// Bytes for the user DB (`opaque_record`, base64url there).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }
}

impl fmt::Debug for OpaqueRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueRecord(<redacted>)")
    }
}

/// Server login state kept between `login/start` and `login/finish` (in the challenge store,
/// SPEC §10.7). Secret: it holds the expected client MAC and the session key.
pub struct ServerLoginState(ServerLogin<UnsaidOpaqueV1>);

impl ServerLoginState {
    /// Bytes for the server-side challenge store. Zeroized on drop; never send them to a client.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        zeroizing_copy(self.0.serialize())
    }

    /// Restores a state from the challenge store. Strict.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, OpaqueError> {
        decode_exact(bytes, ServerLogin::<UnsaidOpaqueV1>::deserialize, |s| {
            zeroizing_copy(s.serialize())
        })
        .map(Self)
    }
}

impl fmt::Debug for ServerLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerLoginState(<redacted>)")
    }
}

/// Result of [`OpaqueServer::login_start`].
#[derive(Debug)]
pub struct ServerLoginStart {
    /// `CredentialResponse` bytes for the client. Same length and shape whether or not the user
    /// exists.
    pub message: Vec<u8>,
    /// State to keep server-side until `login/finish`.
    pub state: ServerLoginState,
}

/// Which OPRF key [`OpaqueServer::register_start`] evaluates under (R4 C1, D-066).
#[derive(Clone, Copy)]
pub enum RegistrationKey<'a> {
    /// The account's own key (`credential_identifier(realm, username_norm)`), the one
    /// [`OpaqueServer::login_start`] uses.
    Account,
    /// A per-name key no login uses, selected by the caller's secret 32-byte value
    /// (`HMAC-SHA256(server_secret, "unsaid/opaque-fake-cred/" || username_norm)`), so the answer
    /// for one name is stable and looks like a real one.
    Fake(&'a [u8; 32]),
}

impl fmt::Debug for RegistrationKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Account => f.write_str("Account"),
            Self::Fake(_) => f.write_str("Fake(<redacted>)"),
        }
    }
}

/// The server half of Unsaid OPAQUE, bound to one setup and one realm.
#[derive(Debug)]
pub struct OpaqueServer {
    setup: OpaqueServerSetup,
    realm: String,
}

impl OpaqueServer {
    /// Creates a server for `realm` (the permanent deployment identifier, SPEC §6 / D-022).
    pub fn new(setup: OpaqueServerSetup, realm: &str) -> Result<Self, OpaqueError> {
        // Validate the realm with a placeholder username; usernames are checked per call.
        check_identity(realm, "-")?;
        Ok(Self {
            setup,
            realm: realm.to_owned(),
        })
    }

    /// `/opaque/register/start`, `/opaque/password/reset/start` and the new password of
    /// `/opaque/password/change/start`: evaluates the client's blinded password under the OPRF
    /// key `key` selects and returns the `RegistrationResponse` bytes. Stateless.
    ///
    /// Use [`RegistrationKey::Account`] only where the caller is entitled to the account's login
    /// key (a free or pending name, a live reset token, a session). Anything else must use
    /// [`RegistrationKey::Fake`]: the account's key answers exactly what `login_start` answers, so
    /// an uncounted evaluation under it lets a guesser test passwords offline (R4 C1, D-066).
    /// Both choices do the same work.
    pub fn register_start(
        &self,
        username_norm: &str,
        key: RegistrationKey<'_>,
        request: &[u8],
    ) -> Result<Vec<u8>, OpaqueError> {
        check_identity(&self.realm, username_norm)?;
        let request = decode_exact(
            request,
            RegistrationRequest::<UnsaidOpaqueV1>::deserialize,
            |m| Zeroizing::new(m.serialize().to_vec()),
        )?;
        let cred_id = match key {
            RegistrationKey::Account => credential_identifier(&self.realm, username_norm),
            RegistrationKey::Fake(fake_id) => fake_credential_identifier(fake_id),
        };
        let result = ServerRegistration::<UnsaidOpaqueV1>::start(&self.setup.0, request, &cred_id)?;
        Ok(result.message.serialize().to_vec())
    }

    /// `/opaque/register/finish`: turns the client's `RegistrationUpload` into the record to
    /// store. The caller stores it only after its own checks (enumeration-safe flow, SPEC §9.1).
    pub fn register_finish(&self, upload: &[u8]) -> Result<OpaqueRecord, OpaqueError> {
        let upload = decode_exact(
            upload,
            RegistrationUpload::<UnsaidOpaqueV1>::deserialize,
            |m| zeroizing_copy(m.serialize()),
        )?;
        Ok(OpaqueRecord(ServerRegistration::finish(upload)))
    }

    /// `/opaque/login/start`. Pass `record = None` for an unknown user (or any user who must not
    /// log in): opaque-ke then answers from its built-in dummy record (SPEC §10.2, §11), and the
    /// response has the same length and shape as for a real user.
    pub fn login_start<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        username_norm: &str,
        record: Option<&OpaqueRecord>,
        request: &[u8],
    ) -> Result<ServerLoginStart, OpaqueError> {
        check_identity(&self.realm, username_norm)?;
        let request = decode_exact(
            request,
            CredentialRequest::<UnsaidOpaqueV1>::deserialize,
            |m| Zeroizing::new(m.serialize().to_vec()),
        )?;
        let cred_id = credential_identifier(&self.realm, username_norm);
        let result = ServerLogin::start(
            rng,
            &self.setup.0,
            record.map(|r| r.0.clone()),
            request,
            &cred_id,
            ServerLoginParameters {
                context: Some(CONTEXT),
                identifiers: identifiers(&self.realm, username_norm),
            },
        )?;
        Ok(ServerLoginStart {
            message: result.message.serialize().to_vec(),
            state: ServerLoginState(result.state),
        })
    }

    /// `/opaque/login/finish`: checks the client's MAC. `Ok` means the client knew the password;
    /// any failure is [`OpaqueError::AuthFailed`] or [`OpaqueError::Malformed`], both a generic
    /// 401 at the HTTP layer. `username_norm` must be the one used in [`Self::login_start`].
    pub fn login_finish(
        &self,
        state: ServerLoginState,
        username_norm: &str,
        finalization: &[u8],
    ) -> Result<SessionKey, OpaqueError> {
        check_identity(&self.realm, username_norm)?;
        let finalization = decode_exact(
            finalization,
            CredentialFinalization::<UnsaidOpaqueV1>::deserialize,
            |m| Zeroizing::new(m.serialize().to_vec()),
        )?;
        let result = state.0.finish(
            finalization,
            ServerLoginParameters {
                context: Some(CONTEXT),
                identifiers: identifiers(&self.realm, username_norm),
            },
        )?;
        Ok(SessionKey::from_slice(&result.session_key))
    }
}
