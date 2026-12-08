//! Client side: registration and login state machines (run in the browser via WASM, S20).

use core::fmt;

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use zeroize::Zeroizing;

use crate::codec::decode_exact;
use crate::error::OpaqueError;
use crate::suite::{
    CONTEXT, KdfV1Ksf, SessionKey, UnsaidOpaqueV1, check_identity, check_password, identifiers,
};
use crate::{CryptoRng, RngCore};

/// Client registration state between `register/start` and `register/finish`. Holds the OPRF
/// blind (secret; opaque-ke zeroizes it on drop).
pub struct ClientRegistrationState(ClientRegistration<UnsaidOpaqueV1>);

impl fmt::Debug for ClientRegistrationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientRegistrationState(<redacted>)")
    }
}

/// Result of [`client_register_start`].
#[derive(Debug)]
pub struct ClientRegistrationStart {
    /// `RegistrationRequest` bytes for `/opaque/register/start`.
    pub message: Vec<u8>,
    /// State to keep until [`client_register_finish`].
    pub state: ClientRegistrationState,
}

/// Client login state between `login/start` and `login/finish`. Holds the OPRF blind and the
/// ephemeral key-exchange secret (opaque-ke zeroizes them on drop).
pub struct ClientLoginState(ClientLogin<UnsaidOpaqueV1>);

impl fmt::Debug for ClientLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientLoginState(<redacted>)")
    }
}

/// Result of [`client_login_start`].
#[derive(Debug)]
pub struct ClientLoginStart {
    /// `CredentialRequest` bytes for `/opaque/login/start`.
    pub message: Vec<u8>,
    /// State to keep until [`client_login_finish`].
    pub state: ClientLoginState,
}

/// Result of [`client_login_finish`].
#[derive(Debug)]
pub struct ClientLoginFinish {
    /// `CredentialFinalization` bytes for `/opaque/login/finish`.
    pub message: Vec<u8>,
    /// Session key; equals the server's on success.
    pub session_key: SessionKey,
}

/// Starts registration: blinds `pw_bytes` (normalized, SPEC §5).
pub fn client_register_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    pw_bytes: &[u8],
) -> Result<ClientRegistrationStart, OpaqueError> {
    check_password(pw_bytes)?;
    let result = ClientRegistration::<UnsaidOpaqueV1>::start(rng, pw_bytes)?;
    Ok(ClientRegistrationStart {
        message: result.message.serialize().to_vec(),
        state: ClientRegistrationState(result.state),
    })
}

/// Finishes registration: unblinds the server's response, runs the `kdf_v1` Argon2id KSF, seals
/// the envelope bound to `username_norm` and `realm`, and returns the `RegistrationUpload` bytes
/// for `/opaque/register/finish`.
pub fn client_register_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: ClientRegistrationState,
    pw_bytes: &[u8],
    realm: &str,
    username_norm: &str,
    response: &[u8],
) -> Result<Vec<u8>, OpaqueError> {
    check_password(pw_bytes)?;
    check_identity(realm, username_norm)?;
    let response = decode_exact(
        response,
        RegistrationResponse::<UnsaidOpaqueV1>::deserialize,
        |m| Zeroizing::new(m.serialize().to_vec()),
    )?;
    let ksf = KdfV1Ksf;
    let result = state.0.finish(
        rng,
        pw_bytes,
        response,
        ClientRegistrationFinishParameters::new(identifiers(realm, username_norm), Some(&ksf)),
    )?;
    Ok(result.message.serialize().to_vec())
}

/// Starts login: blinds `pw_bytes` (normalized, SPEC §5) and creates the first key-exchange
/// message.
pub fn client_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    pw_bytes: &[u8],
) -> Result<ClientLoginStart, OpaqueError> {
    check_password(pw_bytes)?;
    let result = ClientLogin::<UnsaidOpaqueV1>::start(rng, pw_bytes)?;
    Ok(ClientLoginStart {
        message: result.message.serialize().to_vec(),
        state: ClientLoginState(result.state),
    })
}

/// Finishes login. Opens the envelope and **verifies the server's key-exchange MAC** (mutual
/// authentication, SPEC §11): a wrong password, an unknown user, a wrong server setup or a wrong
/// realm all give [`OpaqueError::AuthFailed`], and nothing is sent.
pub fn client_login_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: ClientLoginState,
    pw_bytes: &[u8],
    realm: &str,
    username_norm: &str,
    response: &[u8],
) -> Result<ClientLoginFinish, OpaqueError> {
    check_password(pw_bytes)?;
    check_identity(realm, username_norm)?;
    let response = decode_exact(
        response,
        CredentialResponse::<UnsaidOpaqueV1>::deserialize,
        |m| Zeroizing::new(m.serialize().to_vec()),
    )?;
    let ksf = KdfV1Ksf;
    let result = state.0.finish(
        rng,
        pw_bytes,
        response,
        ClientLoginFinishParameters::new(
            Some(CONTEXT),
            identifiers(realm, username_norm),
            Some(&ksf),
        ),
    )?;
    Ok(ClientLoginFinish {
        message: result.message.serialize().to_vec(),
        session_key: SessionKey::from_slice(&result.session_key),
    })
}

/// Decode-only entry points for the `opaque` fuzz target (R4 I2, D-068): the strict decoders of
/// the two server messages the client reads, without the `kdf_v1` Argon2id (19 MiB) that
/// [`client_register_finish`] and [`client_login_finish`] run on every input. Compiled only under
/// `cfg(fuzzing)`, which cargo-fuzz sets, so they never reach a normal or release build.
#[cfg(fuzzing)]
pub mod fuzzing {
    use super::*;

    /// Strictly decodes a `RegistrationResponse` exactly as [`client_register_finish`] does and
    /// returns its re-encoding.
    pub fn decode_registration_response(bytes: &[u8]) -> Result<Vec<u8>, OpaqueError> {
        decode_exact(
            bytes,
            RegistrationResponse::<UnsaidOpaqueV1>::deserialize,
            |m| Zeroizing::new(m.serialize().to_vec()),
        )
        .map(|m| m.serialize().to_vec())
    }

    /// Strictly decodes a `CredentialResponse` exactly as [`client_login_finish`] does and
    /// returns its re-encoding.
    pub fn decode_credential_response(bytes: &[u8]) -> Result<Vec<u8>, OpaqueError> {
        decode_exact(
            bytes,
            CredentialResponse::<UnsaidOpaqueV1>::deserialize,
            |m| Zeroizing::new(m.serialize().to_vec()),
        )
        .map(|m| m.serialize().to_vec())
    }
}
