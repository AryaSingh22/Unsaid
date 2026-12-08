//! Error type. Variants carry no data, so nothing secret or attacker-controlled can reach a log
//! through them. The HTTP layer maps every variant on an auth path to the same 401 (SPEC §10.1).

use opaque_ke::errors::ProtocolError;

/// Errors from the OPAQUE wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OpaqueError {
    /// A message, record, state or setup did not decode (wrong length, trailing bytes, invalid
    /// group element, non-canonical encoding).
    #[error("malformed OPAQUE message")]
    Malformed,
    /// Authentication failed: wrong password, unknown user, server MAC mismatch (mutual
    /// authentication), client MAC mismatch, or a reflected OPRF value.
    #[error("OPAQUE authentication failed")]
    AuthFailed,
    /// A caller-supplied input is outside its window (password length, empty identifiers).
    #[error("invalid OPAQUE input")]
    InvalidInput,
    /// Internal library failure (KSF, HKDF, HMAC).
    #[error("internal OPAQUE error")]
    Internal,
}

impl<T> From<ProtocolError<T>> for OpaqueError {
    fn from(e: ProtocolError<T>) -> Self {
        match e {
            ProtocolError::InvalidLoginError | ProtocolError::ReflectedValueError => {
                Self::AuthFailed
            }
            ProtocolError::SerializationError | ProtocolError::SizeError { .. } => Self::Malformed,
            ProtocolError::LibraryError(_) | ProtocolError::Custom(_) => Self::Internal,
        }
    }
}
