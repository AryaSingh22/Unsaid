//! Server errors and their wire form (SPEC §8.5, §10.1).
//!
//! Every variant is data-free apart from `Retry-After`, so an error is always safe to log. The
//! inner fault is the "real reason" that SPEC §10.1 keeps for internal logs; it is never echoed:
//! [`ServerError::body`] depends only on the outer variant.

use crate::messages::ErrorBody;
use crate::store::BackendError;

/// Why a request was `400 invalid_request` (SPEC §8.5). Logged, never echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RequestFault {
    /// The body is not valid JSON of the expected shape (missing, extra or duplicate fields,
    /// wrong types, a value that fails its strict decoder).
    #[error("malformed request body")]
    Malformed,
    /// The username fails normalization (SPEC §7.1).
    #[error("username fails normalization: {0}")]
    Username(unsaid_core::Error),
    /// The email fails normalization (SPEC §7, the rule of D-040 made final by D-050).
    #[error("email fails normalization")]
    Email,
    /// `kdf` lies outside the accepted window (SPEC §6).
    #[error("kdf outside the accepted window")]
    KdfOutOfWindow,
    /// An `upgrade` whose `new.kdf` is below the server's current default in some cost: it would
    /// leave the record due for another upgrade (SPEC §9.5, D-053).
    #[error("upgrade kdf below the current default")]
    KdfBelowDefault,
    /// An OPAQUE `request` or `upload` (SPEC §11, D-063) that is not strict base64url of the
    /// message's fixed length or does not decode as that OPAQUE message. It depends only on the
    /// request, so it is a `400`.
    #[error("malformed OPAQUE message")]
    OpaqueMessage,
}

/// Why an authentication failed (SPEC §10.1). Logged, never echoed.
///
/// [`AuthFault::ProofRejected`] deliberately covers a wrong proof, an unknown username and a
/// record that is not active: telling them apart would need a branch on whether the user exists,
/// and would let a log reader learn which usernames exist (SPEC §10.2, §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuthFault {
    /// `challenge_id` is not a strict 16-byte base64url value.
    #[error("malformed challenge id")]
    MalformedChallengeId,
    /// No such challenge: never issued, already consumed, or purged.
    #[error("unknown or consumed challenge")]
    UnknownChallenge,
    /// The challenge expired.
    #[error("expired challenge")]
    ExpiredChallenge,
    /// The challenge was issued for another username.
    #[error("challenge issued for another username")]
    UsernameMismatch,
    /// The challenge was issued for another purpose (SPEC §8.3, OQ-6).
    #[error("challenge issued for another purpose")]
    PurposeMismatch,
    /// `client_binding` is not in the accepted set (SPEC §13.3).
    #[error("client binding rejected")]
    ClientBindingRejected,
    /// An OPAQUE `finalization` that is not strict base64url of 64 bytes (SPEC §11, D-063). A
    /// well-formed one that does not verify is [`AuthFault::ProofRejected`].
    #[error("malformed OPAQUE finalization")]
    MalformedFinalization,
    /// The stored OPAQUE login state does not open under this challenge's id, purpose, username
    /// and record revision: tampered, swapped, or taken from another challenge (R4 I1, D-067).
    #[error("OPAQUE login state rejected")]
    OpaqueStateRejected,
    /// `commitment` is not a canonical, non-identity Ristretto255 point.
    #[error("malformed commitment")]
    MalformedCommitment,
    /// `response` is not a canonical scalar.
    #[error("malformed response")]
    MalformedResponse,
    /// Verification failed, the user does not exist, or the record is not active.
    #[error("proof rejected")]
    ProofRejected,
    /// A verification `token` that is not 32 bytes of strict base64url (SPEC §9.1, D-050).
    #[error("malformed verification token")]
    MalformedToken,
    /// No pending record holds this token: never issued, already used, replaced or expired.
    #[error("unknown, used or expired verification token")]
    UnknownToken,
    /// The session is valid but its user has no record (SPEC §9.3).
    #[error("session user has no record")]
    UnknownSessionUser,
    /// A reset `token` that is not 32 bytes of strict base64url (SPEC §9.4).
    #[error("malformed reset token")]
    MalformedResetToken,
    /// No live reset token has this hash: never issued, already used, superseded by a completed
    /// reset, or expired (SPEC §9.4, OQ-21).
    #[error("unknown, used or expired reset token")]
    UnknownResetToken,
    /// The reset token was valid (and is now consumed) but its account no longer exists (an
    /// expired or replaced pending registration).
    #[error("reset token's account no longer exists")]
    ResetAccountGone,
    /// `legacy/login`: wrong password, unknown user, a record that is not `legacy-bcrypt`, or
    /// one that is not active (SPEC §9.6 step 2). One fault for all, like
    /// [`AuthFault::ProofRejected`].
    #[error("legacy password rejected")]
    LegacyRejected,
    /// An `upgrade_token` that is not 32 bytes of strict base64url (SPEC §9.6 step 4).
    #[error("malformed upgrade token")]
    MalformedUpgradeToken,
    /// No live upgrade token with this hash on the session user's `legacy-bcrypt` record: never
    /// issued, already used, replaced by a later legacy login, or expired.
    #[error("unknown, used or expired upgrade token")]
    UnknownUpgradeToken,
}

/// A server-side failure (`500`). Logged; the transport chooses the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InternalFault {
    /// A store, the clock or the random number generator failed.
    #[error("backend failure: {0}")]
    Backend(#[from] BackendError),
    /// An internal invariant did not hold (e.g. a timestamp overflowed).
    #[error("internal invariant violated")]
    Invariant,
}

/// The result of a failed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServerError {
    /// `400 {"error":"invalid_request"}`: the request itself is malformed (SPEC §8.5).
    #[error("invalid request: {0}")]
    InvalidRequest(RequestFault),
    /// `401 {"error":"invalid_credentials"}`: every authentication failure (SPEC §10.1).
    #[error("invalid credentials: {0}")]
    InvalidCredentials(AuthFault),
    /// `409 {"error":"conflict"}`: the record changed between verification and the swap
    /// (compare-and-swap lost, SPEC §8.5, OQ-20). The challenge is consumed; the client restarts.
    #[error("conflict: record changed since verification")]
    Conflict,
    /// `429 {"error":"rate_limited"}` with `Retry-After` (SPEC §10.4).
    #[error("rate limited")]
    RateLimited {
        /// Seconds for the `Retry-After` header.
        retry_after_secs: u64,
    },
    /// `500`: a server-side failure.
    #[error("internal error: {0}")]
    Internal(InternalFault),
}

impl ServerError {
    /// The HTTP status code.
    pub const fn status(&self) -> u16 {
        match self {
            Self::InvalidRequest(_) => 400,
            Self::InvalidCredentials(_) => 401,
            Self::Conflict => 409,
            Self::RateLimited { .. } => 429,
            Self::Internal(_) => 500,
        }
    }

    /// The JSON body, or `None` for `500` (the transport decides). It depends only on the
    /// variant, never on the fault, so every 401 is byte-identical (SPEC §10.1).
    pub const fn body(&self) -> Option<ErrorBody> {
        match self {
            Self::InvalidRequest(_) => Some(ErrorBody::INVALID_REQUEST),
            Self::InvalidCredentials(_) => Some(ErrorBody::INVALID_CREDENTIALS),
            Self::Conflict => Some(ErrorBody::CONFLICT),
            Self::RateLimited { .. } => Some(ErrorBody::RATE_LIMITED),
            Self::Internal(_) => None,
        }
    }

    /// `Retry-After` in seconds, for `429` only.
    pub const fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_secs } => Some(*retry_after_secs),
            _ => None,
        }
    }
}

impl From<BackendError> for ServerError {
    fn from(e: BackendError) -> Self {
        Self::Internal(InternalFault::Backend(e))
    }
}

impl From<AuthFault> for ServerError {
    fn from(f: AuthFault) -> Self {
        Self::InvalidCredentials(f)
    }
}

impl From<RequestFault> for ServerError {
    fn from(f: RequestFault) -> Self {
        Self::InvalidRequest(f)
    }
}
