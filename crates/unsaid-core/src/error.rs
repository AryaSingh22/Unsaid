//! The crate's error type.

/// Errors from decoding and validating Unsaid values.
///
/// Messages are fixed strings: no variant carries input bytes, lengths of secrets, or any other
/// data, so an `Error` is always safe to log. Callers facing the network must still collapse
/// every variant into the uniform response of SPEC §8.5 / §10.1; the variant is for logs only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Not strict base64url without padding (wrong alphabet, padding, whitespace, or non-zero
    /// trailing bits).
    #[error("invalid base64url encoding")]
    InvalidBase64,
    /// The input does not have the exact length the type requires.
    #[error("invalid length")]
    InvalidLength,
    /// Not the canonical encoding of a Ristretto255 point (includes byte strings that encode
    /// no point at all).
    #[error("non-canonical point encoding")]
    NonCanonicalPoint,
    /// The point is the group identity, which is never a valid key or commitment.
    #[error("identity point")]
    IdentityPoint,
    /// Not a canonical scalar encoding (value ≥ the group order ℓ).
    #[error("non-canonical scalar encoding")]
    NonCanonicalScalar,
    /// A secret scalar is zero (SPEC §6).
    #[error("zero scalar")]
    ZeroScalar,
    /// KDF parameters fall outside the accepted window (SPEC §6, D-022).
    #[error("KDF parameters outside the accepted window")]
    KdfParamsOutOfWindow,
    /// Argon2id failed (for example, the working memory could not be allocated), or its output
    /// reduced to the zero scalar (SPEC §6).
    #[error("key derivation failed")]
    KdfFailed,
    /// A configured KDF window is invalid (ceiling below the floor).
    #[error("invalid KDF window")]
    InvalidKdfWindow,
    /// Not a strict RFC 3339 UTC timestamp of the form `YYYY-MM-DDTHH:MM:SSZ` (SPEC §8.5).
    #[error("invalid timestamp")]
    InvalidTimestamp,
    /// A required string is empty: a password or username (SPEC §5), or a realm or client
    /// binding given to [`crate::ProofContext::new`] or [`crate::kdf_salt_input`] (SPEC §8.1).
    #[error("empty string")]
    EmptyString,
    /// A password or username contains a code point its PRECIS string class disallows
    /// (control characters, unassigned code points; for usernames also spaces and symbols).
    #[error("disallowed code point")]
    DisallowedCodePoint,
    /// A password or username breaks a PRECIS profile rule other than the code-point rules
    /// (for usernames, the bidi rule of RFC 8265 §3.3.3).
    #[error("string rejected by the PRECIS profile")]
    InvalidString,
    /// An input is longer than allowed: a password or username over 256 UTF-8 bytes after
    /// normalization, or over [`crate::MAX_INPUT_LEN`] bytes before it (SPEC §5); or a realm or
    /// client binding whose length does not fit a `u32` frame length (SPEC §8.1).
    #[error("string too long")]
    TooLong,
    /// A Schnorr proof does not verify: `s·G ≠ R + c·X` for the given context and key
    /// (SPEC §8.3).
    #[error("proof verification failed")]
    InvalidProof,
    /// A bcrypt cost outside `4..=16` (SPEC §6 wrap mode, D-021): nothing was computed.
    #[error("bcrypt cost outside the accepted range")]
    BcryptCostOutOfRange,
}
