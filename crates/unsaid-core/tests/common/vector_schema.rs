//! JSON schema of `test-vectors/v1.json` (SPEC §16, D-037). Shared by the generator
//! (`examples/gen_vectors.rs`) and the checker (`tests/vectors.rs`).
//!
//! Byte strings are base64url without padding (CLAUDE.md conventions). Text inputs (`password`,
//! `username`, `realm`, `client_binding`) are JSON strings; their transcript bytes are the UTF-8
//! encoding. Typed fields go through the crate's strict decoders when the file is read.

use serde::{Deserialize, Serialize};
use unsaid_core::{ChallengeId, Commitment, KdfParams, Nonce, PublicKey, Response, Salt};

/// The whole file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorFile {
    /// Merlin protocol label the proofs are made under: `unsaid/v1/schnorr`.
    pub protocol: String,
    /// Human-readable description of the steps and the RNG convention.
    pub description: Vec<String>,
    /// The vectors.
    pub vectors: Vec<Vector>,
}

/// The `new` record of a change-password or upgrade proof (SPEC §8.1 `NEW_RECORD`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRecordJson {
    /// New record salt.
    pub salt: Salt,
    /// New record KDF parameters.
    pub kdf: KdfParams,
    /// New public key `X'`.
    pub public_key: PublicKey,
}

/// One vector: inputs, then every intermediate step, then the proof.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    /// Short identifier.
    pub name: String,

    // ---- inputs ----
    /// Password as typed (before RFC 8265 OpaqueString).
    pub password: String,
    /// `password`'s exact UTF-8 bytes, so an editor that re-normalizes the JSON cannot change the
    /// input unnoticed.
    pub password_utf8: String,
    /// Username as typed (before RFC 8265 UsernameCaseMapped).
    pub username: String,
    /// Deployment `REALM`.
    pub realm: String,
    /// Record salt (16 bytes).
    pub salt: Salt,
    /// Record KDF parameters.
    pub kdf: KdfParams,
    /// `login`, `change-password` or `upgrade` (SPEC §8.1 `purpose`).
    pub purpose: String,
    /// The `new` record; `null` for login.
    pub new_record: Option<NewRecordJson>,
    /// `schnorr-v1` or `schnorr-bcrypt-wrap-v1` (SPEC §8.1 `mode`).
    pub mode: String,
    /// Client binding (SPEC §8.1, §13.3), e.g. `web-unbound`.
    pub client_binding: String,
    /// Server challenge id (16 bytes).
    pub challenge_id: ChallengeId,
    /// Server nonce (32 bytes).
    pub nonce: Nonce,
    /// The 32 bytes the hedged nonce's outer RNG returns (SPEC §8.2; test-only, D-037).
    pub rng_seed: String,

    // ---- steps ----
    /// `pw_bytes` after OpaqueString (SPEC §5).
    pub normalized_password: String,
    /// Normalized username (SPEC §7.1).
    pub username_norm: String,
    /// Argon2id salt input (SPEC §6).
    pub salt_in: String,
    /// Secret scalar `x`, canonical little-endian (SPEC §6). Test data only.
    pub x: String,
    /// Public key `X = x·G` (SPEC §6).
    pub public_key: PublicKey,
    /// Transcript `action` bytes: empty for login, `NEW_RECORD` otherwise (SPEC §8.1).
    pub action: String,

    // ---- proof ----
    /// Commitment `R` (SPEC §8.2).
    pub commitment: Commitment,
    /// Response `s` (SPEC §8.2).
    pub response: Response,
}
