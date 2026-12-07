//! Unsaid core: types, strict encoding, normalization, KDF, transcript, Schnorr prove/verify.
//!
//! S02 provides the wire and storage types and their strict decoders (SPEC §4, §6 parameter
//! window, §7, §8.3, §8.5). Everything that comes from the network or the database goes through
//! a decoder here; there is no other way to build a point, scalar or fixed-size value from bytes.
//!
//! S03 adds RFC 8265 password and username normalization (SPEC §5, §7.1): see
//! [`normalize_password`] and [`normalize_username`].
//!
//! S04 adds Argon2id key derivation (SPEC §6): [`derive_keypair`] turns a normalized password,
//! the realm, the normalized username, the record salt and checked [`KdfParams`] into `(x, X)`.
//!
//! S05 adds the frozen v1 transcript (SPEC §8.1) and Schnorr proofs (SPEC §8.2, §8.3):
//! [`ProofContext`] holds the public statement, [`prove`] uses a hedged nonce, and [`verify`]
//! checks `s·G == R + c·X`.
//!
//! S06 adds the test-only `deterministic-rng` feature ([`deterministic`]) that the SPEC §16 test
//! vectors (`test-vectors/v1.json`) are generated and checked with. It cannot be compiled into a
//! build without debug assertions, nor without `--cfg unsaid_test_vectors` (D-038).
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// Rule 5 (CLAUDE.md): no panics on untrusted input. Tests may unwrap.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

// CLAUDE.md rule 7: the test-vector feature must never reach a release build (D-037, D-038).
// Two independent guards: debug assertions must be on, and the build must opt in explicitly with
// `RUSTFLAGS="--cfg unsaid_test_vectors"`. No profile setting can supply the second one.
#[cfg(all(feature = "deterministic-rng", not(debug_assertions)))]
compile_error!(
    "the `deterministic-rng` feature is test-only and cannot be built without debug assertions"
);
#[cfg(all(feature = "deterministic-rng", not(unsaid_test_vectors)))]
compile_error!(
    "the `deterministic-rng` feature is test-only and needs RUSTFLAGS=\"--cfg unsaid_test_vectors\" (D-038)"
);

#[cfg(feature = "deterministic-rng")]
pub mod deterministic;
pub mod encoding;
mod error;
mod fixed;
mod group;
mod kdf;
mod kdf_params;
mod normalize;
mod schnorr;
mod session;
mod time;
mod transcript;

pub use error::Error;
pub use fixed::{ChallengeId, Nonce, Salt};
pub use group::{Commitment, PublicKey, Response, SecretKey};
pub use kdf::{KDF_OUTPUT_LEN, derive_keypair, kdf_salt_input};
pub use kdf_params::{KdfAlgorithm, KdfParams, KdfWindow, kdf_v1};
pub use normalize::{
    MAX_INPUT_LEN, MAX_NORMALIZED_LEN, NormalizedPassword, normalize_password, normalize_username,
};
pub use schnorr::{Proof, prove, verify};
pub use session::SessionToken;
pub use time::Timestamp;
pub use transcript::{Mode, NEW_RECORD_LEN, NewRecord, ProofContext, Purpose, WEB_UNBOUND};
