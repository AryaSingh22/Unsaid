//! Unsaid core: types, strict encoding, normalization, KDF, transcript, Schnorr prove/verify.
//!
//! The modules, in the order data flows through a proof (SPEC §5–§8):
//!
//! 1. **Normalization** (SPEC §5, §7.1): [`normalize_password`] (RFC 8265 OpaqueString) returns a
//!    [`NormalizedPassword`]; [`normalize_username`] (UsernameCaseMapped) returns a
//!    [`NormalizedUsername`]. The KDF and the transcript accept only these types.
//! 2. **Key derivation** (SPEC §6): [`KdfParams`] are checked against the accepted [`KdfWindow`],
//!    then [`derive_keypair`] runs Argon2id over [`kdf_salt_input`] and returns `(x, X)` as
//!    ([`SecretKey`], [`PublicKey`]).
//! 3. **Transcript** (SPEC §8.1, frozen for v1): [`ProofContext`] holds the public statement:
//!    [`Purpose`] (carrying the [`NewRecord`] for change/upgrade), realm, username, [`Mode`],
//!    client binding ([`WEB_UNBOUND`] in plain web mode), [`ChallengeId`] and [`Nonce`].
//! 4. **Schnorr** (SPEC §8.2, §8.3): [`prove`] uses the hedged nonce and returns a [`Proof`]
//!    ([`Commitment`] `R`, [`Response`] `s`); [`verify`] checks `s·G == R + c·X`.
//!
//! Supporting types: [`encoding`] (strict base64url), the fixed-size values ([`Salt`],
//! [`ChallengeId`], [`Nonce`]), the group types with their strict decoders, [`Timestamp`],
//! [`SessionToken`] and [`Error`]. Everything that comes from the network or the database goes
//! through one of these decoders; there is no other way to build a point, scalar or fixed-size
//! value from bytes.
//!
//! Test only: the `deterministic` module (feature `deterministic-rng`) generates and checks the
//! SPEC §16 vectors (`test-vectors/v1.json`). It cannot be compiled without debug assertions,
//! nor without `--cfg unsaid_test_vectors` (D-037, D-038).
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

mod bcrypt;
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

pub use bcrypt::{BCRYPT_MAX_COST, BCRYPT_MIN_COST, BcryptDigest, bcrypt_digest};
pub use error::Error;
pub use fixed::{ChallengeId, Nonce, Salt};
pub use group::{Commitment, PublicKey, Response, SecretKey};
pub use kdf::{KDF_OUTPUT_LEN, derive_keypair, derive_wrapped_keypair, kdf_salt_input};
pub use kdf_params::{KdfAlgorithm, KdfParams, KdfWindow, kdf_v1};
pub use normalize::{
    MAX_INPUT_LEN, MAX_NORMALIZED_LEN, NormalizedPassword, NormalizedUsername, normalize_password,
    normalize_username,
};
pub use schnorr::{Proof, prove, verify};
pub use session::SessionToken;
pub use time::Timestamp;
pub use transcript::{Mode, NEW_RECORD_LEN, NewRecord, ProofContext, Purpose, WEB_UNBOUND};
