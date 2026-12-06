//! Unsaid core: types, strict encoding, normalization, KDF, transcript, Schnorr prove/verify.
//!
//! S02 provides the wire and storage types and their strict decoders (SPEC §4, §6 parameter
//! window, §7, §8.3, §8.5). Everything that comes from the network or the database goes through
//! a decoder here; there is no other way to build a point, scalar or fixed-size value from bytes.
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

pub mod encoding;
mod error;
mod fixed;
mod group;
mod kdf_params;
mod session;
mod time;

pub use error::Error;
pub use fixed::{ChallengeId, Nonce, Salt};
pub use group::{Commitment, PublicKey, Response, SecretKey};
pub use kdf_params::{KdfAlgorithm, KdfParams, KdfWindow};
pub use session::SessionToken;
pub use time::Timestamp;
