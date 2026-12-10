//! Unsaid OPAQUE mode (SPEC §11, Mode 3): a thin wrapper around [`opaque_ke`] 4.x.
//!
//! This crate contains **no OPAQUE cryptography of its own** (CLAUDE.md rule 2). It fixes the
//! ciphersuite ([`UnsaidOpaqueV1`]), the protocol inputs Unsaid binds into every run (identifiers,
//! context, credential identifier), and turns opaque-ke's typed messages into strictly decoded
//! byte strings that the WASM layer and the server can carry as base64url.
//!
//! Flow (each arrow is one HTTP message, SPEC §11):
//!
//! ```text
//! registration:  client_register_start  --request-->  OpaqueServer::register_start
//!                client_register_finish <--response--
//!                                       ---upload--->  OpaqueServer::register_finish -> OpaqueRecord
//! login:         client_login_start     --request-->  OpaqueServer::login_start (record or None)
//!                client_login_finish    <--response--
//!                                       --finalize-->  OpaqueServer::login_finish -> SessionKey
//! ```
//!
//! Password input: callers pass `pw_bytes`, the RFC 8265 OpaqueString-normalized UTF-8 password
//! (SPEC §5). Normalization is the caller's job (the WASM layer, S20); this crate only enforces the
//! protocol-layer length window `1..=256` bytes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// CLAUDE.md rule 5: this crate decodes untrusted OPAQUE messages; no panicking shortcuts outside
// tests (as in unsaid-core, unsaid-server and unsaid-wasm; R8 M2).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod client;
mod codec;
mod error;
mod server;
mod setup;
mod suite;

#[cfg(fuzzing)]
pub use client::fuzzing;
pub use client::{
    ClientLoginFinish, ClientLoginStart, ClientLoginState, ClientRegistrationStart,
    ClientRegistrationState, client_login_finish, client_login_start, client_register_finish,
    client_register_start,
};
pub use error::OpaqueError;
pub use server::{OpaqueRecord, OpaqueServer, RegistrationKey, ServerLoginStart, ServerLoginState};
pub use setup::OpaqueServerSetup;
pub use suite::{
    CONTEXT, KDF_V1_M_KIB, KDF_V1_P, KDF_V1_T, KdfV1Ksf, MAX_PASSWORD_BYTES, SessionKey,
    UnsaidOpaqueV1,
};

/// RNG traits accepted by every function that needs randomness (rand_core 0.6, as used by
/// opaque-ke 4.x). Pass `OsRng` / `getrandom`-backed RNGs only.
pub use opaque_ke::rand::{CryptoRng, RngCore};
