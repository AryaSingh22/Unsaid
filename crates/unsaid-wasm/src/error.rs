//! The error every export throws: a JS `Error` named `UnsaidError` (D-042).
//!
//! `message` and `code` carry a stable code; `status` carries the HTTP status for server-side
//! errors (SPEC §8.5, §10.1); `reason` is the data-free `Display` of the underlying error, safe
//! to log and never to be sent to a client (SPEC §10.1 "real reason in internal logs only").
//! No variant carries input bytes, so a thrown error never contains a password, a key or a
//! token (CLAUDE.md rule 3).

use std::borrow::Cow;

use js_sys::Reflect;
use unsaid_server::{ConfigError, ServerError};
use wasm_bindgen::JsValue;

/// The `name` of every thrown error.
const ERROR_NAME: &str = "UnsaidError";

/// An error on its way to JS. Data-free (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmError {
    code: &'static str,
    status: Option<u16>,
    reason: Cow<'static, str>,
}

impl WasmError {
    /// The stable code, also the JS `message`.
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// The HTTP status (server-side errors only).
    pub const fn status(&self) -> Option<u16> {
        self.status
    }

    /// The data-free reason, for logs.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// A caller passed an argument outside the documented set (e.g. an unknown `purpose`).
    pub(crate) const fn invalid_argument(reason: &'static str) -> Self {
        Self {
            code: "invalid_argument",
            status: None,
            reason: Cow::Borrowed(reason),
        }
    }

    /// An email address fails the normalization rule (client side, R2 M7).
    pub(crate) const fn invalid_email() -> Self {
        Self {
            code: "invalid_email",
            status: None,
            reason: Cow::Borrowed("email fails normalization"),
        }
    }

    /// A client-side failure with a stable `code` and a data-free reason (no status).
    pub(crate) const fn client(code: &'static str, reason: &'static str) -> Self {
        Self {
            code,
            status: None,
            reason: Cow::Borrowed(reason),
        }
    }

    /// A configuration value is refused (no status: a startup error).
    pub(crate) const fn invalid_config(reason: &'static str) -> Self {
        Self::client("invalid_config", reason)
    }

    /// An OPAQUE method was called before `setOpaqueServerSetup` (a transport bug: `500`).
    pub(crate) const fn opaque_not_configured() -> Self {
        Self::client("invalid_config", "no OPAQUE server setup loaded")
    }

    /// A stored value (a user record) does not decode: a server-side failure (`500`).
    pub(crate) const fn invalid_record() -> Self {
        Self {
            code: "internal_error",
            status: Some(500),
            reason: Cow::Borrowed("stored user record does not decode"),
        }
    }
}

impl From<unsaid_core::Error> for WasmError {
    /// Client-side errors: one code per user-facing cause, so the UI can explain it (S10).
    fn from(e: unsaid_core::Error) -> Self {
        use unsaid_core::Error as E;
        let code = match e {
            E::EmptyString => "empty_string",
            E::DisallowedCodePoint => "disallowed_code_point",
            E::InvalidString => "invalid_string",
            E::TooLong => "too_long",
            E::KdfParamsOutOfWindow => "kdf_params_out_of_window",
            E::InvalidKdfWindow => "invalid_kdf_window",
            E::KdfFailed => "kdf_failed",
            E::InvalidProof => "invalid_proof",
            E::BcryptCostOutOfRange => "bcrypt_cost_out_of_range",
            // Decoding failures of a value from the network: base64url, length, point, scalar,
            // timestamp. `Error` is non-exhaustive, so new variants land here too.
            _ => "invalid_encoding",
        };
        Self {
            code,
            status: None,
            reason: Cow::Owned(e.to_string()),
        }
    }
}

impl From<ServerError> for WasmError {
    /// Server-side errors keep the wire body's code and the status (SPEC §8.5), so the
    /// TypeScript server answers exactly like `unsaid-server` would.
    fn from(e: ServerError) -> Self {
        Self {
            code: e.body().map_or("internal_error", |b| b.error),
            status: Some(e.status()),
            reason: Cow::Owned(e.to_string()),
        }
    }
}

impl From<ConfigError> for WasmError {
    fn from(e: ConfigError) -> Self {
        Self {
            code: "invalid_config",
            status: None,
            reason: Cow::Owned(e.to_string()),
        }
    }
}

impl From<WasmError> for JsValue {
    /// Builds the thrown `UnsaidError`. Only call on wasm32: it calls into JS.
    fn from(e: WasmError) -> Self {
        let err = js_sys::Error::new(e.code);
        err.set_name(ERROR_NAME);
        // `Reflect::set` on a fresh, extensible `Error` cannot fail; a failure would only drop a
        // property, never the error itself.
        let _ = Reflect::set(&err, &JsValue::from_str("code"), &JsValue::from_str(e.code));
        if let Some(status) = e.status {
            let _ = Reflect::set(&err, &JsValue::from_str("status"), &JsValue::from(status));
        }
        let _ = Reflect::set(
            &err,
            &JsValue::from_str("reason"),
            &JsValue::from_str(&e.reason),
        );
        err.into()
    }
}
