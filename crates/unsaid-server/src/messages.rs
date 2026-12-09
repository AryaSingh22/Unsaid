//! §8.4 message bodies (JSON) and the §8.5 status/error bodies.
//!
//! Requests are strict: only a JSON object; unknown, missing or duplicate fields, wrong types and
//! `null` for an optional field are `400 invalid_request`. Proof fields of `login/finish`,
//! `password/change` and `upgrade` (`challenge_id`, `commitment`, `response`,
//! `client_binding`) and the tokens of `verify`, `password/reset/complete` and `upgrade` stay
//! strings here and are decoded by the server, because a bad proof field or token in a
//! well-formed body is the uniform 401, not a 400 (SPEC §8.5 exception).

use core::fmt;

use serde::de::{self, DeserializeOwned, Deserializer};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use unsaid_core::{ChallengeId, KdfParams, Nonce, PublicKey, Salt, Timestamp};
use zeroize::Zeroize;

use crate::error::{RequestFault, ServerError};
use crate::record::RecordMode;
use crate::serde_util::{map_only_serde, some_only};
use crate::verify::VerificationToken;
use crate::wrap::BcryptStart;

/// Decodes a request body (UTF-8 JSON). Any failure is `400 invalid_request`
/// ([`RequestFault::Malformed`]); the serde message is dropped, never echoed.
///
/// # Errors
/// [`ServerError::InvalidRequest`].
pub fn decode_request<T: DeserializeOwned>(body: &[u8]) -> Result<T, ServerError> {
    serde_json::from_slice(body).map_err(|_| ServerError::InvalidRequest(RequestFault::Malformed))
}

/// Largest `policy_proof` accepted, in decoded bytes (D-083). The policy circuit's proof is
/// 14,656 bytes; the exact size is checked by the verifier, this only bounds the decoding.
pub const MAX_POLICY_PROOF_LEN: usize = 32 * 1024;

/// A `policy_proof` (SPEC §8.4, §12.3): strict base64url without padding of 1 to
/// [`MAX_POLICY_PROOF_LEN`] bytes. The proof is public (zero-knowledge); it is kept in its
/// (canonical) encoded form and verified by the deployed router with bb.js, not here (D-083).
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyProof(String);

impl PolicyProof {
    /// Checks `s` is strict base64url of 1..=[`MAX_POLICY_PROOF_LEN`] bytes.
    ///
    /// # Errors
    /// [`unsaid_core::Error::InvalidLength`] for an empty or too long value,
    /// [`unsaid_core::Error::InvalidBase64`] for anything but strict base64url.
    pub fn from_base64(s: &str) -> Result<Self, unsaid_core::Error> {
        if s.is_empty() || s.len() > unsaid_core::encoding::encoded_len(MAX_POLICY_PROOF_LEN) {
            return Err(unsaid_core::Error::InvalidLength);
        }
        unsaid_core::encoding::decode(s)?;
        Ok(Self(s.to_owned()))
    }

    /// The canonical base64url encoding.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PolicyProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyProof({} chars)", self.0.len())
    }
}

impl Serialize for PolicyProof {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PolicyProof {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = PolicyProof;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64url policy proof")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<PolicyProof, E> {
                PolicyProof::from_base64(v).map_err(E::custom)
            }
        }
        d.deserialize_str(V)
    }
}

/// `POST /register` `{username, email, salt, kdf, public_key, policy_proof?}` (SPEC §8.4).
///
/// `salt`, `kdf` (shape only), `public_key` (canonical, non-identity) and `policy_proof`
/// (strict base64url, bounded) are decoded strictly here; [`crate::Server::register`]
/// normalizes the username and email and applies the KDF window. The proof itself is verified
/// by the deployed router when its policy requires one (SPEC §9.1, D-083); this reference model
/// has no policy option and ignores it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct RegisterRequest {
    /// Username as typed (normalized by the server, SPEC §7.1).
    pub username: String,
    /// Email as typed (normalized by the server).
    pub email: String,
    /// The new record's salt.
    pub salt: Salt,
    /// The new record's KDF parameters.
    pub kdf: KdfParams,
    /// The new record's `X`.
    pub public_key: PublicKey,
    /// The password-policy proof (SPEC §12.3), if any. Absent is allowed; `null` is refused.
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub policy_proof: Option<PolicyProof>,
}

map_only_serde!(RegisterRequest, "a register request object");

/// `POST /login/start` `{username}` (SPEC §8.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct LoginStartRequest {
    /// Username as typed.
    pub username: String,
}

map_only_serde!(LoginStartRequest, "a login start request object");

/// `200 {challenge_id, nonce, salt, kdf, mode, expires_at, bcrypt?}` (SPEC §8.4). Real and fake
/// responses have exactly this shape (SPEC §10.2); `bcrypt` is present only for a
/// `schnorr-bcrypt-wrap-v1` record (OQ-15, SPEC §9.6). A `legacy-bcrypt` record answers its mode
/// with the fake template's salt and the default `kdf` (it has neither), and the challenge goes
/// unused (SPEC §9.6 step 1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct LoginStartResponse {
    /// The challenge id.
    pub challenge_id: ChallengeId,
    /// The server nonce.
    pub nonce: Nonce,
    /// The record's salt, or the fake salt.
    pub salt: Salt,
    /// The record's KDF parameters, or the current default.
    pub kdf: KdfParams,
    /// The record's mode, or `schnorr-v1`.
    pub mode: RecordMode,
    /// Informational expiry (SPEC §8.5).
    pub expires_at: Timestamp,
    /// The old hash's bcrypt cost and salt, for a wrapped record only (SPEC §9.6).
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub bcrypt: Option<BcryptStart>,
}

map_only_serde!(LoginStartResponse, "a login start response object");

/// `POST /login/finish` `{challenge_id, username, commitment, response, client_binding?}`
/// (SPEC §8.4).
///
/// The proof fields are kept as strings (module docs). `client_binding` is the binding's UTF-8
/// text, e.g. `"origin:https://example.com"` or `"web-unbound"` (D-040). `Debug` redacts
/// `response` and the string is wiped on drop (CLAUDE.md rules 3–4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct LoginFinishRequest {
    /// base64url `challenge_id`.
    pub challenge_id: String,
    /// Username as typed.
    pub username: String,
    /// base64url `R`.
    pub commitment: String,
    /// base64url `s`.
    pub response: String,
    /// The client binding, if any (SPEC §13.3). Absent means `web-unbound`; `null` is refused.
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_binding: Option<String>,
}

map_only_serde!(LoginFinishRequest, "a login finish request object");

impl fmt::Debug for LoginFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginFinishRequest")
            .field("challenge_id", &self.challenge_id)
            .field("username", &self.username)
            .field("commitment", &self.commitment)
            .field("response", &"<redacted>")
            .field("client_binding", &self.client_binding)
            .finish()
    }
}

impl Drop for LoginFinishRequest {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}

/// `POST /verify` `{token}` (SPEC §8.4, §9.1).
///
/// The token stays a string here: a well-formed body whose token is not 32 bytes of strict
/// base64url is the uniform 401, like an unknown token, not a 400 (D-050). `Debug` redacts the
/// token and the string is wiped on drop (CLAUDE.md rules 3–4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct VerifyRequest {
    /// base64url verification token from the link fragment.
    pub token: String,
}

map_only_serde!(VerifyRequest, "a verify request object");

impl fmt::Debug for VerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyRequest")
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Drop for VerifyRequest {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// `POST /password/change/start` `{}` (SPEC §9.3, OQ-8): an empty object and nothing else. The
/// user comes from the session, never from the body.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct PasswordChangeStartRequest {}

map_only_serde!(
    PasswordChangeStartRequest,
    "an empty password change start request object"
);

/// The `new` payload of `password/change` (and later `upgrade`, `reset/complete`):
/// `{salt, kdf, public_key}` (SPEC §8.4, §9.3). Every field is public and strictly decoded here;
/// [`crate::check_new_record`] applies the KDF window. `policy_proof` is not accepted here yet
/// (only `register` takes one, D-083): a payload that carries it is `400`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct NewRecordPayload {
    /// The new record's salt.
    pub salt: Salt,
    /// The new record's KDF parameters.
    pub kdf: KdfParams,
    /// The new record's `X'`.
    pub public_key: PublicKey,
}

map_only_serde!(NewRecordPayload, "a new record object");

/// `POST /password/change` `{challenge_id, commitment, response, client_binding?, new}`
/// (SPEC §9.3).
///
/// `new` is decoded strictly with the body, so an invalid `new` is `400` before the challenge is
/// touched (SPEC §8.5). The proof fields stay strings, as in [`LoginFinishRequest`]: a bad one in
/// a well-formed body is the uniform 401. `Debug` redacts `response`, and the string is wiped
/// on drop (CLAUDE.md rules 3–4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct PasswordChangeRequest {
    /// base64url `challenge_id` from `password/change/start`.
    pub challenge_id: String,
    /// base64url `R`.
    pub commitment: String,
    /// base64url `s`.
    pub response: String,
    /// The client binding, if any (SPEC §13.3, OQ-19). Absent means `web-unbound`; `null` is
    /// refused.
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_binding: Option<String>,
    /// The record the proof authorizes (the transcript `ACTION`, SPEC §8.1).
    pub new: NewRecordPayload,
}

map_only_serde!(PasswordChangeRequest, "a password change request object");

impl fmt::Debug for PasswordChangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChangeRequest")
            .field("challenge_id", &self.challenge_id)
            .field("commitment", &self.commitment)
            .field("response", &"<redacted>")
            .field("client_binding", &self.client_binding)
            .field("new", &self.new)
            .finish()
    }
}

impl Drop for PasswordChangeRequest {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}

/// `POST /password/reset/request` `{email}` (SPEC §8.4, §9.4). The server normalizes the email
/// (`400` if it fails the rule).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct PasswordResetRequest {
    /// Email as typed.
    pub email: String,
}

map_only_serde!(PasswordResetRequest, "a password reset request object");

/// `POST /password/reset/complete` `{token, new}` (SPEC §8.4, §9.4).
///
/// `new` is decoded strictly with the body, so an invalid `new` is `400` before the token is
/// touched (SPEC §8.5, OQ-21). The token stays a string here: a well-formed body whose token is
/// not 32 bytes of strict base64url is the uniform 401, like an unknown token. `Debug` redacts
/// the token and the string is wiped on drop (CLAUDE.md rules 3–4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct PasswordResetCompleteRequest {
    /// base64url reset token from the link fragment.
    pub token: String,
    /// The record that replaces the account's credentials.
    pub new: NewRecordPayload,
}

map_only_serde!(
    PasswordResetCompleteRequest,
    "a password reset complete request object"
);

impl fmt::Debug for PasswordResetCompleteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetCompleteRequest")
            .field("token", &"<redacted>")
            .field("new", &self.new)
            .finish()
    }
}

impl Drop for PasswordResetCompleteRequest {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// The proof form of `POST /upgrade`: `{challenge_id, commitment, response, client_binding?, new}`
/// (SPEC §9.5). Decoding, redaction and wiping are those of [`PasswordChangeRequest`]. Decoded on
/// its own it refuses `upgrade_token`; a transport decodes [`UpgradeBody`], which accepts either
/// form.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct UpgradeRequest {
    /// base64url `challenge_id` from the `upgrade` offer of `login/finish`.
    pub challenge_id: String,
    /// base64url `R`.
    pub commitment: String,
    /// base64url `s`.
    pub response: String,
    /// The client binding, if any (SPEC §13.3, OQ-19). Absent means `web-unbound`; `null` is
    /// refused.
    #[serde(
        default,
        deserialize_with = "some_only",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_binding: Option<String>,
    /// The upgraded record the proof authorizes (the transcript `ACTION`, SPEC §8.1).
    pub new: NewRecordPayload,
}

map_only_serde!(UpgradeRequest, "an upgrade request object");

impl fmt::Debug for UpgradeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradeRequest")
            .field("challenge_id", &self.challenge_id)
            .field("commitment", &self.commitment)
            .field("response", &"<redacted>")
            .field("client_binding", &self.client_binding)
            .field("new", &self.new)
            .finish()
    }
}

impl Drop for UpgradeRequest {
    fn drop(&mut self) {
        self.response.zeroize();
    }
}

/// The token form of `POST /upgrade`: `{upgrade_token, new}` (SPEC §9.5, §9.6 step 4, D-024),
/// for a `legacy-bcrypt` record, which has no key to prove. The token stays a string here (a
/// malformed one in a well-formed body is the uniform 401). `Debug` redacts it and it is wiped
/// on drop (CLAUDE.md rules 3–4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct UpgradeTokenRequest {
    /// base64url upgrade token from the `legacy/login` answer.
    pub upgrade_token: String,
    /// The upgraded record.
    pub new: NewRecordPayload,
}

map_only_serde!(UpgradeTokenRequest, "an upgrade token request object");

impl fmt::Debug for UpgradeTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpgradeTokenRequest")
            .field("upgrade_token", &"<redacted>")
            .field("new", &self.new)
            .finish()
    }
}

impl Drop for UpgradeTokenRequest {
    fn drop(&mut self) {
        self.upgrade_token.zeroize();
    }
}

/// A `POST /upgrade` body: **either** the proof form **or** the token form, never both, never
/// neither (SPEC §9.5). One object with the union of both forms' fields is decoded strictly
/// (unknown, duplicate or `null` fields are refused), then sorted: exactly
/// `challenge_id`, `commitment`, `response` (and optionally `client_binding`) is the proof form;
/// exactly `upgrade_token` is the token form; anything else is `400`.
#[derive(Debug, PartialEq, Eq)]
pub enum UpgradeBody {
    /// `{challenge_id, commitment, response, client_binding?, new}`.
    Proof(UpgradeRequest),
    /// `{upgrade_token, new}`.
    Token(UpgradeTokenRequest),
}

impl UpgradeBody {
    /// The `new` payload of either form.
    pub const fn new_payload(&self) -> &NewRecordPayload {
        match self {
            Self::Proof(r) => &r.new,
            Self::Token(r) => &r.new,
        }
    }
}

/// Every field either form may carry (see [`UpgradeBody`]). Private: only [`UpgradeBody`]'s
/// decoder sees it, and it moves the strings into the form it builds.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct UpgradeWire {
    #[serde(default, deserialize_with = "some_only")]
    challenge_id: Option<String>,
    #[serde(default, deserialize_with = "some_only")]
    commitment: Option<String>,
    #[serde(default, deserialize_with = "some_only")]
    response: Option<String>,
    #[serde(default, deserialize_with = "some_only")]
    client_binding: Option<String>,
    #[serde(default, deserialize_with = "some_only")]
    upgrade_token: Option<String>,
    new: NewRecordPayload,
}

map_only_serde!(UpgradeWire, "an upgrade request object");

impl<'de> Deserialize<'de> for UpgradeBody {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = <UpgradeWire as Deserialize>::deserialize(d)?;
        let new = w.new;
        match (
            w.challenge_id,
            w.commitment,
            w.response,
            w.client_binding,
            w.upgrade_token,
        ) {
            (Some(challenge_id), Some(commitment), Some(response), client_binding, None) => {
                Ok(Self::Proof(UpgradeRequest {
                    challenge_id,
                    commitment,
                    response,
                    client_binding,
                    new,
                }))
            }
            (None, None, None, None, Some(upgrade_token)) => {
                Ok(Self::Token(UpgradeTokenRequest { upgrade_token, new }))
            }
            (_, _, mut response, _, mut upgrade_token) => {
                // Mixed or incomplete: wipe the secret-bearing strings before refusing.
                if let Some(r) = response.as_mut() {
                    r.zeroize();
                }
                if let Some(t) = upgrade_token.as_mut() {
                    t.zeroize();
                }
                Err(de::Error::custom(
                    "upgrade body is neither the proof form nor the token form",
                ))
            }
        }
    }
}

/// `POST /legacy/login` `{username, password}` (SPEC §9.6 step 2): the one request in which a
/// password travels, once, for an imported account. The password is the raw string as typed
/// (no normalization: the legacy hash was computed over the raw bytes, SPEC §5). `Debug` redacts
/// it and it is wiped on drop (CLAUDE.md rules 3–4). No `Clone`.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct LegacyLoginRequest {
    /// Username as typed.
    pub username: String,
    /// The password as typed.
    pub password: String,
}

map_only_serde!(LegacyLoginRequest, "a legacy login request object");

impl fmt::Debug for LegacyLoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyLoginRequest")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl Drop for LegacyLoginRequest {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// The `upgrade` offer of a `legacy/login` success (SPEC §9.6 step 3):
/// `{kdf, upgrade_token, expires_at, mode}`. `kdf` (the server's current default) and `mode`
/// (`schnorr-v1`) are what the upgraded record must have. The token is a secret: `Debug` is
/// redacted, it is serialized only into the response body, and it is wiped on drop.
#[derive(Debug)]
pub struct LegacyUpgradeOffer {
    /// The server's current default KDF parameters.
    pub kdf: KdfParams,
    /// The single-use upgrade token (its SHA-256 is stored, bound to the user).
    pub upgrade_token: VerificationToken,
    /// Informational expiry (SPEC §8.5).
    pub expires_at: Timestamp,
    /// Always `schnorr-v1`.
    pub mode: RecordMode,
}

impl Serialize for LegacyUpgradeOffer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let token = self.upgrade_token.to_base64();
        let mut st = s.serialize_struct("LegacyUpgradeOffer", 4)?;
        st.serialize_field("kdf", &self.kdf)?;
        st.serialize_field("upgrade_token", token.as_str())?;
        st.serialize_field("expires_at", &self.expires_at)?;
        st.serialize_field("mode", &self.mode)?;
        st.end()
    }
}

/// `200 {"status":"ok", upgrade}`, the `legacy/login` success body (SPEC §8.4, §9.6 step 3).
#[derive(Debug, Serialize)]
pub struct LegacyLoginResponse<'a> {
    /// Always `"ok"`.
    pub status: &'static str,
    /// The token-authorized upgrade offer.
    pub upgrade: &'a LegacyUpgradeOffer,
}

/// The `upgrade` offer of a `login/finish` success (SPEC §9.5, OQ-17):
/// `{kdf, mode, challenge_id, nonce, expires_at}`. `kdf` and `mode` are what the upgraded record
/// must have; the challenge has purpose `upgrade`. Every field is public.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct UpgradeOffer {
    /// The server's current default KDF parameters.
    pub kdf: KdfParams,
    /// Always `schnorr-v1`.
    pub mode: RecordMode,
    /// The `upgrade` challenge id.
    pub challenge_id: ChallengeId,
    /// Its nonce.
    pub nonce: Nonce,
    /// Informational expiry (SPEC §8.5).
    pub expires_at: Timestamp,
}

map_only_serde!(UpgradeOffer, "an upgrade offer object");

/// `200 {"status":"ok", upgrade?}`, the `login/finish` success body (SPEC §8.4, §9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct LoginFinishResponse {
    /// Always `"ok"`.
    pub status: &'static str,
    /// Present only when the record is older than the server's defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeOffer>,
}

/// `{"status": …}` success bodies (SPEC §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct StatusBody {
    /// `"ok"` or `"check_email"`.
    pub status: &'static str,
}

impl StatusBody {
    /// `200 {"status":"ok"}`.
    pub const OK: Self = Self { status: "ok" };
    /// `202 {"status":"check_email"}`.
    pub const CHECK_EMAIL: Self = Self {
        status: "check_email",
    };
}

/// `{"error": …}` error bodies (SPEC §8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ErrorBody {
    /// The error code.
    pub error: &'static str,
}

impl ErrorBody {
    /// `400`.
    pub const INVALID_REQUEST: Self = Self {
        error: "invalid_request",
    };
    /// `401`.
    pub const INVALID_CREDENTIALS: Self = Self {
        error: "invalid_credentials",
    };
    /// `409`: a compare-and-swap was lost (SPEC §8.5, OQ-20).
    pub const CONFLICT: Self = Self { error: "conflict" };
    /// `429`.
    pub const RATE_LIMITED: Self = Self {
        error: "rate_limited",
    };
}

/// `POST /opaque/register/start` `{username, request}` (SPEC §11, D-063): `request` is the
/// base64url OPAQUE `RegistrationRequest` (32 bytes). Both are decoded by the OPAQUE layer: a bad
/// username or `request` is `400` (it depends only on the request). Stateless.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueRegisterStartRequest {
    /// Username as typed (normalized by the server, SPEC §7.1).
    pub username: String,
    /// base64url `RegistrationRequest`.
    pub request: String,
}

map_only_serde!(
    OpaqueRegisterStartRequest,
    "an OPAQUE register start request object"
);

/// `POST /opaque/register/finish` `{username, email, upload}` (SPEC §11, D-063): `upload` is the
/// base64url OPAQUE `RegistrationUpload` (192 bytes), which becomes the record's
/// `opaque_record`. The OPAQUE counterpart of [`RegisterRequest`]: the same enumeration-safe
/// registration follows (SPEC §9.1, §10.3). A bad `upload` is `400`. `Debug` redacts `upload`
/// (it carries the user's masking key) and the string is wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueRegisterFinishRequest {
    /// Username as typed.
    pub username: String,
    /// Email as typed.
    pub email: String,
    /// base64url `RegistrationUpload`.
    pub upload: String,
}

map_only_serde!(
    OpaqueRegisterFinishRequest,
    "an OPAQUE register finish request object"
);

impl fmt::Debug for OpaqueRegisterFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueRegisterFinishRequest")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("upload", &"<redacted>")
            .finish()
    }
}

impl Drop for OpaqueRegisterFinishRequest {
    fn drop(&mut self) {
        self.upload.zeroize();
    }
}

/// `POST /opaque/login/start` `{username, request}` (SPEC §11, D-063): `request` is the base64url
/// OPAQUE `CredentialRequest` (96 bytes). A bad username or `request` is `400`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueLoginStartRequest {
    /// Username as typed.
    pub username: String,
    /// base64url `CredentialRequest`.
    pub request: String,
}

map_only_serde!(
    OpaqueLoginStartRequest,
    "an OPAQUE login start request object"
);

/// `POST /opaque/login/finish` `{challenge_id, username, finalization}` (SPEC §11, D-063):
/// `finalization` is the base64url OPAQUE `CredentialFinalization` (64 bytes, the client's MAC).
/// The proof fields (`challenge_id`, `finalization`) stay strings: a bad one in a well-formed body
/// is the uniform 401 (SPEC §8.5 exception). `Debug` redacts `finalization` and the string is
/// wiped on drop, as `response` of [`LoginFinishRequest`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueLoginFinishRequest {
    /// base64url `challenge_id`.
    pub challenge_id: String,
    /// Username as typed.
    pub username: String,
    /// base64url `CredentialFinalization`.
    pub finalization: String,
}

map_only_serde!(
    OpaqueLoginFinishRequest,
    "an OPAQUE login finish request object"
);

impl fmt::Debug for OpaqueLoginFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueLoginFinishRequest")
            .field("challenge_id", &self.challenge_id)
            .field("username", &self.username)
            .field("finalization", &"<redacted>")
            .finish()
    }
}

impl Drop for OpaqueLoginFinishRequest {
    fn drop(&mut self) {
        self.finalization.zeroize();
    }
}

/// `POST /opaque/password/change/start` `{request, registration_request}` (SPEC §9.3, §11,
/// D-064), under a session: `request` is the base64url `CredentialRequest` (96 bytes) of the
/// current password, `registration_request` the base64url `RegistrationRequest` (32 bytes) of the
/// new one. The username is the session's. A bad message is `400`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaquePasswordChangeStartRequest {
    /// base64url `CredentialRequest` (current password).
    pub request: String,
    /// base64url `RegistrationRequest` (new password).
    pub registration_request: String,
}

map_only_serde!(
    OpaquePasswordChangeStartRequest,
    "an OPAQUE password change start request object"
);

/// `POST /opaque/password/change` `{challenge_id, finalization, upload}` (SPEC §9.3, §11, D-064),
/// under a session: the current password's `CredentialFinalization` (64 bytes, the client's MAC)
/// and the new password's `RegistrationUpload` (192 bytes). The `upload` is checked first (`400`,
/// nothing consumed); a bad `challenge_id` or `finalization` is the uniform 401. `Debug` redacts
/// `finalization` and `upload`, and both strings are wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaquePasswordChangeRequest {
    /// base64url `challenge_id` of `/opaque/password/change/start`.
    pub challenge_id: String,
    /// base64url `CredentialFinalization`.
    pub finalization: String,
    /// base64url `RegistrationUpload`.
    pub upload: String,
}

map_only_serde!(
    OpaquePasswordChangeRequest,
    "an OPAQUE password change request object"
);

impl fmt::Debug for OpaquePasswordChangeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaquePasswordChangeRequest")
            .field("challenge_id", &self.challenge_id)
            .field("finalization", &"<redacted>")
            .field("upload", &"<redacted>")
            .finish()
    }
}

impl Drop for OpaquePasswordChangeRequest {
    fn drop(&mut self) {
        self.finalization.zeroize();
        self.upload.zeroize();
    }
}

/// `POST /opaque/password/reset/complete` `{token, upload}` (SPEC §9.4, §11, D-064): the reset
/// token and the new password's `RegistrationUpload` (192 bytes, made with
/// `/opaque/register/start` for the link's username). The `upload` is checked first (`400`, token
/// not consumed); a bad token is the uniform 401. `Debug` redacts both, and both are wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueResetCompleteRequest {
    /// base64url reset token (32 bytes).
    pub token: String,
    /// base64url `RegistrationUpload`.
    pub upload: String,
}

map_only_serde!(
    OpaqueResetCompleteRequest,
    "an OPAQUE password reset complete request object"
);

impl fmt::Debug for OpaqueResetCompleteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueResetCompleteRequest")
            .field("token", &"<redacted>")
            .field("upload", &"<redacted>")
            .finish()
    }
}

impl Drop for OpaqueResetCompleteRequest {
    fn drop(&mut self) {
        self.token.zeroize();
        self.upload.zeroize();
    }
}

/// `POST /opaque/password/reset/start` `{token, request}` (SPEC §9.4, §11, R4 C1, D-066): the
/// reset token and the new password's `RegistrationRequest` (32 bytes). The server evaluates
/// `request` under the OPRF key of **the token's account** (the username comes from the token,
/// never the body), and only while the token is live; the token is not consumed here. A bad
/// `request` is `400`; a bad, used or expired token is the uniform 401. `Debug` redacts the token,
/// and both are wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct OpaqueResetStartRequest {
    /// base64url reset token (32 bytes).
    pub token: String,
    /// base64url `RegistrationRequest`.
    pub request: String,
}

map_only_serde!(
    OpaqueResetStartRequest,
    "an OPAQUE password reset start request object"
);

impl fmt::Debug for OpaqueResetStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueResetStartRequest")
            .field("token", &"<redacted>")
            .field("request", &self.request)
            .finish()
    }
}

impl Drop for OpaqueResetStartRequest {
    fn drop(&mut self) {
        self.token.zeroize();
        self.request.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FINISH: &str = r#"{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","username":"alice","commitment":"c","response":"r"}"#;

    #[test]
    fn finish_request_shapes() {
        let r: LoginFinishRequest = decode_request(FINISH.as_bytes()).unwrap();
        assert_eq!(r.client_binding, None);
        assert_eq!(serde_json::to_string(&r).unwrap(), FINISH);
        let with = FINISH.replace(r#""r"}"#, r#""r","client_binding":"web-unbound"}"#);
        let r: LoginFinishRequest = decode_request(with.as_bytes()).unwrap();
        assert_eq!(r.client_binding.as_deref(), Some("web-unbound"));
        for bad in [
            FINISH.replace(r#""r"}"#, r#""r","client_binding":null}"#),
            FINISH.replace(r#""r"}"#, r#""r","client_binding":1}"#),
            FINISH.replace(r#""r"}"#, r#""r","x":1}"#),
            FINISH.replace(r#","response":"r""#, ""),
            FINISH.replace(
                r#""username":"alice""#,
                r#""username":"alice","username":"bob""#,
            ),
            r#"["AAAAAAAAAAAAAAAAAAAAAA","alice","c","r"]"#.to_owned(),
            "null".to_owned(),
            "{".to_owned(),
        ] {
            let e = decode_request::<LoginFinishRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
    }

    #[test]
    fn finish_request_debug_redacts_response() {
        let r: LoginFinishRequest =
            decode_request(FINISH.replace(r#""r"}"#, r#""SECRET-S"}"#).as_bytes()).unwrap();
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("SECRET-S"), "{dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn verify_request_shape_and_redaction() {
        let r: VerifyRequest = decode_request(br#"{"token":"SECRET-T"}"#).unwrap();
        assert_eq!(r.token, "SECRET-T");
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("SECRET-T"), "{dbg}");
        for bad in [
            r#"{}"#,
            r#"{"token":1}"#,
            r#"{"token":null}"#,
            r#"{"token":"a","x":1}"#,
            r#"{"token":"a","token":"b"}"#,
            r#"["a"]"#,
        ] {
            let e = decode_request::<VerifyRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
    }

    #[test]
    fn change_start_request_is_exactly_an_empty_object() {
        decode_request::<PasswordChangeStartRequest>(b"{}").unwrap();
        decode_request::<PasswordChangeStartRequest>(b" { } ").unwrap();
        for bad in [&b"[]"[..], b"null", br#"{"username":"alice"}"#, b"", b"{"] {
            let e = decode_request::<PasswordChangeStartRequest>(bad).unwrap_err();
            assert_eq!(e.status(), 400);
        }
    }

    const CHANGE: &str = r#"{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","commitment":"c","response":"r","new":{"salt":"AQIDBAUGBwgJCgsMDQ4PEA","kdf":{"alg":"argon2id","m_kib":19456,"t":2,"p":1},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#;

    #[test]
    fn change_request_shapes() {
        let r: PasswordChangeRequest = decode_request(CHANGE.as_bytes()).unwrap();
        assert_eq!(r.client_binding, None);
        assert_eq!(serde_json::to_string(&r).unwrap(), CHANGE);
        for bad in [
            // `new` is decoded strictly: bad salt, identity key, extra field, policy proof, array.
            CHANGE.replace("AQIDBAUGBwgJCgsMDQ4PEA", "AQID"),
            CHANGE.replace(
                "2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            CHANGE.replace(r#""p":1}"#, r#""p":1},"x":1"#),
            CHANGE.replace(r#""p":1}"#, r#""p":1},"policy_proof":"p""#),
            CHANGE.replace(
                r#"{"salt":"AQIDBAUGBwgJCgsMDQ4PEA","#,
                r#"["AQIDBAUGBwgJCgsMDQ4PEA","#,
            ),
            // The outer body.
            CHANGE.replace(r#""r","#, r#""r","client_binding":null,"#),
            CHANGE.replace(r#""r","#, r#""r","username":"alice","#),
            CHANGE.replace(r#""commitment":"c","#, ""),
            "{}".to_owned(),
        ] {
            let e = decode_request::<PasswordChangeRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
        let dbg = format!(
            "{:?}",
            decode_request::<PasswordChangeRequest>(
                CHANGE.replace(r#""r","#, r#""SECRET-S","#).as_bytes()
            )
            .unwrap()
        );
        assert!(!dbg.contains("SECRET-S"), "{dbg}");
    }

    #[test]
    fn reset_request_shapes() {
        let r: PasswordResetRequest = decode_request(br#"{"email":"a@b"}"#).unwrap();
        assert_eq!(r.email, "a@b");
        for bad in [
            &br#"{}"#[..],
            br#"{"email":1}"#,
            br#"{"email":"a@b","x":1}"#,
            br#"["a@b"]"#,
        ] {
            let e = decode_request::<PasswordResetRequest>(bad).unwrap_err();
            assert_eq!(e.status(), 400);
        }
        let complete = r#"{"token":"SECRET-T","new":{"salt":"AQIDBAUGBwgJCgsMDQ4PEA","kdf":{"alg":"argon2id","m_kib":19456,"t":2,"p":1},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#;
        let r: PasswordResetCompleteRequest = decode_request(complete.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&r).unwrap(), complete);
        assert!(!format!("{r:?}").contains("SECRET-T"));
        for bad in [
            complete.replace(r#""token":"SECRET-T","#, ""),
            complete.replace(r#""token":"SECRET-T""#, r#""token":null"#),
            complete.replace(r#""p":1}"#, r#""p":1},"x":1"#),
            complete.replace("AQIDBAUGBwgJCgsMDQ4PEA", "AQID"),
            complete.replace(r#""SECRET-T","#, r#""SECRET-T","username":"alice","#),
        ] {
            let e = decode_request::<PasswordResetCompleteRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
    }

    #[test]
    fn bodies() {
        assert_eq!(
            serde_json::to_string(&ErrorBody::CONFLICT).unwrap(),
            r#"{"error":"conflict"}"#
        );
        assert_eq!(
            serde_json::to_string(&StatusBody::CHECK_EMAIL).unwrap(),
            r#"{"status":"check_email"}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorBody::INVALID_CREDENTIALS).unwrap(),
            r#"{"error":"invalid_credentials"}"#
        );
    }

    #[test]
    fn opaque_request_shapes_and_redaction() {
        let r: OpaqueRegisterStartRequest =
            decode_request(br#"{"username":"Alice","request":"AAAA"}"#).unwrap();
        assert_eq!((r.username.as_str(), r.request.as_str()), ("Alice", "AAAA"));
        let r: OpaqueLoginStartRequest =
            decode_request(br#"{"username":"Alice","request":"AAAA"}"#).unwrap();
        assert_eq!(r.request, "AAAA");
        let fin: OpaqueRegisterFinishRequest =
            decode_request(br#"{"username":"a","email":"a@example.com","upload":"SECRET-UPLOAD"}"#)
                .unwrap();
        assert!(!format!("{fin:?}").contains("SECRET-UPLOAD"));
        let fin: OpaqueLoginFinishRequest = decode_request(
            br#"{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","username":"a","finalization":"SECRET-MAC"}"#,
        )
        .unwrap();
        let dbg = format!("{fin:?}");
        assert!(
            !dbg.contains("SECRET-MAC") && dbg.contains("<redacted>"),
            "{dbg}"
        );

        for bad in [
            r#"{"username":"a"}"#,
            r#"{"username":"a","request":"AAAA","x":1}"#,
            r#"{"username":"a","request":null}"#,
            r#"{"username":"a","request":1}"#,
            r#"{"username":"a","request":"A","request":"B"}"#,
            r#"["a","AAAA"]"#,
            "null",
        ] {
            assert_eq!(
                decode_request::<OpaqueLoginStartRequest>(bad.as_bytes())
                    .unwrap_err()
                    .status(),
                400,
                "{bad}"
            );
            assert_eq!(
                decode_request::<OpaqueRegisterStartRequest>(bad.as_bytes())
                    .unwrap_err()
                    .status(),
                400,
                "{bad}"
            );
        }
        for bad in [
            r#"{"username":"a","email":"a@b"}"#,
            r#"{"username":"a","email":"a@b","upload":"U","salt":"x"}"#,
            r#"{"challenge_id":"A","username":"a"}"#,
        ] {
            assert_eq!(
                decode_request::<OpaqueRegisterFinishRequest>(bad.as_bytes())
                    .unwrap_err()
                    .status(),
                400
            );
            assert_eq!(
                decode_request::<OpaqueLoginFinishRequest>(bad.as_bytes())
                    .unwrap_err()
                    .status(),
                400
            );
        }
    }

    #[test]
    fn opaque_change_and_reset_shapes_and_redaction() {
        let r: OpaquePasswordChangeStartRequest =
            decode_request(br#"{"request":"AAAA","registration_request":"BBBB"}"#).unwrap();
        assert_eq!(
            (r.request.as_str(), r.registration_request.as_str()),
            ("AAAA", "BBBB")
        );
        let c: OpaquePasswordChangeRequest = decode_request(
            br#"{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","finalization":"SECRET-MAC","upload":"SECRET-UP"}"#,
        )
        .unwrap();
        let dbg = format!("{c:?}");
        assert!(
            !dbg.contains("SECRET-MAC") && !dbg.contains("SECRET-UP"),
            "{dbg}"
        );
        let t: OpaqueResetCompleteRequest =
            decode_request(br#"{"token":"SECRET-T","upload":"SECRET-UP"}"#).unwrap();
        let dbg = format!("{t:?}");
        assert!(
            !dbg.contains("SECRET-T") && !dbg.contains("SECRET-UP"),
            "{dbg}"
        );

        for bad in [
            r#"{}"#,
            r#"{"request":"A"}"#,
            r#"{"request":"A","registration_request":"B","username":"a"}"#,
            r#"{"request":"A","registration_request":null}"#,
            r#"{"request":"A","request":"A","registration_request":"B"}"#,
            r#"["A","B"]"#,
        ] {
            let e = decode_request::<OpaquePasswordChangeStartRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
        for bad in [
            r#"{"challenge_id":"A","finalization":"F"}"#,
            r#"{"challenge_id":"A","finalization":"F","upload":"U","username":"a"}"#,
            r#"{"challenge_id":"A","finalization":"F","upload":1}"#,
            "null",
        ] {
            let e = decode_request::<OpaquePasswordChangeRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
        for bad in [
            r#"{"token":"T"}"#,
            r#"{"token":"T","upload":"U","new":{}}"#,
            r#"{"token":null,"upload":"U"}"#,
            r#"{"upload":"U"}"#,
        ] {
            let e = decode_request::<OpaqueResetCompleteRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
    }

    #[test]
    fn opaque_reset_start_shape_and_redaction() {
        let r: OpaqueResetStartRequest =
            decode_request(br#"{"token":"SECRET-T","request":"AAAA"}"#).unwrap();
        assert_eq!(r.request, "AAAA");
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("SECRET-T"), "{dbg}");
        for bad in [
            r#"{"token":"T"}"#,
            r#"{"request":"A"}"#,
            r#"{"token":"T","request":"A","username":"alice"}"#,
            r#"{"token":"T","request":null}"#,
            r#"{"token":"T","token":"T","request":"A"}"#,
            r#"["T","A"]"#,
        ] {
            let e = decode_request::<OpaqueResetStartRequest>(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), 400, "{bad}");
        }
    }
}
