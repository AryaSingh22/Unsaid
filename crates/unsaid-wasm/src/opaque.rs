//! OPAQUE exports (SPEC §11, Mode 3; S20a, D-063): thin wrappers over `unsaid-opaque`, which is
//! itself a thin wrapper over opaque-ke. No OPAQUE cryptography here (CLAUDE.md rule 2).
//!
//! **Client** (the Web Worker): [`opaque_register_start`] / [`opaque_register_finish`] and
//! [`opaque_login_start`] / [`opaque_login_finish`]. The password is the same
//! [`NormalizedPassword`] handle the Schnorr flow uses (RFC 8265 OpaqueString, SPEC §5): OPAQUE's
//! `pw_bytes` are its bytes. The protocol states ([`OpaqueRegistration`], [`OpaqueLogin`]) are
//! opaque handles with only the outgoing message as a getter; the `finish` functions take them by
//! value, so a state is consumed (and zeroized by opaque-ke) exactly once. `opaque_login_finish`
//! verifies the server's key-exchange MAC (mutual authentication): a wrong password, an unknown
//! user, a wrong server setup or a wrong realm all throw `invalid_credentials`, and nothing is
//! returned to send. The session key is dropped (zeroized): sessions stay cookie-based (SPEC §11
//! "optional" channel binding is not done, D-063).
//!
//! **Server** (`ServerContext` methods, after [`ServerContext::set_opaque_server_setup`]): the
//! request decoders and the two state-machine steps the router calls, in the order described in
//! the header comment of `packages/server/src/router.ts`:
//! - `opaque/register/start`: [`decode_opaque_register_start_request`], read the record,
//!   [`ServerContext::opaque_register_start`] (stateless; the account's OPRF key only for a free
//!   or pending name, a per-name fake key otherwise, R4 C1, D-066);
//! - `opaque/register/finish`: [`ServerContext::decode_opaque_register_finish_request`], then the
//!   same enumeration-safe registration as `register` (SPEC §9.1);
//! - `opaque/login/start`: [`decode_opaque_login_start_request`], count the attempt (D-063), read
//!   the record, [`ServerContext::opaque_login_start`], store the login state with the challenge;
//! - `opaque/login/finish`: [`decode_opaque_login_finish_request`], consume the challenge,
//!   [`ServerContext::verify_opaque_login`];
//! - `opaque/password/change/start` (S20b, D-064): [`decode_opaque_password_change_start_request`],
//!   the session, count the attempt, read the record, [`ServerContext::opaque_change_start`]
//!   (a login start for the current password plus the OPRF evaluation of the new one), store the
//!   state with an `opaque-change` challenge;
//! - `opaque/password/change`: [`ServerContext::decode_opaque_password_change_request`] (the new
//!   `upload` first), the session, consume the challenge, [`ServerContext::verify_opaque_change`],
//!   then the transport's compare-and-swap;
//! - `opaque/password/reset/start` (R4 C1, D-066): [`decode_opaque_reset_start_request`] (the
//!   `request` first, then the token's hash), the transport checks the token is live **without
//!   consuming it** and reads its account, then [`ServerContext::opaque_reset_start`] under that
//!   account's username;
//! - `opaque/password/reset/complete`: [`ServerContext::decode_opaque_reset_complete_request`]
//!   (the `upload` first, then the token's hash), then the transport's reset.
//!
//! OPAQUE has no Schnorr `ACTION`: the change's finalization does not bind the new `upload`. The
//! single-use challenge, the session and TLS carry that binding (D-064).

use rand_core::{OsRng, RngCore};
use serde::Serialize;
use unsaid_core::{ChallengeId, NormalizedUsername, normalize_username};
use unsaid_opaque::{
    ClientLoginState, ClientRegistrationState, OpaqueError, OpaqueRecord, OpaqueServer,
    OpaqueServerSetup, RegistrationKey, ServerLoginState,
};
use unsaid_server::{
    AuthFault, InternalFault, NormalizedEmail, OpaqueLoginFinishRequest, OpaqueLoginStartRequest,
    OpaquePasswordChangeRequest, OpaquePasswordChangeStartRequest, OpaqueRecordBytes,
    OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest, OpaqueResetCompleteRequest,
    OpaqueResetStartRequest, RecordMode, RequestFault, ServerError, Status, VerificationToken,
    VerificationTokenHash, decode_request,
};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

use crate::client::NormalizedPassword;
use crate::error::WasmError;
use crate::server::{ServerContext, invariant, stored_username, timestamp};

/// The stored challenge purpose of an OPAQUE login (D-063). Not a transcript purpose: OPAQUE has
/// no Schnorr transcript.
pub const OPAQUE_LOGIN_PURPOSE: &str = "opaque-login";

/// The stored challenge purpose of an OPAQUE password change (D-064): issued by
/// `/opaque/password/change/start` to the session's user, accepted only by
/// `/opaque/password/change`.
pub const OPAQUE_CHANGE_PURPOSE: &str = "opaque-change";

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// Client-side errors: one code per cause the UI can explain (as `unsaid_core::Error`'s mapping).
fn client_error(e: OpaqueError) -> WasmError {
    match e {
        // A server message that does not decode: the TS client reports `invalid_response`.
        OpaqueError::Malformed => WasmError::client("invalid_encoding", "malformed OPAQUE message"),
        // Wrong password, unknown user, server MAC mismatch (mutual authentication), wrong realm.
        OpaqueError::AuthFailed => {
            WasmError::client("invalid_credentials", "OPAQUE authentication failed")
        }
        OpaqueError::InvalidInput => WasmError::invalid_argument("invalid OPAQUE input"),
        OpaqueError::Internal => WasmError::client("internal_error", "internal OPAQUE error"),
    }
}

/// Strict base64url of a server message (any length; opaque-ke checks the length).
fn client_message(b64: &str) -> Result<Zeroizing<Vec<u8>>, WasmError> {
    Ok(Zeroizing::new(unsaid_core::encoding::decode(b64)?))
}

/// A client registration in progress (SPEC §11): the OPRF blind stays inside. Pass it to
/// [`opaque_register_finish`], which consumes it; `free()` it if the flow is abandoned.
#[wasm_bindgen]
pub struct OpaqueRegistration {
    state: ClientRegistrationState,
    message: String,
}

#[wasm_bindgen]
impl OpaqueRegistration {
    /// The `RegistrationRequest` (base64url, 32 bytes): `request` of `/opaque/register/start`.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }
}

/// Starts an OPAQUE registration: blinds the normalized password (SPEC §5, §11).
///
/// Throws `UnsaidError`: `invalid_argument` (password length), `internal_error`.
#[wasm_bindgen(js_name = opaqueRegisterStart)]
pub fn opaque_register_start(
    password: &NormalizedPassword,
) -> Result<OpaqueRegistration, WasmError> {
    let start = unsaid_opaque::client_register_start(&mut OsRng, password.0.as_bytes())
        .map_err(client_error)?;
    Ok(OpaqueRegistration {
        state: start.state,
        message: unsaid_core::encoding::encode(&start.message),
    })
}

/// Finishes an OPAQUE registration: unblinds `response` (base64url `RegistrationResponse` from
/// `/opaque/register/start`), runs the `kdf_v1` Argon2id KSF, seals the envelope bound to
/// `username` (typed or normalized; normalized here) and `realm` (the client's own configuration,
/// never a server response), and returns the `RegistrationUpload` (base64url, 192 bytes):
/// `upload` of `/opaque/register/finish`. Consumes `registration`.
///
/// Throws `UnsaidError`: `invalid_encoding` (response), `invalid_argument`, `internal_error`,
/// or a username normalization code.
#[wasm_bindgen(js_name = opaqueRegisterFinish)]
pub fn opaque_register_finish(
    registration: OpaqueRegistration,
    password: &NormalizedPassword,
    realm: &str,
    username: &str,
    response: &str,
) -> Result<String, WasmError> {
    let username = normalize_username(username)?;
    let response = client_message(response)?;
    let upload = unsaid_opaque::client_register_finish(
        &mut OsRng,
        registration.state,
        password.0.as_bytes(),
        realm,
        username.as_str(),
        &response,
    )
    .map_err(client_error)?;
    let upload = Zeroizing::new(upload);
    Ok(unsaid_core::encoding::encode(&upload))
}

/// A client login in progress (SPEC §11): the OPRF blind and the ephemeral key-exchange secret
/// stay inside. Pass it to [`opaque_login_finish`], which consumes it; `free()` it if the flow is
/// abandoned.
#[wasm_bindgen]
pub struct OpaqueLogin {
    state: ClientLoginState,
    message: String,
}

#[wasm_bindgen]
impl OpaqueLogin {
    /// The `CredentialRequest` (base64url, 96 bytes): `request` of `/opaque/login/start`.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }
}

/// Starts an OPAQUE login: blinds the normalized password and creates the first key-exchange
/// message (SPEC §11).
///
/// Throws `UnsaidError`: `invalid_argument` (password length), `internal_error`.
#[wasm_bindgen(js_name = opaqueLoginStart)]
pub fn opaque_login_start(password: &NormalizedPassword) -> Result<OpaqueLogin, WasmError> {
    let start = unsaid_opaque::client_login_start(&mut OsRng, password.0.as_bytes())
        .map_err(client_error)?;
    Ok(OpaqueLogin {
        state: start.state,
        message: unsaid_core::encoding::encode(&start.message),
    })
}

/// Finishes an OPAQUE login: opens the envelope with `response` (base64url `CredentialResponse`
/// from `/opaque/login/start`) and **verifies the server's key-exchange MAC** (mutual
/// authentication, SPEC §11), with `realm` from the client's own configuration and `username`
/// (typed or normalized). Returns the `CredentialFinalization` (base64url, 64 bytes):
/// `finalization` of `/opaque/login/finish`. Consumes `login`; the session key is dropped.
///
/// Throws `UnsaidError`: `invalid_credentials` (wrong password, unknown user, server
/// authentication failed: send nothing), `invalid_encoding` (response), `invalid_argument`,
/// `internal_error`, or a username normalization code.
#[wasm_bindgen(js_name = opaqueLoginFinish)]
pub fn opaque_login_finish(
    login: OpaqueLogin,
    password: &NormalizedPassword,
    realm: &str,
    username: &str,
    response: &str,
) -> Result<String, WasmError> {
    let username = normalize_username(username)?;
    let response = client_message(response)?;
    let finish = unsaid_opaque::client_login_finish(
        &mut OsRng,
        login.state,
        password.0.as_bytes(),
        realm,
        username.as_str(),
        &response,
    )
    .map_err(client_error)?;
    // `finish.session_key` is zeroized when `finish` drops here.
    Ok(unsaid_core::encoding::encode(&finish.message))
}

// ---------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------

/// A fresh `opaque_server_setup` (SPEC §7.2, §11; 128 bytes) from the system RNG, for an operator
/// to store as a server secret (env / secret file / KMS). Never store it in the user DB, never log
/// it (CLAUDE.md rule 3). Wipe the returned `Uint8Array` once it is written.
#[wasm_bindgen(js_name = generateOpaqueServerSetup)]
pub fn generate_opaque_server_setup() -> Vec<u8> {
    let setup = OpaqueServerSetup::generate(&mut OsRng);
    setup.to_bytes().to_vec()
}

/// A request's OPAQUE message: strict base64url, else `400` (it depends only on the request).
fn request_message(b64: &str) -> Result<Zeroizing<Vec<u8>>, WasmError> {
    unsaid_core::encoding::decode(b64)
        .map(Zeroizing::new)
        .map_err(|_| ServerError::InvalidRequest(RequestFault::OpaqueMessage).into())
}

/// Server-side errors of the start and registration steps: a message that does not decode is the
/// request's fault (`400`); anything else is internal (`500`).
fn request_error(e: OpaqueError) -> WasmError {
    match e {
        OpaqueError::Malformed | OpaqueError::InvalidInput => {
            ServerError::InvalidRequest(RequestFault::OpaqueMessage).into()
        }
        OpaqueError::AuthFailed | OpaqueError::Internal => {
            ServerError::Internal(InternalFault::Invariant).into()
        }
    }
}

fn request_username(username: &str) -> Result<NormalizedUsername, WasmError> {
    normalize_username(username)
        .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)).into())
}

/// A strictly decoded `/opaque/register/start` body (SPEC §11, D-063) with its normalized
/// username. The `RegistrationRequest` stays inside; [`ServerContext::opaque_register_start`]
/// decodes it.
#[wasm_bindgen]
pub struct OpaqueRegisterStart {
    username: NormalizedUsername,
    request: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl OpaqueRegisterStart {
    /// The normalized username (the record key and the log reference).
    #[wasm_bindgen(getter)]
    pub fn username(&self) -> String {
        self.username.as_str().to_owned()
    }
}

/// Decodes a `/opaque/register/start` body (UTF-8 JSON bytes): strict body, username
/// normalization and the `request`'s base64url (all `400`).
#[wasm_bindgen(js_name = decodeOpaqueRegisterStartRequest)]
pub fn decode_opaque_register_start_request(body: &[u8]) -> Result<OpaqueRegisterStart, WasmError> {
    let req: OpaqueRegisterStartRequest = decode_request(body)?;
    let username = request_username(&req.username)?;
    let request = request_message(&req.request)?;
    Ok(OpaqueRegisterStart { username, request })
}

/// A strictly decoded `/opaque/password/reset/start` body (SPEC §9.4, §11, R4 C1, D-066): the
/// reset token's hash and the new password's `RegistrationRequest`. The token was wiped in
/// [`decode_opaque_reset_start_request`]; the request stays inside.
#[wasm_bindgen]
pub struct OpaqueResetStart {
    token_hash: VerificationTokenHash,
    request: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl OpaqueResetStart {
    /// base64url SHA-256 of the token: the stored lookup key to check (**not** consume).
    #[wasm_bindgen(getter, js_name = tokenHash)]
    pub fn token_hash(&self) -> String {
        self.token_hash.to_base64()
    }
}

/// Decodes a `/opaque/password/reset/start` body (UTF-8 JSON bytes) in the order of
/// `password/reset/complete`: strict body and the `request`'s base64url (both `400`), then the
/// token, strictly decoded and hashed (the uniform `401` if it is not 32 bytes of base64url). The
/// token never reaches JS.
#[wasm_bindgen(js_name = decodeOpaqueResetStartRequest)]
pub fn decode_opaque_reset_start_request(body: &[u8]) -> Result<OpaqueResetStart, WasmError> {
    let req: OpaqueResetStartRequest = decode_request(body)?;
    let request = request_message(&req.request)?;
    let token_hash = VerificationToken::from_base64(&req.token)
        .map_err(|_| ServerError::from(AuthFault::MalformedResetToken))?
        .hash();
    Ok(OpaqueResetStart {
        token_hash,
        request,
    })
}

/// The validated `/opaque/register/finish` request, normalized, as the transport stores it.
#[derive(Serialize)]
struct RegisterFinishOut<'a> {
    username: &'a str,
    email: &'a str,
    opaque_record: OpaqueRecordBytes,
}

/// A strictly decoded `/opaque/login/start` body (SPEC §11, D-063) with its normalized username.
/// The `CredentialRequest` stays inside; [`ServerContext::opaque_login_start`] decodes it.
#[wasm_bindgen]
pub struct OpaqueLoginStart {
    username: NormalizedUsername,
    request: Zeroizing<Vec<u8>>,
}

#[wasm_bindgen]
impl OpaqueLoginStart {
    /// The normalized username (the rate-limit and record key).
    #[wasm_bindgen(getter)]
    pub fn username(&self) -> String {
        self.username.as_str().to_owned()
    }
}

/// Decodes a `/opaque/login/start` body (UTF-8 JSON bytes): strict body, username normalization
/// and the `request`'s base64url (all `400`).
#[wasm_bindgen(js_name = decodeOpaqueLoginStartRequest)]
pub fn decode_opaque_login_start_request(body: &[u8]) -> Result<OpaqueLoginStart, WasmError> {
    let req: OpaqueLoginStartRequest = decode_request(body)?;
    let username = request_username(&req.username)?;
    let request = request_message(&req.request)?;
    Ok(OpaqueLoginStart { username, request })
}

/// What [`ServerContext::opaque_login_start`] produced: the challenge id, the response for the
/// client and the sealed login state for the challenge store.
#[wasm_bindgen]
pub struct OpaqueLoginStarted {
    challenge_id: ChallengeId,
    response: String,
    state: String,
}

#[wasm_bindgen]
impl OpaqueLoginStarted {
    /// The new challenge's id (base64url, 16 bytes, fresh from the system RNG). Store the
    /// challenge under exactly this id: the sealed `state` opens only with it (R4 I1, D-067).
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> String {
        self.challenge_id.to_base64()
    }

    /// The `CredentialResponse` (base64url, 320 bytes): `response` of the answer. Same length and
    /// shape for every username (SPEC §10.2, D-062 (7)).
    #[wasm_bindgen(getter)]
    pub fn response(&self) -> String {
        self.response.clone()
    }

    /// The server login state, **sealed** (base64url of `nonce || ciphertext || tag`,
    /// XChaCha20-Poly1305 under a key derived from `server_secret`, bound to the challenge id,
    /// purpose, username and the `record_rev` read; R4 I1, D-067), to store with the challenge
    /// until `login/finish`. Reading it from the store gives nothing: the expected client MAC
    /// inside is encrypted. Still never send it to a client or log it.
    #[wasm_bindgen(getter)]
    pub fn state(&self) -> String {
        self.state.clone()
    }
}

/// A strictly decoded `/opaque/login/finish` body (SPEC §11, D-063) with its normalized username
/// and decoded challenge id. The finalization stays inside; [`ServerContext::verify_opaque_login`]
/// decodes it.
#[wasm_bindgen]
pub struct OpaqueLoginFinish {
    req: OpaqueLoginFinishRequest,
    username: NormalizedUsername,
    challenge_id: ChallengeId,
}

#[wasm_bindgen]
impl OpaqueLoginFinish {
    /// The normalized username (the rate-limit and record key).
    #[wasm_bindgen(getter)]
    pub fn username(&self) -> String {
        self.username.as_str().to_owned()
    }

    /// The canonical base64url challenge id to consume.
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> String {
        self.challenge_id.to_base64()
    }
}

/// Decodes a `/opaque/login/finish` body (UTF-8 JSON bytes) in the order of `login/finish`: strict
/// body, then username normalization (both `400`), then the challenge id (`401`, SPEC §8.5
/// exception).
#[wasm_bindgen(js_name = decodeOpaqueLoginFinishRequest)]
pub fn decode_opaque_login_finish_request(body: &[u8]) -> Result<OpaqueLoginFinish, WasmError> {
    let req: OpaqueLoginFinishRequest = decode_request(body)?;
    let username = request_username(&req.username)?;
    let challenge_id = ChallengeId::from_base64(&req.challenge_id)
        .map_err(|_| ServerError::from(AuthFault::MalformedChallengeId))?;
    Ok(OpaqueLoginFinish {
        req,
        username,
        challenge_id,
    })
}

impl ServerContext {
    /// The OPAQUE server, or a configuration error (no status: answer `500`).
    fn opaque_server(&self) -> Result<&OpaqueServer, WasmError> {
        self.opaque
            .as_ref()
            .ok_or(WasmError::opaque_not_configured())
    }
}

#[wasm_bindgen]
impl ServerContext {
    /// Loads the deployment's `opaque_server_setup` (SPEC §7.2, §11): exactly 128 bytes from the
    /// secret store. The WASM copy is wiped here; the caller should wipe its own `Uint8Array`.
    /// Required before any other OPAQUE method.
    ///
    /// Throws `UnsaidError` with code `invalid_config` if the bytes do not decode.
    #[wasm_bindgen(js_name = setOpaqueServerSetup)]
    pub fn set_opaque_server_setup(&mut self, setup: Vec<u8>) -> Result<(), WasmError> {
        let setup = Zeroizing::new(setup);
        let setup = OpaqueServerSetup::from_bytes(&setup)
            .map_err(|_| WasmError::invalid_config("opaque server setup does not decode"))?;
        let server = OpaqueServer::new(setup, &self.realm)
            .map_err(|_| WasmError::invalid_config("realm is not a valid OPAQUE identifier"))?;
        self.opaque = Some(server);
        Ok(())
    }

    /// Whether an OPAQUE setup is loaded.
    #[wasm_bindgen(getter, js_name = opaqueEnabled)]
    pub fn opaque_enabled(&self) -> bool {
        self.opaque.is_some()
    }

    /// `/opaque/register/start` (SPEC §11, R4 C1, D-066): evaluates the blinded password and
    /// returns the `RegistrationResponse` (base64url, 64 bytes). `record` is the stored record
    /// JSON as read now by `start.username`, or `undefined`.
    ///
    /// The account's own OPRF key (the one `login/start` uses) is used **only** when the name is
    /// free or its record is `pending_verification` (its owner re-registers through here). For
    /// any other record (active or locked, any mode) the evaluation runs under a stable per-name
    /// fake key, so this route is no uncounted oracle for an account's login key. A registration
    /// for a taken name never stores its upload anyway (SPEC §9.1). A reset uses
    /// [`ServerContext::opaque_reset_start`] instead.
    ///
    /// Equal work: one record parse (the stored record or the fake template, as
    /// `loginStartParams`), one HMAC for the fake key and one OPRF evaluation on every path.
    ///
    /// Throws `400` if the `RegistrationRequest` does not decode, `500` if `record` does not decode
    /// or belongs to another username.
    #[wasm_bindgen(js_name = opaqueRegisterStart)]
    pub fn opaque_register_start(
        &self,
        start: &OpaqueRegisterStart,
        record: Option<String>,
    ) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let (record, exists) = self.load_record(&start.username, record.as_deref())?;
        let fake_id = self.opaque_fake_credential_id(&start.username)?;
        let account_key = !exists || record.status == Status::PendingVerification;
        let key = if account_key {
            RegistrationKey::Account
        } else {
            RegistrationKey::Fake(&fake_id)
        };
        let response = server
            .register_start(start.username.as_str(), key, &start.request)
            .map_err(request_error)?;
        Ok(unsaid_core::encoding::encode(&response))
    }

    /// `/opaque/password/reset/start` (SPEC §9.4, §11, R4 C1, D-066), run after the transport
    /// found `start.tokenHash` live (not consumed) and read the token's account: evaluates the
    /// blinded new password under **that account's** OPRF key (`username` as stored, from the
    /// token's record, never from the request) and returns the `RegistrationResponse`
    /// (base64url, 64 bytes), for the upload of `/opaque/password/reset/complete`.
    ///
    /// Throws `400` if the `RegistrationRequest` does not decode, `500` if `username` is not
    /// normalized.
    #[wasm_bindgen(js_name = opaqueResetStart)]
    pub fn opaque_reset_start(
        &self,
        start: &OpaqueResetStart,
        username: &str,
    ) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let username = stored_username(username)?;
        let response = server
            .register_start(username.as_str(), RegistrationKey::Account, &start.request)
            .map_err(request_error)?;
        Ok(unsaid_core::encoding::encode(&response))
    }

    /// Validates a `/opaque/register/finish` body (SPEC §11, §9.1): strict shape, username and
    /// email normalization, and the `upload` as a strict OPAQUE `RegistrationUpload` (all `400`).
    /// Returns the normalized `{"username","email","opaque_record"}` JSON for the new
    /// `pending_verification` `opaque-v1` record.
    #[wasm_bindgen(js_name = decodeOpaqueRegisterFinishRequest)]
    pub fn decode_opaque_register_finish_request(&self, body: &[u8]) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let req: OpaqueRegisterFinishRequest = decode_request(body)?;
        let username = request_username(&req.username)?;
        let email = NormalizedEmail::parse(&req.email)
            .ok_or(ServerError::InvalidRequest(RequestFault::Email))?;
        let opaque_record = upload_record(server, &req.upload)?;
        let out = RegisterFinishOut {
            username: username.as_str(),
            email: email.as_str(),
            opaque_record,
        };
        serde_json::to_string(&out).map_err(|_| invariant())
    }

    /// `/opaque/login/start` (SPEC §11, §10.2, D-063), run after the attempt was counted:
    /// answers from `record` (the stored record JSON, or `undefined` for an unknown username).
    ///
    /// Equal work: exactly one strict record parse on both paths (the stored record or the fake
    /// template, as `loginStartParams`). Only an **active `opaque-v1`** record is used; every
    /// other case (unknown user, another mode, a pending or locked record) runs opaque-ke's
    /// built-in dummy record (D-062 (7)), so the response has the same length and shape and a
    /// locked account is no guessing oracle (D-063).
    ///
    /// The new challenge id is made here and the server login state is sealed to it, the purpose
    /// `opaque-login`, the username and the `record_rev` of `record` (none for an unknown name):
    /// store the challenge under [`OpaqueLoginStarted::challenge_id`] with that `record_rev`
    /// (R4 I1, D-067).
    ///
    /// Throws `400` if the `CredentialRequest` does not decode, `500` if `record` does not decode,
    /// belongs to another username, or holds an `opaque_record` that does not decode.
    #[wasm_bindgen(js_name = opaqueLoginStart)]
    pub fn opaque_login_start(
        &self,
        start: &OpaqueLoginStart,
        record: Option<String>,
    ) -> Result<OpaqueLoginStarted, WasmError> {
        let started = self.answer_credential_request(
            &start.username,
            record.as_deref(),
            &start.request,
            OPAQUE_LOGIN_PURPOSE,
        )?;
        Ok(OpaqueLoginStarted {
            challenge_id: started.challenge_id,
            response: started.response,
            state: started.state,
        })
    }

    /// `/opaque/login/finish` (SPEC §11, D-063): the stored challenge's fields as the transport
    /// consumed them with `finish.challengeId` (`id`, `username` it was issued for, `purpose`,
    /// `expires_at` in unix seconds, the sealed login `state`, the `record_rev` stored with it or
    /// `undefined`/`null`), checked against `finish` and `now` (unix seconds); then the state is
    /// opened (it must have been sealed to this challenge id, `opaque-login`, this username and
    /// that `record_rev`, R4 I1, D-067) and the client's MAC is checked with opaque-ke against it,
    /// and the result is accepted only for an active `opaque-v1` `record` (the stored record JSON
    /// as read now, or `undefined`; one parse on both paths). Returns the user id (base64url).
    ///
    /// The transport counted this login at `opaque/login/start`; here nothing is counted. It must
    /// also check that the record's `record_rev` is the one read at `opaque/login/start`.
    ///
    /// Throws the uniform `401` for every authentication failure (id, expiry, username, purpose,
    /// a state that does not open, a malformed or wrong finalization, an unknown or inactive or
    /// non-OPAQUE record), and `500` if the stored state is not base64url, `record_rev` is not a
    /// whole number, `record` does not decode, or `record` belongs to another username.
    #[allow(clippy::too_many_arguments)] // One argument per stored challenge field.
    #[wasm_bindgen(js_name = verifyOpaqueLogin)]
    pub fn verify_opaque_login(
        &self,
        finish: &OpaqueLoginFinish,
        id: &str,
        username: &str,
        purpose: &str,
        expires_at: f64,
        state: &str,
        record_rev: Option<f64>,
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        self.verify_finalization(
            Expected {
                purpose: OPAQUE_LOGIN_PURPOSE,
                challenge_id: &finish.challenge_id,
                username: &finish.username,
                finalization: &finish.req.finalization,
            },
            StoredOpaqueChallenge {
                id,
                username,
                purpose,
                expires_at,
                state,
                record_rev,
            },
            record.as_deref(),
            now,
        )
    }

    /// `/opaque/password/change/start` (SPEC §9.3, §11, D-064), run after the session was checked
    /// and the attempt counted: `username` is the session user's (as stored), `record` the stored
    /// record JSON as read now (by user id). Answers the current password's `CredentialRequest`
    /// exactly as [`ServerContext::opaque_login_start`] does (one record parse; only an active
    /// `opaque-v1` record is used, every other case gets the dummy, same shape), and evaluates the
    /// new password's `RegistrationRequest` under the same username's OPRF key, as
    /// `/opaque/register/start` does.
    ///
    /// As at login start, the challenge id is made here and the state is sealed to it, purpose
    /// `opaque-change`, `username` and the record's `record_rev` (R4 I1, D-067).
    ///
    /// Throws `400` if either message does not decode, `500` if `username` is not normalized,
    /// `record` does not decode or belongs to another username.
    #[wasm_bindgen(js_name = opaqueChangeStart)]
    pub fn opaque_change_start(
        &self,
        start: &OpaqueChangeStart,
        username: &str,
        record: Option<String>,
    ) -> Result<OpaqueChangeStarted, WasmError> {
        let server = self.opaque_server()?;
        let username = stored_username(username)?;
        let started = self.answer_credential_request(
            &username,
            record.as_deref(),
            &start.request,
            OPAQUE_CHANGE_PURPOSE,
        )?;
        let registration_response = server
            .register_start(
                username.as_str(),
                RegistrationKey::Account,
                &start.registration_request,
            )
            .map_err(request_error)?;
        Ok(OpaqueChangeStarted {
            challenge_id: started.challenge_id,
            response: started.response,
            registration_response: unsaid_core::encoding::encode(&registration_response),
            state: started.state,
        })
    }

    /// Decodes a `/opaque/password/change` body (SPEC §9.3, §11, D-064) in the order of
    /// `password/change`: strict body, then the `upload` as a strict OPAQUE `RegistrationUpload`
    /// (both `400`, nothing consumed), then the challenge id (the uniform `401`).
    #[wasm_bindgen(js_name = decodeOpaquePasswordChangeRequest)]
    pub fn decode_opaque_password_change_request(
        &self,
        body: &[u8],
    ) -> Result<OpaquePasswordChange, WasmError> {
        let server = self.opaque_server()?;
        let req: OpaquePasswordChangeRequest = decode_request(body)?;
        let new = upload_record(server, &req.upload)?;
        let challenge_id = ChallengeId::from_base64(&req.challenge_id)
            .map_err(|_| ServerError::from(AuthFault::MalformedChallengeId))?;
        Ok(OpaquePasswordChange {
            req,
            challenge_id,
            new,
        })
    }

    /// `/opaque/password/change` (SPEC §9.3, §11, D-064): as [`ServerContext::verify_opaque_login`],
    /// for a challenge of purpose `opaque-change` issued to `username`, the session user's (as
    /// stored). `record` is the stored record JSON as read now (by user id). Returns the user id.
    ///
    /// The transport counted this change at `/opaque/password/change/start`; here nothing is
    /// counted. It must also check that the record's `record_rev` is the one read at start, and
    /// swap on it.
    ///
    /// Throws the uniform `401` for every authentication failure (a state that does not open
    /// included), `500` if the stored state is not base64url, `record_rev` is not a whole number,
    /// `record` does not decode, `username` is not normalized, or `record` belongs to another user.
    #[allow(clippy::too_many_arguments)] // One argument per stored challenge field.
    #[wasm_bindgen(js_name = verifyOpaqueChange)]
    pub fn verify_opaque_change(
        &self,
        change: &OpaquePasswordChange,
        username: &str,
        id: &str,
        issued_for: &str,
        purpose: &str,
        expires_at: f64,
        state: &str,
        record_rev: Option<f64>,
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        let username = stored_username(username)?;
        self.verify_finalization(
            Expected {
                purpose: OPAQUE_CHANGE_PURPOSE,
                challenge_id: &change.challenge_id,
                username: &username,
                finalization: &change.req.finalization,
            },
            StoredOpaqueChallenge {
                id,
                username: issued_for,
                purpose,
                expires_at,
                state,
                record_rev,
            },
            record.as_deref(),
            now,
        )
    }

    /// Decodes a `/opaque/password/reset/complete` body (SPEC §9.4, §11, D-064) in the order of
    /// `password/reset/complete`: strict body, then the `upload` as a strict OPAQUE
    /// `RegistrationUpload` (both `400`, token not consumed), then the token, strictly decoded and
    /// hashed (the uniform `401` if it is not 32 bytes of base64url). The token never reaches JS.
    #[wasm_bindgen(js_name = decodeOpaqueResetCompleteRequest)]
    pub fn decode_opaque_reset_complete_request(
        &self,
        body: &[u8],
    ) -> Result<OpaqueResetComplete, WasmError> {
        let server = self.opaque_server()?;
        let req: OpaqueResetCompleteRequest = decode_request(body)?;
        let new = upload_record(server, &req.upload)?;
        let token_hash = VerificationToken::from_base64(&req.token)
            .map_err(|_| ServerError::from(AuthFault::MalformedResetToken))?
            .hash();
        Ok(OpaqueResetComplete { token_hash, new })
    }
}

/// What the finalization must match: the purpose this endpoint accepts, and the request's
/// challenge id, username and `CredentialFinalization` (base64url).
struct Expected<'a> {
    purpose: &'static str,
    challenge_id: &'a ChallengeId,
    username: &'a NormalizedUsername,
    finalization: &'a str,
}

/// A consumed OPAQUE challenge as the transport stored it.
struct StoredOpaqueChallenge<'a> {
    id: &'a str,
    username: &'a str,
    purpose: &'a str,
    expires_at: f64,
    state: &'a str,
    record_rev: Option<f64>,
}

/// A `CredentialRequest` answered: the new challenge id, the `CredentialResponse` (base64url) and
/// the sealed server login state (base64url).
struct CredentialAnswer {
    challenge_id: ChallengeId,
    response: String,
    state: String,
}

/// Domain label of the associated data that binds a sealed OPAQUE login state to its challenge.
const STATE_AAD_LABEL: &[u8] = b"unsaid/opaque-state/v1";

/// The associated data of a sealed OPAQUE login state (R4 I1, D-067):
///
/// ```text
/// "unsaid/opaque-state/v1" || challenge_id (16)
///   || u32_le(len(purpose)) || purpose || u32_le(len(username_norm)) || username_norm
///   || 0x00                          (no record when the challenge was issued)
///    | 0x01 || u64_le(record_rev)    (the record's revision then)
/// ```
fn state_aad(
    challenge_id: &ChallengeId,
    purpose: &str,
    username: &NormalizedUsername,
    record_rev: Option<u64>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(STATE_AAD_LABEL.len() + 16 + 8 + purpose.len() + 64 + 9);
    aad.extend_from_slice(STATE_AAD_LABEL);
    aad.extend_from_slice(challenge_id.as_bytes());
    for part in [purpose.as_bytes(), username.as_bytes()] {
        // Both are short (a purpose constant, a normalized username), so this never saturates.
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        aad.extend_from_slice(&len.to_le_bytes());
        aad.extend_from_slice(part);
    }
    match record_rev {
        None => aad.push(0),
        Some(rev) => {
            aad.push(1);
            aad.extend_from_slice(&rev.to_le_bytes());
        }
    }
    aad
}

/// A stored `record_rev` (a JS number, or none) as `u64`: a whole number in `0..=2^53`, else the
/// server's fault (`500`).
fn stored_record_rev(rev: Option<f64>) -> Result<Option<u64>, WasmError> {
    match rev {
        None => Ok(None),
        Some(r) if r.is_finite() && r >= 0.0 && r.fract() == 0.0 && r <= 2f64.powi(53) => {
            Ok(Some(r as u64))
        }
        Some(_) => Err(invariant()),
    }
}

/// A fresh challenge id from the system RNG.
fn new_challenge_id() -> Result<ChallengeId, WasmError> {
    let mut bytes = [0u8; ChallengeId::LEN];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| invariant())?;
    Ok(ChallengeId::from_bytes(bytes))
}

impl ServerContext {
    /// One `CredentialRequest` answered (the start of an OPAQUE login or change): one record
    /// parse on both paths; only an active `opaque-v1` record is used, every other case runs
    /// opaque-ke's dummy record (D-062 (7), D-063). The server login state is sealed to a fresh
    /// challenge id, `purpose`, `username` and the record's `record_rev` (R4 I1, D-067); the plain
    /// state is zeroized here and never reaches JS.
    fn answer_credential_request(
        &self,
        username: &NormalizedUsername,
        record: Option<&str>,
        request: &[u8],
        purpose: &str,
    ) -> Result<CredentialAnswer, WasmError> {
        let server = self.opaque_server()?;
        let (record, exists) = self.load_record(username, record)?;
        let challenge_id = new_challenge_id()?;
        let aad = state_aad(
            &challenge_id,
            purpose,
            username,
            exists.then_some(record.record_rev),
        );
        let usable =
            exists && record.mode == RecordMode::OpaqueV1 && record.status == Status::Active;
        let opaque_record = match (usable, record.opaque_record.as_ref()) {
            (true, Some(bytes)) => Some(
                OpaqueRecord::from_bytes(bytes.as_bytes())
                    .map_err(|_| WasmError::invalid_record())?,
            ),
            (true, None) => return Err(WasmError::invalid_record()),
            (false, _) => None,
        };
        let started = server
            .login_start(
                &mut OsRng,
                username.as_str(),
                opaque_record.as_ref(),
                request,
            )
            .map_err(request_error)?;
        let state = started.state.to_bytes();
        let sealed = self.seal_opaque_state(&aad, &state)?;
        Ok(CredentialAnswer {
            challenge_id,
            response: unsaid_core::encoding::encode(&started.message),
            state: unsaid_core::encoding::encode(&sealed),
        })
    }

    /// The `finish` checks shared by `/opaque/login/finish` and `/opaque/password/change`
    /// (D-063, D-064), in this order: the stored challenge's id, expiry, username and purpose
    /// (each the uniform `401`), one record parse, the sealed state opened under the expected
    /// challenge id, purpose and username and the stored `record_rev` (the uniform `401` if it
    /// does not open, R4 I1, D-067), then the client's MAC with opaque-ke, accepted only for an
    /// active `opaque-v1` record. Returns the user id (base64url).
    fn verify_finalization(
        &self,
        expected: Expected<'_>,
        stored: StoredOpaqueChallenge<'_>,
        record: Option<&str>,
        now: f64,
    ) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let now = timestamp(now)?;
        let expires_at = timestamp(stored.expires_at)?;
        let issued_for = stored_username(stored.username)?;
        let id = ChallengeId::from_base64(stored.id).map_err(|_| invariant())?;
        let sealed = unsaid_core::encoding::decode(stored.state).map_err(|_| invariant())?;
        let record_rev = stored_record_rev(stored.record_rev)?;
        if id != *expected.challenge_id {
            return Err(ServerError::from(AuthFault::UnknownChallenge).into());
        }
        if now >= expires_at {
            return Err(ServerError::from(AuthFault::ExpiredChallenge).into());
        }
        if issued_for != *expected.username {
            return Err(ServerError::from(AuthFault::UsernameMismatch).into());
        }
        if stored.purpose != expected.purpose {
            return Err(ServerError::from(AuthFault::PurposeMismatch).into());
        }
        let (record, exists) = self.load_record(expected.username, record)?;
        let aad = state_aad(
            expected.challenge_id,
            expected.purpose,
            expected.username,
            record_rev,
        );
        let state = self.open_opaque_state(&aad, &sealed)?;
        // Authenticated, so a state that does not decode is our own bug.
        let state = ServerLoginState::from_bytes(&state).map_err(|_| invariant())?;
        let finalization = Zeroizing::new(
            unsaid_core::encoding::decode(expected.finalization)
                .map_err(|_| ServerError::from(AuthFault::MalformedFinalization))?,
        );
        let verified = server.login_finish(state, expected.username.as_str(), &finalization);
        let usable =
            exists && record.mode == RecordMode::OpaqueV1 && record.status == Status::Active;
        match verified {
            // The session key is zeroized when it drops here.
            Ok(_session_key) if usable => Ok(record.user_id.to_base64()),
            Ok(_) | Err(OpaqueError::AuthFailed) => {
                Err(ServerError::from(AuthFault::ProofRejected).into())
            }
            Err(OpaqueError::Malformed) => {
                Err(ServerError::from(AuthFault::MalformedFinalization).into())
            }
            Err(OpaqueError::InvalidInput | OpaqueError::Internal) => Err(invariant()),
        }
    }
}

/// A request's `RegistrationUpload` (base64url) checked by opaque-ke and turned into the stored
/// `opaque_record` (192 bytes). A bad upload is `400` (it depends only on the request).
fn upload_record(server: &OpaqueServer, b64: &str) -> Result<OpaqueRecordBytes, WasmError> {
    let upload = request_message(b64)?;
    let record = server.register_finish(&upload).map_err(request_error)?;
    let bytes = Zeroizing::new(record.to_bytes());
    let mut fixed = Zeroizing::new([0u8; OpaqueRecordBytes::LEN]);
    if bytes.len() != fixed.len() {
        return Err(invariant());
    }
    fixed.copy_from_slice(&bytes);
    Ok(OpaqueRecordBytes::from_bytes(*fixed))
}

/// The OPAQUE credential fields of a new record, as the transport's swap takes them
/// (`NewCredentials` of `@unsaid/server`): `{"opaque_record"}`.
#[derive(Serialize)]
struct OpaqueCredentialsOut<'a> {
    opaque_record: &'a OpaqueRecordBytes,
}

fn credentials_json(record: &OpaqueRecordBytes) -> Result<String, WasmError> {
    serde_json::to_string(&OpaqueCredentialsOut {
        opaque_record: record,
    })
    .map_err(|_| invariant())
}

/// A strictly decoded `/opaque/password/change/start` body (SPEC §9.3, §11, D-064). Both
/// messages stay inside; [`ServerContext::opaque_change_start`] decodes them.
#[wasm_bindgen]
pub struct OpaqueChangeStart {
    request: Zeroizing<Vec<u8>>,
    registration_request: Zeroizing<Vec<u8>>,
}

/// Decodes a `/opaque/password/change/start` body (UTF-8 JSON bytes): strict body and both
/// messages' base64url (all `400`). The username comes from the session, not the body.
#[wasm_bindgen(js_name = decodeOpaquePasswordChangeStartRequest)]
pub fn decode_opaque_password_change_start_request(
    body: &[u8],
) -> Result<OpaqueChangeStart, WasmError> {
    let req: OpaquePasswordChangeStartRequest = decode_request(body)?;
    Ok(OpaqueChangeStart {
        request: request_message(&req.request)?,
        registration_request: request_message(&req.registration_request)?,
    })
}

/// What [`ServerContext::opaque_change_start`] produced: the two responses for the client and the
/// login state for the challenge store.
#[wasm_bindgen]
pub struct OpaqueChangeStarted {
    challenge_id: ChallengeId,
    response: String,
    registration_response: String,
    state: String,
}

#[wasm_bindgen]
impl OpaqueChangeStarted {
    /// The `CredentialResponse` (base64url, 320 bytes) for the current password. Same length and
    /// shape for every record (SPEC §10.2).
    #[wasm_bindgen(getter)]
    pub fn response(&self) -> String {
        self.response.clone()
    }

    /// The `RegistrationResponse` (base64url, 64 bytes) for the new password.
    #[wasm_bindgen(getter, js_name = registrationResponse)]
    pub fn registration_response(&self) -> String {
        self.registration_response.clone()
    }

    /// The sealed server login state (base64url), to store with the challenge until
    /// `/opaque/password/change`, as [`OpaqueLoginStarted::state`] (purpose `opaque-change`).
    #[wasm_bindgen(getter)]
    pub fn state(&self) -> String {
        self.state.clone()
    }

    /// The new challenge's id (base64url, 16 bytes): store the challenge under exactly this id,
    /// as [`OpaqueLoginStarted::challenge_id`].
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> String {
        self.challenge_id.to_base64()
    }
}

/// A strictly decoded `/opaque/password/change` body (SPEC §9.3, §11, D-064) whose `upload`
/// passed opaque-ke's checks. The finalization stays inside.
#[wasm_bindgen]
pub struct OpaquePasswordChange {
    req: OpaquePasswordChangeRequest,
    challenge_id: ChallengeId,
    new: OpaqueRecordBytes,
}

#[wasm_bindgen]
impl OpaquePasswordChange {
    /// The canonical base64url challenge id to consume.
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> String {
        self.challenge_id.to_base64()
    }

    /// The new credentials as JSON `{"opaque_record"}`, for the compare-and-swap.
    #[wasm_bindgen(getter, js_name = newRecord)]
    pub fn new_record(&self) -> Result<String, WasmError> {
        credentials_json(&self.new)
    }
}

/// A strictly decoded `/opaque/password/reset/complete` body (SPEC §9.4, §11, D-064), reduced to
/// the token's hash and the new credentials. The token was wiped in
/// [`ServerContext::decode_opaque_reset_complete_request`].
#[wasm_bindgen]
pub struct OpaqueResetComplete {
    token_hash: VerificationTokenHash,
    new: OpaqueRecordBytes,
}

#[wasm_bindgen]
impl OpaqueResetComplete {
    /// base64url SHA-256 of the token: the stored lookup key to consume.
    #[wasm_bindgen(getter, js_name = tokenHash)]
    pub fn token_hash(&self) -> String {
        self.token_hash.to_base64()
    }

    /// The new credentials as JSON `{"opaque_record"}`, for the reset's compare-and-swap.
    #[wasm_bindgen(getter, js_name = newRecord)]
    pub fn new_record(&self) -> Result<String, WasmError> {
        credentials_json(&self.new)
    }
}

#[cfg(test)]
mod tests {
    //! Native tests of the OPAQUE exports: the client and server halves against each other. The
    //! JS boundary is tested under Node in `tests/node.rs` and by the TS packages.

    use super::*;
    use crate::client::normalize_password;
    use crate::server::{ServerContext, decode_user_record};
    use std::sync::OnceLock;

    const REALM: &str = "example.com";
    const ORIGIN: &str = "https://example.com";
    const PASSWORD: &str = "correct horse battery staple";
    const T0: f64 = 1_800_000_000.0;
    const USER_ID: &str = "AAECAwQFBgcICQoLDA0ODw";

    fn setup() -> &'static [u8] {
        static SETUP: OnceLock<Vec<u8>> = OnceLock::new();
        SETUP.get_or_init(generate_opaque_server_setup)
    }

    fn ctx() -> ServerContext {
        let mut ctx = ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
        ctx.set_opaque_server_setup(setup().to_vec()).unwrap();
        ctx
    }

    fn pw(password: &str) -> NormalizedPassword {
        normalize_password(password.to_owned()).unwrap()
    }

    fn json(v: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    fn field(json: &str, name: &str) -> String {
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        v[name].as_str().unwrap().to_owned()
    }

    /// Registers `alice` through both halves and returns her `opaque_record` (base64url).
    fn register(ctx: &ServerContext, password: &str) -> String {
        let p = pw(password);
        let reg = opaque_register_start(&p).unwrap();
        let start = decode_opaque_register_start_request(&json(
            serde_json::json!({"username": "Alice", "request": reg.message()}),
        ))
        .unwrap();
        assert_eq!(start.username(), "alice");
        let response = ctx.opaque_register_start(&start, None).unwrap();
        let upload = opaque_register_finish(reg, &p, REALM, "Alice", &response).unwrap();
        let out = ctx
            .decode_opaque_register_finish_request(&json(serde_json::json!({
                "username": "Alice", "email": "Alice@Example.com", "upload": upload
            })))
            .unwrap();
        assert_eq!(field(&out, "username"), "alice");
        assert_eq!(field(&out, "email"), "alice@example.com");
        field(&out, "opaque_record")
    }

    fn record(opaque_record: &str, status: &str) -> String {
        let r = serde_json::json!({
            "record_version": 1, "mode": "opaque-v1", "username": "alice", "user_id": USER_ID,
            "opaque_record": opaque_record, "email": "alice@example.com", "status": status,
            "record_rev": 0, "created_at": "2027-01-15T08:00:00Z", "updated_at": "2027-01-15T08:00:00Z"
        });
        decode_user_record(&r.to_string()).unwrap()
    }

    fn alice() -> &'static str {
        static RECORD: OnceLock<String> = OnceLock::new();
        RECORD.get_or_init(|| record(&register(&ctx(), PASSWORD), "active"))
    }

    /// `opaque/login/start` for `username` against `record`: the client state and the server's
    /// answer and state.
    fn start(
        ctx: &ServerContext,
        p: &NormalizedPassword,
        username: &str,
        record: Option<&str>,
    ) -> (OpaqueLogin, OpaqueLoginStarted) {
        let login = opaque_login_start(p).unwrap();
        let req = decode_opaque_login_start_request(&json(
            serde_json::json!({"username": username, "request": login.message()}),
        ))
        .unwrap();
        let started = ctx
            .opaque_login_start(&req, record.map(str::to_owned))
            .unwrap();
        (login, started)
    }

    /// The `record_rev` of every test record (`record()` writes 0).
    const REV: Option<f64> = Some(0.0);

    fn finish_body(cid: &str, finalization: &str) -> Vec<u8> {
        json(
            serde_json::json!({"challenge_id": cid, "username": "Alice", "finalization": finalization}),
        )
    }

    fn status(e: &WasmError) -> (Option<u16>, &'static str) {
        (e.status(), e.code())
    }

    const UNIFORM_401: (Option<u16>, &str) = (Some(401), "invalid_credentials");

    #[test]
    fn record_length_matches_the_opaque_crate() {
        assert_eq!(OpaqueRecordBytes::LEN, OpaqueRecord::LEN);
    }

    #[test]
    fn register_then_login_round_trip() {
        let ctx = ctx();
        let p = pw(PASSWORD);
        let (login, started) = start(&ctx, &p, "Alice", Some(alice()));
        let fin = opaque_login_finish(login, &p, REALM, "Alice", &started.response()).unwrap();
        let cid = started.challenge_id();
        assert_eq!(b64(&cid).len(), 16);
        let finish = decode_opaque_login_finish_request(&finish_body(&cid, &fin)).unwrap();
        assert_eq!(finish.username(), "alice");
        assert_eq!(finish.challenge_id(), cid);
        let user_id = ctx
            .verify_opaque_login(
                &finish,
                &cid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &started.state(),
                REV,
                Some(alice().to_owned()),
                T0,
            )
            .unwrap();
        assert_eq!(user_id, USER_ID);

        // The same finalization on another login's challenge fails at the MAC (fresh ephemeral
        // keys; the state opens, it is that challenge's own).
        let (_other_login, other) = start(&ctx, &p, "Alice", Some(alice()));
        let ocid = other.challenge_id();
        assert_ne!(ocid, cid, "fresh challenge ids");
        let finish = decode_opaque_login_finish_request(&finish_body(&ocid, &fin)).unwrap();
        let e = ctx
            .verify_opaque_login(
                &finish,
                &ocid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &other.state(),
                REV,
                Some(alice().to_owned()),
                T0,
            )
            .unwrap_err();
        assert_eq!(status(&e), UNIFORM_401);
    }

    #[test]
    fn wrong_password_unknown_user_and_inactive_records_fail_on_the_client() {
        let ctx = ctx();
        let real_len = start(&ctx, &pw(PASSWORD), "Alice", Some(alice()))
            .1
            .response()
            .len();
        let wrong = pw("incorrect horse battery staple");
        let pending = record(&field(alice(), "opaque_record"), "pending_verification");
        let locked = record(&field(alice(), "opaque_record"), "locked");
        // A schnorr-v1 record of the same name: never usable through OPAQUE.
        let schnorr = format!(
            r#"{{"record_version":1,"mode":"schnorr-v1","username":"alice","user_id":"{USER_ID}","salt":"AQIDBAUGBwgJCgsMDQ4PEA","kdf":{{"alg":"argon2id","m_kib":19456,"t":2,"p":1}},"public_key":"4vKuCmq8TnGohKlhxQBRX1jjC2qlgt2NtqZZReCNLXY","email":"alice@example.com","status":"active","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#
        );
        let cases: [(&NormalizedPassword, Option<&str>); 5] = [
            (&wrong, Some(alice())),
            (&pw(PASSWORD), None),
            (&pw(PASSWORD), Some(&pending)),
            (&pw(PASSWORD), Some(&locked)),
            (&pw(PASSWORD), Some(&schnorr)),
        ];
        for (p, rec) in cases {
            let (login, started) = start(&ctx, p, "Alice", rec);
            assert_eq!(started.response().len(), real_len, "same shape");
            let e = opaque_login_finish(login, p, REALM, "Alice", &started.response()).unwrap_err();
            assert_eq!((e.status(), e.code()), (None, "invalid_credentials"));
        }
    }

    #[test]
    fn mutual_authentication_wrong_realm_or_setup() {
        let ctx = ctx();
        let p = pw(PASSWORD);
        // A client configured for another realm cannot open the envelope / verify the server.
        let (login, started) = start(&ctx, &p, "Alice", Some(alice()));
        let e = opaque_login_finish(login, &p, "evil.example", "Alice", &started.response())
            .unwrap_err();
        assert_eq!(e.code(), "invalid_credentials");
        // A server with another setup (e.g. an impostor holding the DB record) is rejected.
        let mut other =
            ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
        other
            .set_opaque_server_setup(generate_opaque_server_setup())
            .unwrap();
        let (login, started) = start(&other, &p, "Alice", Some(alice()));
        let e = opaque_login_finish(login, &p, REALM, "Alice", &started.response()).unwrap_err();
        assert_eq!(e.code(), "invalid_credentials");
    }

    /// `verify_opaque_login`'s stored fields and inputs: id, username, purpose, expiry, record, now.
    type FinishCase<'a> = (&'a str, &'a str, &'a str, f64, Option<String>, f64);

    #[test]
    fn finish_checks_are_the_uniform_401() {
        let ctx = ctx();
        let p = pw(PASSWORD);
        let (login, started) = start(&ctx, &p, "Alice", Some(alice()));
        let fin = opaque_login_finish(login, &p, REALM, "Alice", &started.response()).unwrap();
        let cid = started.challenge_id();
        let cid = cid.as_str();
        let finish = decode_opaque_login_finish_request(&finish_body(cid, &fin)).unwrap();
        let state = started.state();
        let rec = Some(alice().to_owned());
        let locked = Some(record(&field(alice(), "opaque_record"), "locked"));
        let other_id = "MDEyMzQ1Njc4OTo7PD0-Pw";
        let cases: [FinishCase<'_>; 7] = [
            (
                other_id,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                rec.clone(),
                T0,
            ),
            (
                cid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                rec.clone(),
                T0 + 60.0,
            ),
            (cid, "bob", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, rec.clone(), T0),
            (cid, "alice", "login", T0 + 60.0, rec.clone(), T0),
            (cid, "alice", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, None, T0),
            (cid, "alice", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, locked, T0),
            (
                cid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                rec.clone(),
                T0 + 1e6,
            ),
        ];
        for (id, user, purpose, exp, record, now) in cases {
            let e = ctx
                .verify_opaque_login(&finish, id, user, purpose, exp, &state, REV, record, now)
                .unwrap_err();
            assert_eq!(status(&e), UNIFORM_401, "{id} {user} {purpose} {now}");
        }
        // A finalization that is not 64 bytes of strict base64url, or not the right MAC.
        for bad in [
            "",
            "!!!!",
            &unsaid_core::encoding::encode(&[0u8; 63]),
            &unsaid_core::encoding::encode(&[0u8; 64]),
        ] {
            let finish = decode_opaque_login_finish_request(&finish_body(cid, bad)).unwrap();
            let e = ctx
                .verify_opaque_login(
                    &finish,
                    cid,
                    "alice",
                    OPAQUE_LOGIN_PURPOSE,
                    T0 + 60.0,
                    &state,
                    REV,
                    rec.clone(),
                    T0,
                )
                .unwrap_err();
            assert_eq!(status(&e), UNIFORM_401, "{bad}");
        }
        // A stored state that is not base64url, or a revision that is not a whole number, is the
        // server's fault.
        for (bad_state, bad_rev) in [
            ("!!", REV),
            (state.as_str(), Some(0.5)),
            (state.as_str(), Some(-1.0)),
        ] {
            let e = ctx
                .verify_opaque_login(
                    &finish,
                    cid,
                    "alice",
                    OPAQUE_LOGIN_PURPOSE,
                    T0 + 60.0,
                    bad_state,
                    bad_rev,
                    rec.clone(),
                    T0,
                )
                .unwrap_err();
            assert_eq!(e.status().unwrap_or(500), 500, "{bad_rev:?}");
        }
    }

    /// R4 I1 (D-067): the stored login state is sealed; it reveals nothing (not even the expected
    /// MAC, which equals the honest client's finalization) and opens only under the challenge id,
    /// purpose, username and record revision it was issued for, and only with this server_secret.
    #[test]
    fn login_state_is_sealed_to_its_challenge() {
        let ctx = ctx();
        let p = pw(PASSWORD);
        let (login, started) = start(&ctx, &p, "Alice", Some(alice()));
        let fin = opaque_login_finish(login, &p, REALM, "Alice", &started.response()).unwrap();
        let cid = started.challenge_id();
        let state = started.state();
        let sealed = b64(&state);
        let mac = b64(&fin);
        assert_eq!(mac.len(), 64);
        assert!(
            !sealed.windows(mac.len()).any(|w| w == mac.as_slice()),
            "the expected client MAC is not readable from the store"
        );
        let finish = decode_opaque_login_finish_request(&finish_body(&cid, &fin)).unwrap();
        let verify = |ctx: &ServerContext, state: &str, rev: Option<f64>| {
            ctx.verify_opaque_login(
                &finish,
                &cid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                state,
                rev,
                Some(alice().to_owned()),
                T0,
            )
        };
        // Tampered anywhere, truncated, or garbage of the right shape: the uniform 401.
        for i in [0, 23, 24, sealed.len() / 2, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            let e = verify(&ctx, &unsaid_core::encoding::encode(&bad), REV).unwrap_err();
            assert_eq!(status(&e), UNIFORM_401, "byte {i}");
        }
        for bad in [&sealed[..sealed.len() - 1], &sealed[..39], &[][..]] {
            let e = verify(&ctx, &unsaid_core::encoding::encode(bad), REV).unwrap_err();
            assert_eq!(status(&e), UNIFORM_401);
        }
        // Another record revision (the record moved), or none: the uniform 401.
        for rev in [Some(1.0), None] {
            assert_eq!(status(&verify(&ctx, &state, rev).unwrap_err()), UNIFORM_401);
        }
        // Another server_secret cannot open it.
        let mut other =
            ServerContext::new(REALM, ORIGIN, false, vec![0x43; 32], None, None).unwrap();
        other.set_opaque_server_setup(setup().to_vec()).unwrap();
        assert_eq!(
            status(&verify(&other, &state, REV).unwrap_err()),
            UNIFORM_401
        );
        // A state moved to another challenge of the same user (stored under that id): 401.
        let (_l2, second) = start(&ctx, &p, "Alice", Some(alice()));
        let e = ctx
            .verify_opaque_login(
                &decode_opaque_login_finish_request(&finish_body(&second.challenge_id(), &fin))
                    .unwrap(),
                &second.challenge_id(),
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &state,
                REV,
                Some(alice().to_owned()),
                T0,
            )
            .unwrap_err();
        assert_eq!(status(&e), UNIFORM_401);
        // An unknown user's state is sealed with "no record" and opens only so.
        let (l3, unknown) = start(&ctx, &p, "carol", None);
        drop(l3);
        let ucid = unknown.challenge_id();
        let ufinish = decode_opaque_login_finish_request(&json(serde_json::json!({
            "challenge_id": ucid, "username": "carol", "finalization": fin
        })))
        .unwrap();
        for (rev, why) in [
            (None, "no record: opens, then the MAC fails"),
            (REV, "wrong rev"),
        ] {
            let e = ctx
                .verify_opaque_login(
                    &ufinish,
                    &ucid,
                    "carol",
                    OPAQUE_LOGIN_PURPOSE,
                    T0 + 60.0,
                    &unknown.state(),
                    rev,
                    None,
                    T0,
                )
                .unwrap_err();
            assert_eq!(status(&e), UNIFORM_401, "{why}");
        }
        // The honest path still works.
        assert_eq!(verify(&ctx, &state, REV).unwrap(), USER_ID);
    }

    #[test]
    fn decoders_are_strict() {
        let ctx = ctx();
        let bad_400 = |r: Result<String, WasmError>| {
            assert_eq!(r.unwrap_err().status(), Some(400));
        };
        let good_req = opaque_register_start(&pw(PASSWORD)).unwrap().message();
        for body in [
            br#"{"username":"alice"}"#.to_vec(),
            json(serde_json::json!({"username": "", "request": good_req})),
            json(serde_json::json!({"username": "alice", "request": format!("{good_req}=")})),
            json(serde_json::json!({"username": "alice", "request": good_req, "x": 1})),
        ] {
            let e = decode_opaque_register_start_request(&body).err().unwrap();
            assert_eq!(e.status(), Some(400));
        }
        // Base64url of the wrong length: 400 when the OPAQUE layer decodes it.
        let short = decode_opaque_register_start_request(&json(
            serde_json::json!({"username": "alice", "request": "AAAA"}),
        ))
        .unwrap();
        bad_400(ctx.opaque_register_start(&short, None));
        bad_400(ctx.decode_opaque_register_finish_request(&json(
            serde_json::json!({"username": "alice", "email": "a@b", "upload": "AAAA"}),
        )));
        bad_400(ctx.decode_opaque_register_finish_request(&json(
            serde_json::json!({"username": "alice", "email": "nope", "upload": "AAAA"}),
        )));
        for body in [
            br#"{"username":"alice"}"#.to_vec(),
            json(serde_json::json!({"username": "alice", "request": "!!"})),
        ] {
            assert_eq!(
                decode_opaque_login_start_request(&body)
                    .err()
                    .unwrap()
                    .status(),
                Some(400)
            );
        }
        // A request of the wrong length decodes as base64url but not as an OPAQUE message.
        let short = decode_opaque_login_start_request(&json(
            serde_json::json!({"username": "alice", "request": "AAAA"}),
        ))
        .unwrap();
        assert_eq!(
            ctx.opaque_login_start(&short, None).err().unwrap().status(),
            Some(400)
        );
        // login/finish: a malformed challenge id is the uniform 401.
        let e = decode_opaque_login_finish_request(&json(
            serde_json::json!({"challenge_id": "AAAA", "username": "alice", "finalization": ""}),
        ))
        .err()
        .unwrap();
        assert_eq!(status(&e), UNIFORM_401);
        let e = decode_opaque_login_finish_request(br#"{"challenge_id":"x"}"#)
            .err()
            .unwrap();
        assert_eq!(e.status(), Some(400));
    }

    fn b64(s: &str) -> Vec<u8> {
        unsaid_core::encoding::decode(s).unwrap()
    }

    /// The OPRF evaluation `/opaque/login/start` gives an active `alice` for the blinded element
    /// of `registration_request` (base64url): what the account key answers.
    fn login_evaluation(ctx: &ServerContext, registration_request: &str) -> Vec<u8> {
        let mut request = b64(registration_request);
        let ke1 = b64(&opaque_login_start(&pw(PASSWORD)).unwrap().message());
        request.extend_from_slice(&ke1[32..]);
        let start = decode_opaque_login_start_request(&json(serde_json::json!({
            "username": "alice", "request": unsaid_core::encoding::encode(&request)
        })))
        .unwrap();
        let started = ctx
            .opaque_login_start(&start, Some(alice().to_owned()))
            .unwrap();
        b64(&started.response())[..32].to_vec()
    }

    /// R4 C1 (D-066): `/opaque/register/start` evaluates under the account's login key only for a
    /// free name or a pending record; for an active or locked record of any mode it answers from
    /// a stable fake key of the same shape.
    #[test]
    fn register_start_uses_the_login_key_only_for_free_and_pending_names() {
        let ctx = ctx();
        let opaque_record = field(alice(), "opaque_record");
        let pending = record(&opaque_record, "pending_verification");
        let locked = record(&opaque_record, "locked");
        let schnorr = format!(
            r#"{{"record_version":1,"mode":"schnorr-v1","username":"alice","user_id":"{USER_ID}","salt":"AQIDBAUGBwgJCgsMDQ4PEA","kdf":{{"alg":"argon2id","m_kib":19456,"t":2,"p":1}},"public_key":"4vKuCmq8TnGohKlhxQBRX1jjC2qlgt2NtqZZReCNLXY","email":"alice@example.com","status":"active","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#
        );
        for guess in [PASSWORD, "a wrong guess"] {
            let request = opaque_register_start(&pw(guess)).unwrap().message();
            let login = login_evaluation(&ctx, &request);
            let start = decode_opaque_register_start_request(&json(
                serde_json::json!({"username": "Alice", "request": request}),
            ))
            .unwrap();
            let answer = |rec: Option<&str>| {
                b64(&ctx
                    .opaque_register_start(&start, rec.map(str::to_owned))
                    .unwrap())
            };
            let free = answer(None);
            assert_eq!(free[..32], login, "free name: the account key");
            assert_eq!(
                answer(Some(&pending))[..32],
                login,
                "pending: the account key"
            );
            let active = answer(Some(alice()));
            for (name, taken) in [
                ("active", active.clone()),
                ("locked", answer(Some(&locked))),
                ("schnorr", answer(Some(&schnorr))),
            ] {
                assert_ne!(taken[..32], login, "{name}: never the login key");
                assert_eq!(
                    taken[..32],
                    active[..32],
                    "{name}: one stable fake key per name"
                );
                assert_eq!(taken.len(), free.len(), "{name}: same shape");
            }
        }
        // A record of another username is the server's bug.
        let start = decode_opaque_register_start_request(&json(serde_json::json!({
            "username": "bob", "request": opaque_register_start(&pw(PASSWORD)).unwrap().message()
        })))
        .unwrap();
        let e = ctx
            .opaque_register_start(&start, Some(alice().to_owned()))
            .unwrap_err();
        assert_eq!(e.status().unwrap_or(500), 500);
    }

    /// R4 C1 (D-066): `/opaque/password/reset/start` evaluates under the token account's login key,
    /// so a reset upload made from it logs in; the decoder checks the request before the token.
    #[test]
    fn reset_start_uses_the_token_accounts_key() {
        let ctx = ctx();
        let token = unsaid_core::encoding::encode(&[7u8; 32]);
        let p = pw(NEW_PASSWORD);
        let reg = opaque_register_start(&p).unwrap();
        let request = reg.message();
        let start = decode_opaque_reset_start_request(&json(
            serde_json::json!({"token": token, "request": request}),
        ))
        .unwrap();
        let same_hash =
            crate::server::decode_verify_request(&json(serde_json::json!({ "token": token })))
                .unwrap();
        assert_eq!(start.token_hash(), same_hash);
        let response = ctx.opaque_reset_start(&start, "alice").unwrap();
        assert_eq!(b64(&response)[..32], login_evaluation(&ctx, &request));
        let upload = opaque_register_finish(reg, &p, REALM, "alice", &response).unwrap();
        let reset = ctx
            .decode_opaque_reset_complete_request(&json(
                serde_json::json!({"token": token, "upload": upload}),
            ))
            .unwrap();
        let creds: serde_json::Value = serde_json::from_str(&reset.new_record().unwrap()).unwrap();
        let swapped = record(creds["opaque_record"].as_str().unwrap(), "active");
        let (login, started) = start_login(&ctx, &p, &swapped);
        assert!(opaque_login_finish(login, &p, REALM, "alice", &started.response()).is_ok());

        // Strict: body and request (400) before the token (401); an unnormalized stored name is 500.
        for body in [
            br#"{"token":"x"}"#.to_vec(),
            json(serde_json::json!({"token": "short", "request": "!!"})),
            json(serde_json::json!({"token": token, "request": request, "username": "alice"})),
        ] {
            let e = decode_opaque_reset_start_request(&body).err().unwrap();
            assert_eq!(e.status(), Some(400));
        }
        let e = decode_opaque_reset_start_request(&json(
            serde_json::json!({"token": "short", "request": request}),
        ))
        .err()
        .unwrap();
        assert_eq!(status(&e), UNIFORM_401);
        let e = ctx.opaque_reset_start(&start, "Alice").unwrap_err();
        assert_eq!(e.status().unwrap_or(500), 500);
        let short = decode_opaque_reset_start_request(&json(
            serde_json::json!({"token": token, "request": "AAAA"}),
        ))
        .unwrap();
        assert_eq!(
            ctx.opaque_reset_start(&short, "alice")
                .unwrap_err()
                .status(),
            Some(400)
        );
    }

    fn start_login(
        ctx: &ServerContext,
        p: &NormalizedPassword,
        record: &str,
    ) -> (OpaqueLogin, OpaqueLoginStarted) {
        start(ctx, p, "alice", Some(record))
    }

    #[test]
    fn setup_is_required_and_strict() {
        let mut ctx = ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
        assert!(!ctx.opaque_enabled());
        let start =
            decode_opaque_register_start_request(br#"{"username":"a","request":"AAAA"}"#).unwrap();
        let e = ctx.opaque_register_start(&start, None).unwrap_err();
        assert_eq!((e.code(), e.status()), ("invalid_config", None));
        for bad in [
            vec![],
            vec![0u8; 127],
            vec![0u8; 129],
            [setup(), &[0u8][..]].concat(),
        ] {
            let e = ctx.set_opaque_server_setup(bad).unwrap_err();
            assert_eq!(e.code(), "invalid_config");
        }
        ctx.set_opaque_server_setup(setup().to_vec()).unwrap();
        assert!(ctx.opaque_enabled());
    }

    #[test]
    fn opaque_records_in_the_schnorr_helpers() {
        let ctx = ctx();
        // login/start answers the mode with the fake template's salt and the default kdf.
        let params: serde_json::Value = serde_json::from_str(
            &ctx.login_start_params("alice", Some(alice().to_owned()))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(params["mode"], "opaque-v1");
        assert_eq!(params["salt"], ctx.fake_salt("alice").unwrap());
        assert_eq!(
            params["kdf"],
            serde_json::from_str::<serde_json::Value>(&ctx.default_kdf().unwrap()).unwrap()
        );
        assert!(params.get("bcrypt").is_none());
        // Never offered a Schnorr upgrade.
        assert_eq!(ctx.upgrade_params(alice()).unwrap(), None);
    }

    const NEW_PASSWORD: &str = "a brand new passphrase";

    /// The client half of a change: a login start for `old`, a registration start for `new`, the
    /// server's change start against `record`, both client finishes. Returns the change body's
    /// parts (finalization, upload) and the server's start output.
    fn change_flow(
        ctx: &ServerContext,
        old: &str,
        new: &str,
        record: Option<&str>,
    ) -> (Result<String, WasmError>, String, OpaqueChangeStarted) {
        let (old, new) = (pw(old), pw(new));
        let login = opaque_login_start(&old).unwrap();
        let reg = opaque_register_start(&new).unwrap();
        let start = decode_opaque_password_change_start_request(&json(serde_json::json!({
            "request": login.message(), "registration_request": reg.message()
        })))
        .unwrap();
        let started = ctx
            .opaque_change_start(&start, "alice", record.map(str::to_owned))
            .unwrap();
        let fin = opaque_login_finish(login, &old, REALM, "alice", &started.response());
        let upload =
            opaque_register_finish(reg, &new, REALM, "alice", &started.registration_response())
                .unwrap();
        (fin, upload, started)
    }

    fn change_body(cid: &str, finalization: &str, upload: &str) -> Vec<u8> {
        json(
            serde_json::json!({"challenge_id": cid, "finalization": finalization, "upload": upload}),
        )
    }

    #[test]
    fn change_round_trip_then_only_the_new_password_logs_in() {
        let ctx = ctx();
        let (fin, upload, started) = change_flow(&ctx, PASSWORD, NEW_PASSWORD, Some(alice()));
        assert_eq!(started.registration_response().len(), 86, "64 bytes");
        let cid = started.challenge_id();
        let change = ctx
            .decode_opaque_password_change_request(&change_body(&cid, &fin.unwrap(), &upload))
            .unwrap();
        assert_eq!(change.challenge_id(), cid);
        let user_id = ctx
            .verify_opaque_change(
                &change,
                "alice",
                &cid,
                "alice",
                OPAQUE_CHANGE_PURPOSE,
                T0 + 60.0,
                &started.state(),
                REV,
                Some(alice().to_owned()),
                T0,
            )
            .unwrap();
        assert_eq!(user_id, USER_ID);

        // The swapped record: only the new password opens it.
        let creds: serde_json::Value = serde_json::from_str(&change.new_record().unwrap()).unwrap();
        assert_eq!(creds.as_object().unwrap().len(), 1);
        let swapped = record(creds["opaque_record"].as_str().unwrap(), "active");
        for (password, ok) in [(NEW_PASSWORD, true), (PASSWORD, false)] {
            let p = pw(password);
            let (login, started) = start(&ctx, &p, "alice", Some(&swapped));
            let fin = opaque_login_finish(login, &p, REALM, "alice", &started.response());
            assert_eq!(fin.is_ok(), ok, "{password}");
        }
    }

    #[test]
    fn change_with_a_wrong_password_or_an_unusable_record_fails_on_the_client() {
        let ctx = ctx();
        let locked = record(&field(alice(), "opaque_record"), "locked");
        for (old, rec) in [
            ("incorrect horse battery staple", Some(alice())),
            (PASSWORD, Some(locked.as_str())),
        ] {
            let (fin, _, started) = change_flow(&ctx, old, NEW_PASSWORD, rec);
            assert_eq!(started.response().len(), 427, "320 bytes, same shape");
            assert_eq!(fin.unwrap_err().code(), "invalid_credentials");
        }
        // The session's username comes from the store: an unnormalized one is the server's bug.
        let start = decode_opaque_password_change_start_request(&json(serde_json::json!({
            "request": opaque_login_start(&pw(PASSWORD)).unwrap().message(),
            "registration_request": opaque_register_start(&pw(NEW_PASSWORD)).unwrap().message(),
        })))
        .unwrap();
        let e = ctx
            .opaque_change_start(&start, "Alice", Some(alice().to_owned()))
            .err()
            .unwrap();
        assert_eq!(e.status().unwrap_or(500), 500);
    }

    #[test]
    fn change_and_login_challenges_do_not_cross() {
        let ctx = ctx();
        let (fin, upload, started) = change_flow(&ctx, PASSWORD, NEW_PASSWORD, Some(alice()));
        let fin = fin.unwrap();
        let cid = started.challenge_id();
        let cid = cid.as_str();
        let change = ctx
            .decode_opaque_password_change_request(&change_body(cid, &fin, &upload))
            .unwrap();
        let state = started.state();
        let rec = Some(alice().to_owned());
        // Purpose `opaque-login`, another user's challenge, a session of another user, expired,
        // another challenge id: all the uniform 401.
        let cases: [(&str, &str, &str, &str, f64); 5] = [
            ("alice", cid, "alice", OPAQUE_LOGIN_PURPOSE, T0),
            ("alice", cid, "bob", OPAQUE_CHANGE_PURPOSE, T0),
            ("bob", cid, "alice", OPAQUE_CHANGE_PURPOSE, T0),
            ("alice", cid, "alice", OPAQUE_CHANGE_PURPOSE, T0 + 60.0),
            (
                "alice",
                "MDEyMzQ1Njc4OTo7PD0-Pw",
                "alice",
                OPAQUE_CHANGE_PURPOSE,
                T0,
            ),
        ];
        for (session_user, id, issued_for, purpose, now) in cases {
            let e = ctx
                .verify_opaque_change(
                    &change,
                    session_user,
                    id,
                    issued_for,
                    purpose,
                    T0 + 60.0,
                    &state,
                    REV,
                    rec.clone(),
                    now,
                )
                .unwrap_err();
            assert_eq!(
                status(&e),
                UNIFORM_401,
                "{session_user} {issued_for} {purpose}"
            );
        }
        // The change's finalization at `/opaque/login/finish`, on its own challenge: purpose.
        let finish = decode_opaque_login_finish_request(&json(
            serde_json::json!({"challenge_id": cid, "username": "alice", "finalization": fin}),
        ))
        .unwrap();
        let e = ctx
            .verify_opaque_login(
                &finish,
                cid,
                "alice",
                OPAQUE_CHANGE_PURPOSE,
                T0 + 60.0,
                &state,
                REV,
                rec.clone(),
                T0,
            )
            .unwrap_err();
        assert_eq!(status(&e), UNIFORM_401);
        // Even with the stored purpose rewritten to `opaque-login` (a DB writer), the state was
        // sealed for `opaque-change` and does not open at login/finish (R4 I1, D-067).
        let e = ctx
            .verify_opaque_login(
                &finish,
                cid,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &state,
                REV,
                rec,
                T0,
            )
            .unwrap_err();
        assert_eq!(status(&e), UNIFORM_401);
    }

    #[test]
    fn change_and_reset_decoders_are_strict() {
        let ctx = ctx();
        let p = pw(PASSWORD);
        let good_upload = {
            let reg = opaque_register_start(&p).unwrap();
            let start = decode_opaque_register_start_request(&json(
                serde_json::json!({"username": "alice", "request": reg.message()}),
            ))
            .unwrap();
            let response = ctx.opaque_register_start(&start, None).unwrap();
            opaque_register_finish(reg, &p, REALM, "alice", &response).unwrap()
        };
        let bad_upload = unsaid_core::encoding::encode(&[0u8; 192]);

        // change/start: strict body and base64url (400); wrong-length messages are 400 at use.
        for body in [
            br#"{"request":"AAAA"}"#.to_vec(),
            json(serde_json::json!({"request": "!!", "registration_request": "AAAA"})),
            json(serde_json::json!({"request": "AAAA", "registration_request": "AAAA="})),
        ] {
            let e = decode_opaque_password_change_start_request(&body)
                .err()
                .unwrap();
            assert_eq!(e.status(), Some(400));
        }
        let short = decode_opaque_password_change_start_request(&json(
            serde_json::json!({"request": "AAAA", "registration_request": "AAAA"}),
        ))
        .unwrap();
        let e = ctx
            .opaque_change_start(&short, "alice", None)
            .err()
            .unwrap();
        assert_eq!(e.status(), Some(400));

        // change: the upload is checked before the challenge id.
        let e = ctx
            .decode_opaque_password_change_request(&json(serde_json::json!({
                "challenge_id": "AAAA", "finalization": "", "upload": bad_upload
            })))
            .err()
            .unwrap();
        assert_eq!(e.status(), Some(400));
        let e = ctx
            .decode_opaque_password_change_request(&json(serde_json::json!({
                "challenge_id": "AAAA", "finalization": "", "upload": good_upload
            })))
            .err()
            .unwrap();
        assert_eq!(status(&e), UNIFORM_401);

        // reset/complete: the upload before the token; a bad token is the uniform 401.
        let token = unsaid_core::encoding::encode(&[7u8; 32]);
        let e = ctx
            .decode_opaque_reset_complete_request(&json(
                serde_json::json!({"token": "short", "upload": bad_upload}),
            ))
            .err()
            .unwrap();
        assert_eq!(e.status(), Some(400));
        let e = ctx
            .decode_opaque_reset_complete_request(&json(
                serde_json::json!({"token": "short", "upload": good_upload}),
            ))
            .err()
            .unwrap();
        assert_eq!(status(&e), UNIFORM_401);
        let reset = ctx
            .decode_opaque_reset_complete_request(&json(
                serde_json::json!({"token": token, "upload": good_upload}),
            ))
            .unwrap();
        let same_hash =
            crate::server::decode_verify_request(&json(serde_json::json!({ "token": token })))
                .unwrap();
        assert_eq!(reset.token_hash(), same_hash);
        let creds: serde_json::Value = serde_json::from_str(&reset.new_record().unwrap()).unwrap();
        assert_eq!(creds.as_object().unwrap().len(), 1);
        assert_eq!(creds["opaque_record"].as_str().unwrap().len(), 256);

        // Without a setup none of them runs.
        let plain = ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
        let e = plain
            .decode_opaque_reset_complete_request(&json(
                serde_json::json!({"token": token, "upload": good_upload}),
            ))
            .err()
            .unwrap();
        assert_eq!(e.code(), "invalid_config");
    }
}
