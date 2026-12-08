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
//! - `opaque/register/start`: [`ServerContext::opaque_register_start`] (stateless);
//! - `opaque/register/finish`: [`ServerContext::decode_opaque_register_finish_request`], then the
//!   same enumeration-safe registration as `register` (SPEC §9.1);
//! - `opaque/login/start`: [`decode_opaque_login_start_request`], count the attempt (D-063), read
//!   the record, [`ServerContext::opaque_login_start`], store the login state with the challenge;
//! - `opaque/login/finish`: [`decode_opaque_login_finish_request`], consume the challenge,
//!   [`ServerContext::verify_opaque_login`].

use rand_core::OsRng;
use serde::Serialize;
use unsaid_core::{ChallengeId, NormalizedUsername, normalize_username};
use unsaid_opaque::{
    ClientLoginState, ClientRegistrationState, OpaqueError, OpaqueRecord, OpaqueServer,
    OpaqueServerSetup, ServerLoginState,
};
use unsaid_server::{
    AuthFault, InternalFault, NormalizedEmail, OpaqueLoginFinishRequest, OpaqueLoginStartRequest,
    OpaqueRecordBytes, OpaqueRegisterFinishRequest, OpaqueRegisterStartRequest, RecordMode,
    RequestFault, ServerError, Status, decode_request,
};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

use crate::client::NormalizedPassword;
use crate::error::WasmError;
use crate::server::{ServerContext, invariant, stored_username, timestamp};

/// The stored challenge purpose of an OPAQUE login (D-063). Not a transcript purpose: OPAQUE has
/// no Schnorr transcript.
pub const OPAQUE_LOGIN_PURPOSE: &str = "opaque-login";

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

/// What `/opaque/register/start` answers, plus the normalized username for the log reference.
#[derive(Serialize)]
struct RegisterStartOut<'a> {
    username: &'a str,
    response: String,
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

/// What [`ServerContext::opaque_login_start`] produced: the response for the client and the login
/// state for the challenge store.
#[wasm_bindgen]
pub struct OpaqueLoginStarted {
    response: String,
    state: Zeroizing<String>,
}

#[wasm_bindgen]
impl OpaqueLoginStarted {
    /// The `CredentialResponse` (base64url, 320 bytes): `response` of the answer. Same length and
    /// shape for every username (SPEC §10.2, D-062 (7)).
    #[wasm_bindgen(getter)]
    pub fn response(&self) -> String {
        self.response.clone()
    }

    /// The server login state (base64url), to store with the challenge until `login/finish`.
    /// **Secret**: it holds the expected client MAC, so whoever reads it can finish this login
    /// (D-063). Never send it to a client, never log it.
    #[wasm_bindgen(getter)]
    pub fn state(&self) -> String {
        self.state.as_str().to_owned()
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

    /// `/opaque/register/start` (SPEC §11): decodes `{username, request}` strictly (`400`),
    /// evaluates the blinded password under the username's OPRF key, and returns
    /// `{"username","response"}` JSON: the normalized username (for the log reference) and the
    /// `RegistrationResponse` (base64url, 64 bytes). Stateless; depends only on the request.
    #[wasm_bindgen(js_name = opaqueRegisterStart)]
    pub fn opaque_register_start(&self, body: &[u8]) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let req: OpaqueRegisterStartRequest = decode_request(body)?;
        let username = request_username(&req.username)?;
        let request = request_message(&req.request)?;
        let response = server
            .register_start(username.as_str(), &request)
            .map_err(request_error)?;
        let out = RegisterStartOut {
            username: username.as_str(),
            response: unsaid_core::encoding::encode(&response),
        };
        serde_json::to_string(&out).map_err(|_| invariant())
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
        let upload = request_message(&req.upload)?;
        let record = server.register_finish(&upload).map_err(request_error)?;
        let bytes = Zeroizing::new(record.to_bytes());
        let mut fixed = [0u8; OpaqueRecordBytes::LEN];
        if bytes.len() != fixed.len() {
            return Err(invariant());
        }
        fixed.copy_from_slice(&bytes);
        let opaque_record = OpaqueRecordBytes::from_bytes(fixed);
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
    /// Throws `400` if the `CredentialRequest` does not decode, `500` if `record` does not decode,
    /// belongs to another username, or holds an `opaque_record` that does not decode.
    #[wasm_bindgen(js_name = opaqueLoginStart)]
    pub fn opaque_login_start(
        &self,
        start: &OpaqueLoginStart,
        record: Option<String>,
    ) -> Result<OpaqueLoginStarted, WasmError> {
        let server = self.opaque_server()?;
        let (record, exists) = self.load_record(&start.username, record.as_deref())?;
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
                start.username.as_str(),
                opaque_record.as_ref(),
                &start.request,
            )
            .map_err(request_error)?;
        let state = started.state.to_bytes();
        Ok(OpaqueLoginStarted {
            response: unsaid_core::encoding::encode(&started.message),
            state: Zeroizing::new(unsaid_core::encoding::encode(&state)),
        })
    }

    /// `/opaque/login/finish` (SPEC §11, D-063): the stored challenge's fields as the transport
    /// consumed them with `finish.challengeId` (`id`, `username` it was issued for, `purpose`,
    /// `expires_at` in unix seconds, the base64url login `state`), checked against `finish` and
    /// `now` (unix seconds); then the client's MAC is checked with opaque-ke against the state,
    /// and the result is accepted only for an active `opaque-v1` `record` (the stored record JSON
    /// as read now, or `undefined`; one parse on both paths). Returns the user id (base64url).
    ///
    /// The transport counted this login at `opaque/login/start`; here nothing is counted. It must
    /// also check that the record's `record_rev` is the one read at `opaque/login/start`.
    ///
    /// Throws the uniform `401` for every authentication failure (id, expiry, username, purpose,
    /// a malformed or wrong finalization, an unknown or inactive or non-OPAQUE record), and `500`
    /// if the stored state or `record` does not decode, or `record` belongs to another username.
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
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        let server = self.opaque_server()?;
        let now = timestamp(now)?;
        let expires_at = timestamp(expires_at)?;
        let issued_for = stored_username(username)?;
        let id = ChallengeId::from_base64(id).map_err(|_| invariant())?;
        let state = Zeroizing::new(unsaid_core::encoding::decode(state).map_err(|_| invariant())?);
        let state = ServerLoginState::from_bytes(&state).map_err(|_| invariant())?;
        if id != finish.challenge_id {
            return Err(ServerError::from(AuthFault::UnknownChallenge).into());
        }
        if now >= expires_at {
            return Err(ServerError::from(AuthFault::ExpiredChallenge).into());
        }
        if issued_for != finish.username {
            return Err(ServerError::from(AuthFault::UsernameMismatch).into());
        }
        if purpose != OPAQUE_LOGIN_PURPOSE {
            return Err(ServerError::from(AuthFault::PurposeMismatch).into());
        }
        let (record, exists) = self.load_record(&finish.username, record.as_deref())?;
        let finalization = Zeroizing::new(
            unsaid_core::encoding::decode(&finish.req.finalization)
                .map_err(|_| ServerError::from(AuthFault::MalformedFinalization))?,
        );
        let verified = server.login_finish(state, finish.username.as_str(), &finalization);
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
        let start = ctx
            .opaque_register_start(&json(
                serde_json::json!({"username": "Alice", "request": reg.message()}),
            ))
            .unwrap();
        assert_eq!(field(&start, "username"), "alice");
        let upload =
            opaque_register_finish(reg, &p, REALM, "Alice", &field(&start, "response")).unwrap();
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

    const CID: &str = "ICEiIyQlJicoKSorLC0uLw";

    fn finish_body(finalization: &str) -> Vec<u8> {
        json(
            serde_json::json!({"challenge_id": CID, "username": "Alice", "finalization": finalization}),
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
        let finish = decode_opaque_login_finish_request(&finish_body(&fin)).unwrap();
        assert_eq!(finish.username(), "alice");
        assert_eq!(finish.challenge_id(), CID);
        let user_id = ctx
            .verify_opaque_login(
                &finish,
                CID,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &started.state(),
                Some(alice().to_owned()),
                T0,
            )
            .unwrap();
        assert_eq!(user_id, USER_ID);

        // The same finalization against another login's state fails (fresh ephemeral keys).
        let (_other_login, other) = start(&ctx, &p, "Alice", Some(alice()));
        let e = ctx
            .verify_opaque_login(
                &finish,
                CID,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                &other.state(),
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
        let finish = decode_opaque_login_finish_request(&finish_body(&fin)).unwrap();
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
                CID,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                rec.clone(),
                T0 + 60.0,
            ),
            (CID, "bob", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, rec.clone(), T0),
            (CID, "alice", "login", T0 + 60.0, rec.clone(), T0),
            (CID, "alice", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, None, T0),
            (CID, "alice", OPAQUE_LOGIN_PURPOSE, T0 + 60.0, locked, T0),
            (
                CID,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                rec.clone(),
                T0 + 1e6,
            ),
        ];
        for (id, user, purpose, exp, record, now) in cases {
            let e = ctx
                .verify_opaque_login(&finish, id, user, purpose, exp, &state, record, now)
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
            let finish = decode_opaque_login_finish_request(&finish_body(bad)).unwrap();
            let e = ctx
                .verify_opaque_login(
                    &finish,
                    CID,
                    "alice",
                    OPAQUE_LOGIN_PURPOSE,
                    T0 + 60.0,
                    &state,
                    rec.clone(),
                    T0,
                )
                .unwrap_err();
            assert_eq!(status(&e), UNIFORM_401, "{bad}");
        }
        // A broken stored state is the server's fault.
        let e = ctx
            .verify_opaque_login(
                &finish,
                CID,
                "alice",
                OPAQUE_LOGIN_PURPOSE,
                T0 + 60.0,
                "AAAA",
                rec,
                T0,
            )
            .unwrap_err();
        assert_eq!(e.status().unwrap_or(500), 500);
    }

    #[test]
    fn decoders_are_strict() {
        let ctx = ctx();
        let bad_400 = |r: Result<String, WasmError>| {
            assert_eq!(r.unwrap_err().status(), Some(400));
        };
        let good_req = opaque_register_start(&pw(PASSWORD)).unwrap().message();
        bad_400(ctx.opaque_register_start(br#"{"username":"alice"}"#));
        bad_400(ctx.opaque_register_start(&json(
            serde_json::json!({"username": "", "request": good_req}),
        )));
        bad_400(ctx.opaque_register_start(&json(
            serde_json::json!({"username": "alice", "request": "AAAA"}),
        )));
        bad_400(ctx.opaque_register_start(&json(
            serde_json::json!({"username": "alice", "request": format!("{good_req}=")}),
        )));
        bad_400(ctx.opaque_register_start(&json(
            serde_json::json!({"username": "alice", "request": good_req, "x": 1}),
        )));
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

    #[test]
    fn setup_is_required_and_strict() {
        let mut ctx = ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
        assert!(!ctx.opaque_enabled());
        let e = ctx
            .opaque_register_start(br#"{"username":"a","request":"AAAA"}"#)
            .unwrap_err();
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
}
