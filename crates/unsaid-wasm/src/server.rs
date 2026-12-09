//! Server exports: stateless helpers for a transport that keeps its own storage (D-042).
//!
//! The TypeScript server (S11) keeps users, challenges and rate-limit counters in MongoDB, which
//! is asynchronous, so it cannot drive [`unsaid_server::Server`] (synchronous traits, D-040 (4)).
//! Instead it does the storage and calls these helpers for everything protocol-shaped: strict
//! request and record decoding, the fake salt, the challenge checks, and the equal-work proof
//! verification (which also applies the client-binding accept set). Each helper is a thin
//! wrapper over the same `unsaid-server` function that `Server` itself uses, so the two cannot
//! drift.
//!
//! The order in which a transport calls them is described once, in the header comment of
//! `packages/server/src/router.ts` (the normative description, R2 M6). For `login/finish`:
//! [`decode_login_finish_request`], consume the challenge,
//! [`ServerContext::check_login_challenge`], count the attempt,
//! [`ServerContext::verify_login_attempt`]; on a counted rejection the unlock step (one reset
//! entry write, SPEC §10.2, D-093) and the lock at the threshold, on success clear the counter.
//! For `password/change`
//! (SPEC §9.3): [`ServerContext::decode_password_change_request`] (the `new` payload first),
//! the session, consume the challenge, [`ServerContext::check_change_challenge`], count the
//! attempt, [`ServerContext::verify_change_proof`], lock or clear, then the compare-and-swap.
//! A `login/finish` success then asks [`ServerContext::upgrade_params`] whether to offer an
//! upgrade (SPEC §9.5). For `upgrade`: [`ServerContext::decode_upgrade_request`] (the `new`
//! payload first, then the form: proof or token), the session; for the proof form consume the
//! challenge, [`ServerContext::check_upgrade_challenge`], count the attempt,
//! [`ServerContext::verify_upgrade_proof`], lock or clear, then the compare-and-swap; for the
//! token form ([`Upgrade::token_hash`], hashed here) one atomic consume-and-swap in the store.
//! For `legacy/login` (SPEC §9.6): [`decode_legacy_login_request`] (the password stays in
//! WASM), count the attempt, [`ServerContext::verify_legacy_login`], lock or clear.
//! The three proof verifications take `now`: a wrapped record past its upgrade period
//! ([`ServerContext::set_wrap_max_age_secs`], SPEC §9.6) fails them like an inactive one.
//! `tools/migrate-bcrypt` uses [`wrap_legacy_record`] (no context, no secret).
//! For `password/reset/complete` (SPEC §9.4): [`ServerContext::decode_reset_complete_request`]
//! (the `new` payload first, then the token, hashed here), consume the token, read the record,
//! then the compare-and-swap.
//!
//! **Equal work across the boundary (SPEC §10.2, R2 I1).** [`ServerContext::login_start_params`]
//! and [`ServerContext::verify_login_proof`] parse exactly one record on both paths: the stored
//! one, or a template record built for an unknown username (fake salt, default KDF, `X_dummy`).
//! The template is built on both paths too, so a real user costs no more WASM work than an
//! unknown one.
//!
//! Every thrown `UnsaidError` with a `status` maps to that status and the SPEC §8.5 body whose
//! `error` is the code. One without a `status` is a configuration or programming error: answer
//! `500`.

use serde::Serialize;
use unsaid_core::NewRecord;
use unsaid_core::{
    ChallengeId, KdfParams, KdfWindow, NormalizedUsername, PublicKey, Salt, Timestamp, kdf_v1,
    normalize_username,
};
use unsaid_server::wrap_legacy_record as wrap_record;
use unsaid_server::{
    AuthFault, BcryptStart, Challenge, ChallengePurpose, InternalFault, LOCK_AFTER_FAILURES,
    LegacyLoginRequest, LoginFinishRequest, LoginStartRequest, NewRecordPayload, NormalizedEmail,
    PasswordChangeRequest, PasswordChangeStartRequest, PasswordResetCompleteRequest,
    PasswordResetRequest, PolicyProof, RecordMode, RegisterRequest, RequestFault, ServerConfig,
    ServerError, ServerSecret, Status, UpgradeBody, UpgradeRequest, UserId, UserRecord,
    VerificationTokenHash, VerifyRequest, WrapError, check_challenge, check_new_record,
    check_upgrade_record, decode_change_proof, decode_login_proof, decode_request,
    decode_reset_token, decode_upgrade_proof, decode_upgrade_token, decode_verify_token,
    start_params, upgrade_due, verify_change_proof, verify_legacy_login, verify_login_attempt,
    verify_login_proof, verify_upgrade_proof,
};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

use crate::client::{kdf_window, parse_kdf};
use crate::error::WasmError;

/// A unix time in whole seconds from JS (`Math.floor(Date.now() / 1000)`), strictly: finite,
/// integral, within [`Timestamp`]'s range.
pub(crate) fn timestamp(secs: f64) -> Result<Timestamp, WasmError> {
    let max = Timestamp::MAX.unix_seconds() as f64;
    if !secs.is_finite() || secs < 0.0 || secs.fract() != 0.0 || secs > max {
        return Err(WasmError::invalid_argument(
            "time is not a whole number of unix seconds in range",
        ));
    }
    Ok(Timestamp::from_unix_seconds(secs as u64)?)
}

/// A username that must already be normalized (a stored value).
pub(crate) fn stored_username(username: &str) -> Result<NormalizedUsername, WasmError> {
    match normalize_username(username) {
        Ok(u) if u.as_str() == username => Ok(u),
        _ => Err(WasmError::invalid_argument(
            "stored username is not in normalized form",
        )),
    }
}

/// `"login"`, `"change-password"` or `"upgrade"` (the transcript names, SPEC §8.1).
fn parse_challenge_purpose(purpose: &str) -> Result<ChallengePurpose, WasmError> {
    match purpose {
        "login" => Ok(ChallengePurpose::Login),
        "change-password" => Ok(ChallengePurpose::ChangePassword),
        "upgrade" => Ok(ChallengePurpose::Upgrade),
        _ => Err(WasmError::invalid_argument("unknown challenge purpose")),
    }
}

/// A challenge as the transport stored it at `login/start` (SPEC §8.4).
#[wasm_bindgen]
pub struct StoredChallenge(Challenge);

#[wasm_bindgen]
impl StoredChallenge {
    /// Rebuilds a stored challenge: `id` (base64url, 16 bytes), `nonce` (base64url, 32 bytes),
    /// the normalized `username` it was issued for, its `purpose` (`"login"`,
    /// `"change-password"`, `"upgrade"`) and `expires_at` in unix seconds.
    ///
    /// Throws `UnsaidError` (no `status`: the stored value is broken) if any field fails its
    /// strict decoder or the username is not normalized.
    #[wasm_bindgen(constructor)]
    pub fn new(
        id: &str,
        nonce: &str,
        username: &str,
        purpose: &str,
        expires_at: f64,
    ) -> Result<StoredChallenge, WasmError> {
        Ok(Self(Challenge {
            id: ChallengeId::from_base64(id)?,
            nonce: unsaid_core::Nonce::from_base64(nonce)?,
            username: stored_username(username)?,
            purpose: parse_challenge_purpose(purpose)?,
            expires_at: timestamp(expires_at)?,
        }))
    }
}

/// A strictly decoded `login/finish` body (SPEC §8.4) with its normalized username and decoded
/// challenge id. The proof fields stay inside; [`ServerContext::verify_login_proof`] decodes
/// them.
#[wasm_bindgen]
pub struct LoginFinish {
    req: LoginFinishRequest,
    username: NormalizedUsername,
    challenge_id: ChallengeId,
}

#[wasm_bindgen]
impl LoginFinish {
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

/// Decodes a `login/finish` body (UTF-8 JSON bytes) in the order of `Server::login_finish`:
/// strict body, then username normalization (both `400`), then the challenge id (`401`,
/// SPEC §8.5 exception).
#[wasm_bindgen(js_name = decodeLoginFinishRequest)]
pub fn decode_login_finish_request(body: &[u8]) -> Result<LoginFinish, WasmError> {
    let req: LoginFinishRequest = decode_request(body)?;
    let username = normalize_username(&req.username)
        .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
    let challenge_id = ChallengeId::from_base64(&req.challenge_id)
        .map_err(|_| ServerError::from(AuthFault::MalformedChallengeId))?;
    Ok(LoginFinish {
        req,
        username,
        challenge_id,
    })
}

/// Decodes a `password/change/start` body (UTF-8 JSON bytes, SPEC §9.3): it must be exactly
/// `{}`. Throws `400` otherwise.
#[wasm_bindgen(js_name = decodePasswordChangeStartRequest)]
pub fn decode_password_change_start_request(body: &[u8]) -> Result<(), WasmError> {
    let _: PasswordChangeStartRequest = decode_request(body)?;
    Ok(())
}

/// A strictly decoded `password/change` body (SPEC §9.3) whose `new` payload passed the KDF
/// window, with its decoded challenge id. The proof fields stay inside;
/// [`ServerContext::verify_change_proof`] decodes them.
#[wasm_bindgen]
pub struct PasswordChange {
    req: PasswordChangeRequest,
    new: NewRecord,
    challenge_id: ChallengeId,
}

#[wasm_bindgen]
impl PasswordChange {
    /// The canonical base64url challenge id to consume.
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> String {
        self.challenge_id.to_base64()
    }

    /// The validated new record as canonical JSON `{"salt","kdf","public_key"}`, for the swap.
    #[wasm_bindgen(getter, js_name = newRecord)]
    pub fn new_record(&self) -> Result<String, WasmError> {
        serde_json::to_string(&self.req.new).map_err(|_| invariant())
    }
}

/// The form of a decoded `upgrade` body and what it carries (SPEC §9.5).
enum UpgradeForm {
    /// The proof form; the proof fields stay inside the request.
    Proof {
        req: Box<UpgradeRequest>,
        challenge_id: ChallengeId,
    },
    /// The token form, reduced to the token's hash (the token itself was wiped).
    Token { token_hash: VerificationTokenHash },
}

/// A strictly decoded `upgrade` body (SPEC §9.5) whose `new` payload passed the KDF window and
/// reaches the current default: the proof form with its decoded challenge id (the proof fields
/// stay inside; [`ServerContext::verify_upgrade_proof`] decodes them), or the token form (SPEC
/// §9.6 step 4) reduced to the token's hash.
#[wasm_bindgen]
pub struct Upgrade {
    form: UpgradeForm,
    new_payload: NewRecordPayload,
    new: NewRecord,
}

#[wasm_bindgen]
impl Upgrade {
    /// `"proof"` or `"token"`.
    #[wasm_bindgen(getter)]
    pub fn form(&self) -> String {
        match self.form {
            UpgradeForm::Proof { .. } => "proof".to_owned(),
            UpgradeForm::Token { .. } => "token".to_owned(),
        }
    }

    /// The canonical base64url challenge id to consume (proof form). Throws `500` (no status)
    /// for the token form: a transport bug.
    #[wasm_bindgen(getter, js_name = challengeId)]
    pub fn challenge_id(&self) -> Result<String, WasmError> {
        match &self.form {
            UpgradeForm::Proof { challenge_id, .. } => Ok(challenge_id.to_base64()),
            UpgradeForm::Token { .. } => Err(invariant()),
        }
    }

    /// base64url SHA-256 of the upgrade token: the stored lookup key to consume (token form).
    /// Throws `500` for the proof form.
    #[wasm_bindgen(getter, js_name = tokenHash)]
    pub fn token_hash(&self) -> Result<String, WasmError> {
        match &self.form {
            UpgradeForm::Token { token_hash } => Ok(token_hash.to_base64()),
            UpgradeForm::Proof { .. } => Err(invariant()),
        }
    }

    /// The validated new record as canonical JSON `{"salt","kdf","public_key"}`, for the swap.
    #[wasm_bindgen(getter, js_name = newRecord)]
    pub fn new_record(&self) -> Result<String, WasmError> {
        serde_json::to_string(&self.new_payload).map_err(|_| invariant())
    }
}

impl Upgrade {
    /// The proof-form request, or `500` for the token form.
    fn proof_request(&self) -> Result<(&UpgradeRequest, &ChallengeId), WasmError> {
        match &self.form {
            UpgradeForm::Proof { req, challenge_id } => Ok((req.as_ref(), challenge_id)),
            UpgradeForm::Token { .. } => Err(invariant()),
        }
    }
}

/// A strictly decoded `legacy/login` body (SPEC §9.6 step 2) with its normalized username. The
/// password stays inside (wiped when the handle is freed); only
/// [`ServerContext::verify_legacy_login`] reads it.
#[wasm_bindgen]
pub struct LegacyLogin {
    req: LegacyLoginRequest,
    username: NormalizedUsername,
}

#[wasm_bindgen]
impl LegacyLogin {
    /// The normalized username (the rate-limit and record key).
    #[wasm_bindgen(getter)]
    pub fn username(&self) -> String {
        self.username.as_str().to_owned()
    }
}

/// Decodes a `legacy/login` body (UTF-8 JSON bytes, SPEC §9.6) in the order of
/// `Server::legacy_login`: strict body, then username normalization (both `400`). Takes the
/// bytes by value and wipes them here; the caller should wipe its own copies of the body.
#[wasm_bindgen(js_name = decodeLegacyLoginRequest)]
pub fn decode_legacy_login_request(body: Vec<u8>) -> Result<LegacyLogin, WasmError> {
    let body = Zeroizing::new(body);
    let req: LegacyLoginRequest = decode_request(&body)?;
    let username = normalize_username(&req.username)
        .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
    Ok(LegacyLogin { req, username })
}

/// How long an upgrade token lives, in seconds (15 min, SPEC §9.6 step 3). The transport stores
/// `now + upgradeTokenTtlSecs()` as the token's deadline.
#[wasm_bindgen(js_name = upgradeTokenTtlSecs)]
pub fn upgrade_token_ttl_secs() -> f64 {
    unsaid_server::UPGRADE_TOKEN_TTL_SECS as f64
}

/// The upgrade offer's parameters besides the challenge (SPEC §9.5, OQ-17).
#[derive(Serialize)]
struct UpgradeParams {
    kdf: KdfParams,
    mode: RecordMode,
}

/// Checks a consumed challenge for a session endpoint (`password/change`, `upgrade`): its id is
/// the request's, and it is unexpired at `now`, issued for `username` and for `purpose`.
fn check_session_challenge(
    challenge: &StoredChallenge,
    challenge_id: &ChallengeId,
    username: &str,
    purpose: ChallengePurpose,
    now: f64,
) -> Result<(), WasmError> {
    let now = timestamp(now)?;
    let username = stored_username(username)?;
    if challenge.0.id != *challenge_id {
        return Err(ServerError::from(AuthFault::UnknownChallenge).into());
    }
    check_challenge(&challenge.0, &username, purpose, now)?;
    Ok(())
}

/// The id, username and purpose checks again, after the attempt was counted (not expiry).
fn recheck_challenge(
    challenge: &unsaid_server::Challenge,
    challenge_id: &ChallengeId,
    username: &NormalizedUsername,
    purpose: ChallengePurpose,
) -> Result<(), WasmError> {
    if challenge.id != *challenge_id {
        return Err(ServerError::from(AuthFault::UnknownChallenge).into());
    }
    if challenge.username != *username {
        return Err(ServerError::from(AuthFault::UsernameMismatch).into());
    }
    if challenge.purpose != purpose {
        return Err(ServerError::from(AuthFault::PurposeMismatch).into());
    }
    Ok(())
}

/// Decodes a `login/start` body (UTF-8 JSON bytes) and returns the normalized username.
/// Throws `400` for a malformed body or a username that fails normalization.
#[wasm_bindgen(js_name = decodeLoginStartRequest)]
pub fn decode_login_start_request(body: &[u8]) -> Result<String, WasmError> {
    let req: LoginStartRequest = decode_request(body)?;
    let username = normalize_username(&req.username)
        .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
    Ok(username.as_str().to_owned())
}

/// Decodes a stored user record (JSON, SPEC §7) strictly and returns its canonical JSON. Use it
/// on every record read from or written to the database. Throws `500` if it does not decode.
#[wasm_bindgen(js_name = decodeUserRecord)]
pub fn decode_user_record(json: &str) -> Result<String, WasmError> {
    let record = parse_record(json)?;
    serde_json::to_string(&record).map_err(|_| WasmError::invalid_record())
}

pub(crate) fn parse_record(json: &str) -> Result<UserRecord, WasmError> {
    serde_json::from_str(json).map_err(|_| WasmError::invalid_record())
}

/// The per-account wait in seconds after `failures` consecutive failures (SPEC §10.4, D-041):
/// `0` below 5, then 1, 2, 4 … capped at 900.
#[wasm_bindgen(js_name = backoffSecs)]
pub fn backoff_secs(failures: u32) -> f64 {
    unsaid_server::backoff_secs(failures) as f64
}

/// The failure count at which a rejected attempt locks the record (SPEC §10.4, D-041).
#[wasm_bindgen(js_name = lockAfterFailures)]
pub fn lock_after_failures() -> u32 {
    LOCK_AFTER_FAILURES
}

/// How long an account counter lives after its last counted attempt, in seconds (30 days,
/// D-048): an attempt this long after the last one starts from zero, and a store may delete the
/// counter from then on.
#[wasm_bindgen(js_name = accountCounterTtlSecs)]
pub fn account_counter_ttl_secs() -> f64 {
    unsaid_server::ACCOUNT_COUNTER_TTL_SECS as f64
}

/// How long a `pending_verification` record and its verification token live, in seconds
/// (24 h, SPEC §9.1). The transport stores `created_at + pendingTtlSecs()` as the deadline.
#[wasm_bindgen(js_name = pendingTtlSecs)]
pub fn pending_ttl_secs() -> f64 {
    unsaid_server::PENDING_TTL_SECS as f64
}

/// Decodes a `POST /verify` body (UTF-8 JSON bytes, SPEC §8.4, §9.1) and returns the stored
/// lookup key: base64url SHA-256 of the 32-byte token. The token never leaves WASM.
///
/// Throws `400` for a malformed body, and the uniform `401` for a token that is not 32 bytes of
/// strict base64url (D-050).
#[wasm_bindgen(js_name = decodeVerifyRequest)]
pub fn decode_verify_request(body: &[u8]) -> Result<String, WasmError> {
    let req: VerifyRequest = decode_request(body)?;
    Ok(decode_verify_token(&req)?.to_base64())
}

/// Decodes a `POST /password/reset/request` body (UTF-8 JSON bytes, SPEC §8.4, §9.4) and returns
/// the normalized email. Throws `400` for a malformed body or an email that fails the rule.
#[wasm_bindgen(js_name = decodeResetRequest)]
pub fn decode_reset_request(body: &[u8]) -> Result<String, WasmError> {
    let req: PasswordResetRequest = decode_request(body)?;
    let email = NormalizedEmail::parse(&req.email)
        .ok_or(ServerError::InvalidRequest(RequestFault::Email))?;
    Ok(email.as_str().to_owned())
}

/// How long a reset token lives, in seconds (15 min, SPEC §9.4). The transport stores
/// `now + resetTtlSecs()` as the token's deadline.
#[wasm_bindgen(js_name = resetTtlSecs)]
pub fn reset_ttl_secs() -> f64 {
    unsaid_server::RESET_TTL_SECS as f64
}

/// The most registration mails (any kind) one address gets per window (3, SPEC §10.4, D-059).
#[wasm_bindgen(js_name = registrationMailsPerWindow)]
pub fn registration_mails_per_window() -> u32 {
    unsaid_server::REGISTRATION_MAILS_PER_WINDOW
}

/// The registration mail window, in seconds (one hour, SPEC §10.4, D-059).
#[wasm_bindgen(js_name = registrationMailWindowSecs)]
pub fn registration_mail_window_secs() -> f64 {
    unsaid_server::REGISTRATION_MAIL_WINDOW_SECS as f64
}

/// The most reset mails one address gets per window (3, SPEC §10.4).
#[wasm_bindgen(js_name = resetMailsPerWindow)]
pub fn reset_mails_per_window() -> u32 {
    unsaid_server::RESET_MAILS_PER_WINDOW
}

/// The reset mail window, in seconds (one hour, SPEC §10.4).
#[wasm_bindgen(js_name = resetMailWindowSecs)]
pub fn reset_mail_window_secs() -> f64 {
    unsaid_server::RESET_MAIL_WINDOW_SECS as f64
}

/// A strictly decoded `password/reset/complete` body (SPEC §9.4) whose `new` payload passed the
/// KDF window, reduced to the token's hash and the new record. The token itself was wiped in
/// [`ServerContext::decode_reset_complete_request`]; it never reaches JS.
#[wasm_bindgen]
pub struct ResetComplete {
    token_hash: VerificationTokenHash,
    new: NewRecordPayload,
}

#[wasm_bindgen]
impl ResetComplete {
    /// base64url SHA-256 of the token: the stored lookup key to consume.
    #[wasm_bindgen(getter, js_name = tokenHash)]
    pub fn token_hash(&self) -> String {
        self.token_hash.to_base64()
    }

    /// The validated new record as canonical JSON `{"salt","kdf","public_key"}`, for the swap.
    #[wasm_bindgen(getter, js_name = newRecord)]
    pub fn new_record(&self) -> Result<String, WasmError> {
        serde_json::to_string(&self.new).map_err(|_| invariant())
    }
}

/// The validated `register` request, normalized, as the transport stores it.
#[derive(Serialize)]
struct RegisterOut<'a> {
    username: &'a str,
    email: &'a str,
    salt: Salt,
    kdf: KdfParams,
    public_key: PublicKey,
    /// Strictly decoded, still encoded; the router verifies it when its policy asks (D-083).
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_proof: Option<&'a str>,
}

/// What `login/start` answers besides the challenge (SPEC §8.4).
#[derive(Serialize)]
struct LoginStartParams {
    salt: Salt,
    kdf: KdfParams,
    mode: RecordMode,
    /// A wrapped record's bcrypt cost and salt (SPEC §9.6); absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    bcrypt: Option<BcryptStart>,
}

/// Wraps a `legacy-bcrypt` record (SPEC §9.6 instant wrapping, D-055): the step
/// `tools/migrate-bcrypt` applies to every legacy record. `record` is the stored record JSON;
/// returns the canonical JSON of the `schnorr-bcrypt-wrap-v1` record that replaces it: a fresh
/// salt, `kdf` (JSON; default `kdf_v1`, checked against the default window), the key derived
/// from the old hash's raw bcrypt digest, `bcrypt: {variant, cost, salt, wrapped_at: now}`, no
/// `legacy_hash`, `record_rev + 1`, `updated_at = now` (unix seconds). The digest never
/// reaches JS.
///
/// Throws `UnsaidError`: `internal_error` (status 500) if `record` does not decode,
/// `invalid_argument` if it is not `legacy-bcrypt`, `kdf_params_out_of_window`, `kdf_failed`.
#[wasm_bindgen(js_name = wrapLegacyRecord)]
pub fn wrap_legacy_record(
    record: &str,
    realm: &str,
    kdf: Option<String>,
    now: f64,
) -> Result<String, WasmError> {
    let record = parse_record(record)?;
    let kdf = match kdf {
        Some(json) => parse_kdf(&json)?,
        None => kdf_v1(),
    };
    let now = timestamp(now)?;
    let wrapped = wrap_record(realm.as_bytes(), &record, &kdf, &KdfWindow::DEFAULT, now).map_err(
        |e| match e {
            WrapError::Kdf(e) => WasmError::from(e),
            WrapError::NotLegacy => WasmError::invalid_argument("record is not legacy-bcrypt"),
            _ => invariant(),
        },
    )?;
    serde_json::to_string(&wrapped).map_err(|_| invariant())
}

/// The email of the template record. Never stored, never sent: it only gives the template the
/// shape of a real record (`.invalid` is reserved, RFC 2606).
const TEMPLATE_EMAIL: &str = "unknown@unsaid.invalid";

pub(crate) fn invariant() -> WasmError {
    WasmError::from(ServerError::Internal(InternalFault::Invariant))
}

/// What [`ServerContext::verify_login_attempt`] decided (SPEC §8.3, §10.2, D-093): the user on
/// success, and the unlock bit. Free it after reading. Nothing in it is printable from JS
/// except through its getters; never log [`LoginAttempt::unlock`].
#[wasm_bindgen]
pub struct LoginAttempt {
    user_id: Option<UserId>,
    unlock: bool,
}

#[wasm_bindgen]
impl LoginAttempt {
    /// `true` when the proof was **correct** for a `locked` Schnorr record: the answer is still
    /// the uniform `401`, and the transport issues an unlock (reset) token under the reset mail
    /// cap (SPEC §10.2). Never `true` together with a user id. A password oracle: never log it.
    #[wasm_bindgen(getter)]
    pub fn unlock(&self) -> bool {
        self.unlock
    }

    /// The user id (base64url) when the proof was accepted; otherwise throws the uniform `401`
    /// (reason `proof rejected`, as [`ServerContext::verify_login_proof`] throws).
    #[wasm_bindgen(js_name = userIdOrThrow)]
    pub fn user_id_or_throw(&self) -> Result<String, WasmError> {
        self.user_id
            .map(|id| id.to_base64())
            .ok_or_else(|| ServerError::from(AuthFault::ProofRejected).into())
    }
}

/// The deployment's configuration and `server_secret`, built once at startup.
#[wasm_bindgen]
pub struct ServerContext {
    config: ServerConfig,
    secret: ServerSecret,
    /// `REALM` as text, for the OPAQUE identifiers (D-062 (4)).
    pub(crate) realm: String,
    /// The OPAQUE half (SPEC §11), once [`ServerContext::set_opaque_server_setup`] ran.
    pub(crate) opaque: Option<unsaid_opaque::OpaqueServer>,
}

#[wasm_bindgen]
impl ServerContext {
    /// Builds the context.
    ///
    /// - `realm`: the deployment's permanent `REALM` (UTF-8, SPEC §8.1).
    /// - `expected_origin`: e.g. `https://example.com` (SPEC §13.3).
    /// - `require_origin_binding`: refuse `web-unbound` proofs (SPEC §13.3).
    /// - `server_secret`: exactly 32 bytes (SPEC §7.2). The WASM copy is wiped here; the caller
    ///   should wipe its own `Uint8Array`.
    /// - `kdf_ceiling`, `default_kdf`: optional JSON KDF parameters (SPEC §6, §10.2).
    ///
    /// Throws `UnsaidError` with code `invalid_config`, `invalid_kdf_window` or
    /// `invalid_argument`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        realm: &str,
        expected_origin: &str,
        require_origin_binding: bool,
        server_secret: Vec<u8>,
        kdf_ceiling: Option<String>,
        default_kdf: Option<String>,
    ) -> Result<ServerContext, WasmError> {
        let server_secret = Zeroizing::new(server_secret);
        let mut bytes = Zeroizing::new([0u8; ServerSecret::LEN]);
        if server_secret.len() != ServerSecret::LEN {
            return Err(WasmError::invalid_argument(
                "server secret must be 32 bytes",
            ));
        }
        bytes.copy_from_slice(&server_secret);
        let secret = ServerSecret::from_bytes(*bytes);

        let mut config = ServerConfig::new(realm.as_bytes(), expected_origin)?
            .with_require_origin_binding(require_origin_binding)
            .with_kdf_window(kdf_window(kdf_ceiling)?)?;
        if let Some(json) = default_kdf {
            config = config.with_default_kdf(parse_kdf(&json)?)?;
        }
        Ok(Self {
            config,
            secret,
            realm: realm.to_owned(),
            opaque: None,
        })
    }

    /// Sets how long a wrapped (`schnorr-bcrypt-wrap-v1`) record may wait for its upgrade, in
    /// seconds from when it was wrapped (SPEC §9.6: default 180 days). Past it every proof
    /// against the record fails and its owner must reset. Throws `invalid_config` for zero,
    /// `invalid_argument` for a value that is not a positive whole number.
    #[wasm_bindgen(js_name = setWrapMaxAgeSecs)]
    pub fn set_wrap_max_age_secs(&mut self, secs: f64) -> Result<(), WasmError> {
        if !secs.is_finite() || secs < 0.0 || secs.fract() != 0.0 || secs > 2f64.powi(53) {
            return Err(WasmError::invalid_argument(
                "wrap max age is not a whole number of seconds",
            ));
        }
        self.config = self.config.clone().with_wrap_max_age_secs(secs as u64)?;
        Ok(())
    }

    /// Sets the bcrypt cost of the `legacy/login` dummy hash (SPEC §9.6 step 2: the cost of the
    /// imported hashes; default 12). Throws `invalid_config` outside `4..=16` (D-054).
    #[wasm_bindgen(js_name = setLegacyDummyCost)]
    pub fn set_legacy_dummy_cost(&mut self, cost: u32) -> Result<(), WasmError> {
        self.config = self.config.clone().with_legacy_dummy_cost(cost)?;
        Ok(())
    }

    /// The `legacy/login` check (SPEC §9.6 step 2, run after the attempt was counted): one
    /// bcrypt of the request's password against `record` (the stored record JSON, or
    /// `undefined` for an unknown username), with equal work (`unsaid_server::verify_legacy_login`:
    /// the dummy hash for unknown and non-legacy users; one record parse on both paths, as for
    /// login). Returns the user id (base64url) on success.
    ///
    /// Throws the uniform `401` for every failure (wrong password, unknown user, a record that
    /// is not `legacy-bcrypt` or not active), and `500` if `record` does not decode or belongs to
    /// another username.
    #[wasm_bindgen(js_name = verifyLegacyLogin)]
    pub fn verify_legacy_login(
        &self,
        login: &LegacyLogin,
        record: Option<String>,
    ) -> Result<String, WasmError> {
        let (record, exists) = self.load_record(&login.username, record.as_deref())?;
        let user_id = verify_legacy_login(
            &self.config,
            &self.secret,
            &login.username,
            &login.req,
            exists.then_some(&record),
        )?;
        Ok(user_id.to_base64())
    }

    /// The record an unknown `username` is answered and verified against: fake salt, default
    /// KDF, `X_dummy` (SPEC §10.2), a fixed placeholder for everything else. Never stored.
    pub(crate) fn template_record(
        &self,
        username: &NormalizedUsername,
    ) -> Result<UserRecord, WasmError> {
        Ok(UserRecord {
            record_version: UserRecord::VERSION,
            mode: RecordMode::SchnorrV1,
            username: username.clone(),
            user_id: UserId::from_bytes([0; UserId::LEN]),
            salt: Some(self.secret.fake_salt(username)?),
            kdf: Some(*self.config.default_kdf()),
            public_key: Some(
                PublicKey::from_point(self.secret.dummy_key(username)?).map_err(|_| invariant())?,
            ),
            legacy_hash: None,
            bcrypt: None,
            opaque_record: None,
            email: NormalizedEmail::parse(TEMPLATE_EMAIL).ok_or_else(invariant)?,
            status: Status::PendingVerification,
            record_rev: 0,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        })
    }

    /// Exactly one strict record parse on both paths (module docs): builds and encodes the
    /// template, then parses `stored` if given, the template otherwise. Returns the record and
    /// whether it is a stored one. `500` if `stored` does not decode or belongs to another
    /// username.
    pub(crate) fn load_record(
        &self,
        username: &NormalizedUsername,
        stored: Option<&str>,
    ) -> Result<(UserRecord, bool), WasmError> {
        let template =
            serde_json::to_string(&self.template_record(username)?).map_err(|_| invariant())?;
        let exists = stored.is_some();
        let record = parse_record(stored.unwrap_or(&template))?;
        if record.username != *username {
            return Err(invariant());
        }
        Ok((record, exists))
    }

    /// The per-name value behind `/opaque/register/start`'s fake OPRF key for a taken name
    /// (`HMAC-SHA256(server_secret, "unsaid/opaque-fake-cred/" || username_norm)`, R4 C1,
    /// D-066). Computed on every `register/start`, taken name or not (equal work).
    pub(crate) fn opaque_fake_credential_id(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Zeroizing<[u8; 32]>, WasmError> {
        Ok(self.secret.opaque_fake_credential_id(username)?)
    }

    /// Seals a server OPAQUE login state under `aad` with the key derived from `server_secret`
    /// (R4 I1, D-067). The key never leaves `ServerSecret`.
    pub(crate) fn seal_opaque_state(&self, aad: &[u8], state: &[u8]) -> Result<Vec<u8>, WasmError> {
        Ok(self
            .secret
            .seal_opaque_state(&mut rand_core::OsRng, aad, state)?)
    }

    /// Opens a sealed OPAQUE login state; anything that does not open is the uniform `401`.
    pub(crate) fn open_opaque_state(
        &self,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, WasmError> {
        Ok(self.secret.open_opaque_state(aad, sealed)?)
    }

    /// The `salt`, `kdf` and `mode` that `login/start` answers for `username` (SPEC §8.4,
    /// §10.2), as JSON: the stored `record`'s (its JSON, as read from the database), or the fake
    /// template's when `record` is `undefined`. A `legacy-bcrypt` record answers its mode with
    /// the template's salt and `kdf` (SPEC §9.6 step 1); a wrapped record adds
    /// `bcrypt: {cost, salt}` (SPEC §8.4, §9.6). Equal work on both paths (module docs).
    ///
    /// Throws `400` if the username fails normalization, `500` if `record` does not decode or
    /// belongs to another username.
    #[wasm_bindgen(js_name = loginStartParams)]
    pub fn login_start_params(
        &self,
        username: &str,
        record: Option<String>,
    ) -> Result<String, WasmError> {
        let username = normalize_username(username)
            .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
        let (record, _) = self.load_record(&username, record.as_deref())?;
        let fake_salt = self.secret.fake_salt(&username)?;
        let p = start_params(&self.config, fake_salt, Some(&record));
        let out = LoginStartParams {
            salt: p.salt,
            kdf: p.kdf,
            mode: p.mode,
            bcrypt: p.bcrypt,
        };
        serde_json::to_string(&out).map_err(|_| invariant())
    }

    /// The default KDF parameters (JSON): new records and the unknown-user template of
    /// `login/start` (SPEC §10.2).
    #[wasm_bindgen(getter, js_name = defaultKdf)]
    pub fn default_kdf(&self) -> Result<String, WasmError> {
        serde_json::to_string(self.config.default_kdf())
            .map_err(|_| WasmError::from(ServerError::Internal(InternalFault::Invariant)))
    }

    /// The fake salt of `username` (base64url, SPEC §10.2). Compute it on **every**
    /// `login/start`, known user or not (equal work), and answer with it for an unknown one.
    /// Throws `400` if the username fails normalization.
    #[wasm_bindgen(js_name = fakeSalt)]
    pub fn fake_salt(&self, username: &str) -> Result<String, WasmError> {
        let username = normalize_username(username)
            .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
        Ok(self.secret.fake_salt(&username)?.to_base64())
    }

    /// The log user reference of `username` (base64url of
    /// `HMAC-SHA256(server_secret, "unsaid/log-user/" || username_norm)`, SPEC §10.6, D-029).
    /// Use it for every pre-auth log event, known user or not. Throws `400` if the username
    /// fails normalization.
    #[wasm_bindgen(js_name = logUserRef)]
    pub fn log_user_ref(&self, username: &str) -> Result<String, WasmError> {
        let username = normalize_username(username)
            .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
        Ok(unsaid_core::encoding::encode(
            &self.secret.log_user_ref(&username)?,
        ))
    }

    /// The log user reference of a reset request's `email` (base64url of
    /// `HMAC-SHA256(server_secret, "unsaid/log-user/" || email_norm)`, SPEC §10.6: "email for
    /// reset requests"). Use it on every `password/reset/request` log event, known address or
    /// not. Throws `400` if the email fails the rule.
    #[wasm_bindgen(js_name = logEmailRef)]
    pub fn log_email_ref(&self, email: &str) -> Result<String, WasmError> {
        let email = NormalizedEmail::parse(email)
            .ok_or(ServerError::InvalidRequest(RequestFault::Email))?;
        Ok(unsaid_core::encoding::encode(
            &self.secret.log_email_ref(&email)?,
        ))
    }

    /// Decodes a `password/reset/complete` body (UTF-8 JSON bytes, SPEC §9.4) in the order of
    /// `Server::reset_complete`: strict body including `new` (`400`), the KDF window of `new`
    /// (`400`, SPEC §8.5: before the token is touched), then the token, strictly decoded and
    /// hashed (the uniform `401` if it is not 32 bytes of base64url).
    #[wasm_bindgen(js_name = decodeResetCompleteRequest)]
    pub fn decode_reset_complete_request(&self, body: &[u8]) -> Result<ResetComplete, WasmError> {
        let req: PasswordResetCompleteRequest = decode_request(body)?;
        check_new_record(&self.config, &req.new)?;
        let token_hash = decode_reset_token(&req)?;
        Ok(ResetComplete {
            token_hash,
            new: req.new,
        })
    }

    /// Validates a `register` body (UTF-8 JSON bytes): strict shape, username and email
    /// normalization, KDF window, `policy_proof` strict base64url if present (SPEC §8.4,
    /// §10.3). Returns the normalized `{"username","email","salt","kdf","public_key"}` JSON for
    /// the new `pending_verification` record, plus `"policy_proof"` (as sent) if there was one;
    /// the router verifies it (D-083). Throws `400` for any invalid request.
    #[wasm_bindgen(js_name = decodeRegisterRequest)]
    pub fn decode_register_request(&self, body: &[u8]) -> Result<String, WasmError> {
        let req: RegisterRequest = decode_request(body)?;
        let username = normalize_username(&req.username)
            .map_err(|e| ServerError::InvalidRequest(RequestFault::Username(e)))?;
        let email = NormalizedEmail::parse(&req.email)
            .ok_or(ServerError::InvalidRequest(RequestFault::Email))?;
        self.config
            .kdf_window()
            .check(&req.kdf)
            .map_err(|_| ServerError::InvalidRequest(RequestFault::KdfOutOfWindow))?;
        let out = RegisterOut {
            username: username.as_str(),
            email: email.as_str(),
            salt: req.salt,
            kdf: req.kdf,
            public_key: req.public_key,
            policy_proof: req.policy_proof.as_ref().map(PolicyProof::as_str),
        };
        serde_json::to_string(&out)
            .map_err(|_| WasmError::from(ServerError::Internal(InternalFault::Invariant)))
    }

    /// Step 3 of `login/finish` (module docs): `challenge` must be the one consumed with
    /// `finish.challengeId`; checks expiry against `now` (unix seconds), username and purpose
    /// (SPEC §8.3). Run before counting the attempt. Throws the uniform `401`.
    #[wasm_bindgen(js_name = checkLoginChallenge)]
    pub fn check_login_challenge(
        &self,
        finish: &LoginFinish,
        challenge: &StoredChallenge,
        now: f64,
    ) -> Result<(), WasmError> {
        let now = timestamp(now)?;
        if challenge.0.id != finish.challenge_id {
            return Err(ServerError::from(AuthFault::UnknownChallenge).into());
        }
        check_challenge(&challenge.0, &finish.username, ChallengePurpose::Login, now)?;
        Ok(())
    }

    /// Decodes a `password/change` body (UTF-8 JSON bytes, SPEC §9.3) in the order of
    /// `Server::password_change`: strict body including `new` (`400`), the KDF window of `new`
    /// (`400`, SPEC §8.5: before the challenge is touched), then the challenge id (`401`).
    #[wasm_bindgen(js_name = decodePasswordChangeRequest)]
    pub fn decode_password_change_request(&self, body: &[u8]) -> Result<PasswordChange, WasmError> {
        let req: PasswordChangeRequest = decode_request(body)?;
        let new = check_new_record(&self.config, &req.new)?;
        let challenge_id = ChallengeId::from_base64(&req.challenge_id)
            .map_err(|_| ServerError::from(AuthFault::MalformedChallengeId))?;
        Ok(PasswordChange {
            req,
            new,
            challenge_id,
        })
    }

    /// The challenge checks of `password/change`: `challenge` must be the one consumed with
    /// `change.challengeId`, unexpired at `now` (unix seconds), issued for `username` (the
    /// session user's stored, normalized username) and for `change-password`. Run before
    /// counting the attempt. Throws the uniform `401`; a `username` that is not normalized is a
    /// broken stored value (no `status`: answer `500`).
    #[wasm_bindgen(js_name = checkChangeChallenge)]
    pub fn check_change_challenge(
        &self,
        change: &PasswordChange,
        challenge: &StoredChallenge,
        username: &str,
        now: f64,
    ) -> Result<(), WasmError> {
        check_session_challenge(
            challenge,
            &change.challenge_id,
            username,
            ChallengePurpose::ChangePassword,
            now,
        )
    }

    /// The verification step of `password/change` (SPEC §9.3): checks the client binding,
    /// decodes `R` and `s` strictly, and verifies with `purpose = change-password` and the new
    /// record as `ACTION` against `record` (the session user's stored record JSON as read now, or
    /// `undefined`), with the equal work of login, at `now` (unix seconds). Returns the user id
    /// (base64url). The transport then swaps with the `record_rev` of the same `record`.
    ///
    /// The challenge's id, username and purpose are checked again (not expiry: the attempt is
    /// already counted). Throws the uniform `401` for every authentication failure, and `500` if
    /// `record` does not decode or belongs to another username.
    #[wasm_bindgen(js_name = verifyChangeProof)]
    pub fn verify_change_proof(
        &self,
        change: &PasswordChange,
        challenge: &StoredChallenge,
        username: &str,
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        let now = timestamp(now)?;
        let username = stored_username(username)?;
        let challenge = &challenge.0;
        recheck_challenge(
            challenge,
            &change.challenge_id,
            &username,
            ChallengePurpose::ChangePassword,
        )?;
        let (record, exists) = self.load_record(&username, record.as_deref())?;
        let proof = decode_change_proof(&self.config, &change.req)?;
        let verified = verify_change_proof(
            &self.config,
            &self.secret,
            &username,
            challenge,
            &change.new,
            &proof,
            exists.then_some(&record),
            now,
        )?;
        Ok(verified.user_id.to_base64())
    }

    /// Whether a `login/finish` success should offer an upgrade (SPEC §9.5): for `record` (the
    /// stored record JSON that the proof was just verified against) older than the defaults
    /// (`unsaid_server::upgrade_due`), the offer's `{"kdf","mode"}` JSON (the current default
    /// `kdf`, `schnorr-v1`); otherwise `undefined`. The transport then stores an `upgrade`
    /// challenge for the username and answers `upgrade: {kdf, mode, challenge_id, nonce,
    /// expires_at}`. Call it only after a success: it is not equal work.
    ///
    /// Throws `500` if `record` does not decode.
    #[wasm_bindgen(js_name = upgradeParams)]
    pub fn upgrade_params(&self, record: &str) -> Result<Option<String>, WasmError> {
        let record = parse_record(record)?;
        if !upgrade_due(&self.config, &record) {
            return Ok(None);
        }
        let out = UpgradeParams {
            kdf: *self.config.default_kdf(),
            mode: RecordMode::SchnorrV1,
        };
        serde_json::to_string(&out)
            .map(Some)
            .map_err(|_| invariant())
    }

    /// Decodes an `upgrade` body (UTF-8 JSON bytes, SPEC §9.5) in the order of `Server::upgrade`
    /// and `Server::upgrade_with_token`: strict body including `new`, exactly one of the proof
    /// form and the token form (`400`), the KDF window of `new` and its costs against the current
    /// default (`400`, SPEC §8.5: before the challenge or token is touched, D-053), then the
    /// challenge id or the token, strictly decoded (`401`). The token is hashed here and wiped;
    /// it never reaches JS.
    #[wasm_bindgen(js_name = decodeUpgradeRequest)]
    pub fn decode_upgrade_request(&self, body: &[u8]) -> Result<Upgrade, WasmError> {
        let body: UpgradeBody = decode_request(body)?;
        let new = check_upgrade_record(&self.config, body.new_payload())?;
        let new_payload = *body.new_payload();
        let form = match body {
            UpgradeBody::Proof(req) => {
                let challenge_id = ChallengeId::from_base64(&req.challenge_id)
                    .map_err(|_| ServerError::from(AuthFault::MalformedChallengeId))?;
                UpgradeForm::Proof {
                    req: Box::new(req),
                    challenge_id,
                }
            }
            UpgradeBody::Token(req) => UpgradeForm::Token {
                token_hash: decode_upgrade_token(&req)?,
            },
        };
        Ok(Upgrade {
            form,
            new_payload,
            new,
        })
    }

    /// The challenge checks of `upgrade`: as [`ServerContext::check_change_challenge`], for
    /// purpose `upgrade`. `username` is the session user's stored, normalized username.
    #[wasm_bindgen(js_name = checkUpgradeChallenge)]
    pub fn check_upgrade_challenge(
        &self,
        upgrade: &Upgrade,
        challenge: &StoredChallenge,
        username: &str,
        now: f64,
    ) -> Result<(), WasmError> {
        let (_, challenge_id) = upgrade.proof_request()?;
        check_session_challenge(
            challenge,
            challenge_id,
            username,
            ChallengePurpose::Upgrade,
            now,
        )
    }

    /// The verification step of `upgrade` (SPEC §9.5): as
    /// [`ServerContext::verify_change_proof`], with `purpose = upgrade` and the upgraded record
    /// as `ACTION`, proving the *old* key, at `now` (unix seconds). Returns the user id
    /// (base64url); the transport then swaps with the `record_rev` of the same `record`.
    #[wasm_bindgen(js_name = verifyUpgradeProof)]
    pub fn verify_upgrade_proof(
        &self,
        upgrade: &Upgrade,
        challenge: &StoredChallenge,
        username: &str,
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        let now = timestamp(now)?;
        let username = stored_username(username)?;
        let challenge = &challenge.0;
        let (req, challenge_id) = upgrade.proof_request()?;
        recheck_challenge(
            challenge,
            challenge_id,
            &username,
            ChallengePurpose::Upgrade,
        )?;
        let (record, exists) = self.load_record(&username, record.as_deref())?;
        let proof = decode_upgrade_proof(&self.config, req)?;
        let verified = verify_upgrade_proof(
            &self.config,
            &self.secret,
            &username,
            challenge,
            &upgrade.new,
            &proof,
            exists.then_some(&record),
            now,
        )?;
        Ok(verified.user_id.to_base64())
    }

    /// Step 5 of `login/finish` (module docs): checks the client binding, decodes `R` and `s`
    /// strictly, and verifies the proof against `record` (the stored record JSON, or
    /// `undefined` for an unknown username) with equal work (SPEC §8.3, §10.2, D-040 (7)), at
    /// `now` (unix seconds: a wrapped record past its upgrade period fails, SPEC §9.6).
    /// Returns the user id (base64url) on success.
    ///
    /// The challenge must have passed [`ServerContext::check_login_challenge`]; its id, username
    /// and purpose are checked again here (expiry is not: the attempt is already counted).
    ///
    /// The record work is the same for a stored and a missing record (module docs).
    ///
    /// Throws the uniform `401` for every authentication failure, and `500` if `record` does not
    /// decode or belongs to another username.
    #[wasm_bindgen(js_name = verifyLoginProof)]
    pub fn verify_login_proof(
        &self,
        finish: &LoginFinish,
        challenge: &StoredChallenge,
        record: Option<String>,
        now: f64,
    ) -> Result<String, WasmError> {
        let now = timestamp(now)?;
        let challenge = &challenge.0;
        recheck_challenge(
            challenge,
            &finish.challenge_id,
            &finish.username,
            ChallengePurpose::Login,
        )?;
        let (record, exists) = self.load_record(&finish.username, record.as_deref())?;
        let proof = decode_login_proof(&self.config, &finish.req)?;
        let user_id = verify_login_proof(
            &self.config,
            &self.secret,
            &finish.username,
            challenge,
            &proof,
            exists.then_some(&record),
            now,
        )?;
        Ok(user_id.to_base64())
    }

    /// [`ServerContext::verify_login_proof`] that also yields the unlock bit (SPEC §10.2,
    /// D-093): the same checks in the same order with the same work, but an equation that fails
    /// is not thrown: the [`LoginAttempt`] has no user id, and its `unlock` says whether the
    /// proof was correct for a `locked` record. Throws exactly what `verifyLoginProof` throws
    /// before the equation (the uniform `401` for a crossed challenge, a refused client binding
    /// or a malformed `R`/`s`, where `unlock` is false; `500` for a record that does not decode).
    #[wasm_bindgen(js_name = verifyLoginAttempt)]
    pub fn verify_login_attempt(
        &self,
        finish: &LoginFinish,
        challenge: &StoredChallenge,
        record: Option<String>,
        now: f64,
    ) -> Result<LoginAttempt, WasmError> {
        let now = timestamp(now)?;
        let challenge = &challenge.0;
        recheck_challenge(
            challenge,
            &finish.challenge_id,
            &finish.username,
            ChallengePurpose::Login,
        )?;
        let (record, exists) = self.load_record(&finish.username, record.as_deref())?;
        let proof = decode_login_proof(&self.config, &finish.req)?;
        let verdict = verify_login_attempt(
            &self.config,
            &self.secret,
            &finish.username,
            challenge,
            &proof,
            exists.then_some(&record),
            now,
        )?;
        Ok(LoginAttempt {
            user_id: verdict.user_id(),
            unlock: bool::from(verdict.unlock()),
        })
    }
}
