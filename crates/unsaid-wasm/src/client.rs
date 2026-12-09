//! Client exports: normalize (SPEC §5, §7.1), derive (SPEC §6; wrap mode SPEC §9.6), prove
//! (SPEC §8.1, §8.2).
//!
//! Secrets never cross back into JS. [`NormalizedPassword`] and [`KeyPair`] are opaque handles:
//! JS can pass them to the next step but has no getter for the bytes or for `x`. Call `free()` on
//! each as soon as it is no longer needed: that drops the Rust value, which zeroizes it
//! (CLAUDE.md rule 4). WASM memory is readable by JS in the same realm, so the handles guard
//! against accidental exposure (logs, serialization), not against hostile code on the page
//! (SPEC §13, D-014).

use serde::Deserialize;
use unsaid_core::{
    ChallengeId, KdfParams, KdfWindow, Mode, NewRecord, Nonce, ProofContext, PublicKey, Purpose,
    Salt, SecretKey, WEB_UNBOUND,
};
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroizing;

use crate::error::WasmError;

/// Parses KDF parameters from JSON (`{"alg":"argon2id","m_kib":…,"t":…,"p":…}`). The core
/// decoder accepts only an object with exactly these fields (D-033).
pub(crate) fn parse_kdf(json: &str) -> Result<KdfParams, WasmError> {
    serde_json::from_str(json)
        .map_err(|_| WasmError::invalid_argument("kdf is not a strict KDF parameter object"))
}

/// The KDF window: [`KdfWindow::DEFAULT`], or the floor up to `ceiling` (JSON KDF parameters).
pub(crate) fn kdf_window(ceiling: Option<String>) -> Result<KdfWindow, WasmError> {
    match ceiling {
        None => Ok(KdfWindow::DEFAULT),
        Some(json) => Ok(KdfWindow::with_ceiling(parse_kdf(&json)?)?),
    }
}

/// A transcript `mode` from its wire name (SPEC §8.1).
pub(crate) fn parse_mode(mode: &str) -> Result<Mode, WasmError> {
    match mode {
        "schnorr-v1" => Ok(Mode::SchnorrV1),
        "schnorr-bcrypt-wrap-v1" => Ok(Mode::SchnorrBcryptWrapV1),
        _ => Err(WasmError::invalid_argument("unknown mode")),
    }
}

/// The `new` record of a change-password or upgrade proof (SPEC §8.1 `action`, §8.4).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRecordJson {
    salt: Salt,
    kdf: KdfParams,
    public_key: PublicKey,
}

/// Parses `{"salt", "kdf", "public_key"}` strictly: an object only (derived structs would also
/// accept a JSON array), no unknown or duplicate fields, every field through its core decoder.
fn parse_new_record(json: &str) -> Result<NewRecord, WasmError> {
    if !json.trim_start().starts_with('{') {
        return Err(WasmError::invalid_argument(
            "new record is not a JSON object",
        ));
    }
    let r: NewRecordJson = serde_json::from_str(json)
        .map_err(|_| WasmError::invalid_argument("new record is not a strict record object"))?;
    Ok(NewRecord {
        salt: r.salt,
        kdf: r.kdf,
        public_key: r.public_key,
    })
}

/// The [`Purpose`] from its transcript name and, for change/upgrade, the `new` record JSON.
fn parse_purpose(purpose: &str, new_record: Option<String>) -> Result<Purpose, WasmError> {
    match (purpose, new_record) {
        ("login", None) => Ok(Purpose::Login),
        ("change-password", Some(json)) => Ok(Purpose::ChangePassword(parse_new_record(&json)?)),
        ("upgrade", Some(json)) => Ok(Purpose::Upgrade(parse_new_record(&json)?)),
        ("login", Some(_)) => Err(WasmError::invalid_argument(
            "a login proof carries no new record",
        )),
        ("change-password" | "upgrade", None) => Err(WasmError::invalid_argument(
            "change-password and upgrade proofs need the new record",
        )),
        _ => Err(WasmError::invalid_argument("unknown purpose")),
    }
}

/// A password after RFC 8265 OpaqueString normalization (SPEC §5): an opaque handle on the
/// zeroized bytes. Pass it to [`derive_keypair`], then call `free()`. The one getter,
/// `policyProverBytes`, exists only for the worker's two password consumers: the policy prover
/// (D-083) and the client-side password screen (D-084).
#[wasm_bindgen]
pub struct NormalizedPassword(pub(crate) unsaid_core::NormalizedPassword);

#[wasm_bindgen]
impl NormalizedPassword {
    /// The normalized password's UTF-8 bytes, for two consumers in the client's worker only: the
    /// password-policy prover (SPEC §12.3, D-083), whose private input `pw` is exactly these
    /// bytes, and the client-side password screen `screenPassword` (SPEC §12.2, D-084), which
    /// counts code points and hashes them for the Pwned Passwords range check. Copied straight
    /// from the zeroized buffer into a new JS `Uint8Array` (no copy is left in WASM memory). Both
    /// follow the same rule: keep it inside the worker, overwrite it (`fill(0)`) as soon as the
    /// witness or digest is built, and never log it (CLAUDE.md rule 3).
    #[wasm_bindgen(js_name = policyProverBytes)]
    pub fn policy_prover_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.0.as_bytes())
    }
}

/// Normalizes a password (RFC 8265 OpaqueString, SPEC §5).
///
/// Takes the string by value, so the copy wasm-bindgen makes in WASM memory is wiped after use.
/// The JS string itself cannot be wiped (D-034 (b)).
///
/// Throws `UnsaidError` with code `empty_string`, `disallowed_code_point`, `invalid_string` or
/// `too_long`.
#[wasm_bindgen(js_name = normalizePassword)]
pub fn normalize_password(password: String) -> Result<NormalizedPassword, WasmError> {
    let password = Zeroizing::new(password);
    Ok(NormalizedPassword(unsaid_core::normalize_password(
        &password,
    )?))
}

/// Normalizes a username (UsernameCaseMapped, SPEC §7.1, D-039). Normalizing an already
/// normalized username returns it unchanged, so every export that takes a username accepts
/// either form.
///
/// Throws `UnsaidError` with code `empty_string`, `disallowed_code_point`, `invalid_string` or
/// `too_long`.
#[wasm_bindgen(js_name = normalizeUsername)]
pub fn normalize_username(username: &str) -> Result<String, WasmError> {
    Ok(unsaid_core::normalize_username(username)?
        .as_str()
        .to_owned())
}

/// Normalizes an email address with the server's rule (SPEC §7, D-040, final in D-050): trim,
/// Unicode lowercase, 1–254 bytes, exactly one `@` with a non-empty part on each side, no
/// whitespace or control characters. A client checks it before `register` (R2 M7), so a bad
/// address is reported as a field error instead of a server `400`.
///
/// Throws `UnsaidError` with code `invalid_email`.
#[wasm_bindgen(js_name = normalizeEmail)]
pub fn normalize_email(email: &str) -> Result<String, WasmError> {
    unsaid_server::NormalizedEmail::parse(email)
        .map(|e| e.as_str().to_owned())
        .ok_or_else(WasmError::invalid_email)
}

/// A derived key pair `(x, X)` (SPEC §6): an opaque handle. Only `X` has a getter. Pass it to
/// [`prove`], then call `free()`, which zeroizes `x`.
#[wasm_bindgen]
pub struct KeyPair {
    sk: SecretKey,
    pk: PublicKey,
}

impl KeyPair {
    /// Wraps a recovered key (the attack lab's nonce-reuse panel, D-072).
    #[cfg(feature = "insecure-demo")]
    pub(crate) const fn from_parts(sk: SecretKey, pk: PublicKey) -> Self {
        Self { sk, pk }
    }
}

#[wasm_bindgen]
impl KeyPair {
    /// `X` in base64url (the record's `public_key`, SPEC §7).
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> String {
        self.pk.to_base64()
    }
}

/// Derives the key pair for `password` (SPEC §6): Argon2id over `salt_in` with the record's
/// parameters, wide reduction to `x`, `X = x·G`.
///
/// - `realm`: the deployment's `REALM` from the client's own configuration (UTF-8), never from a
///   server response (SPEC §8.1).
/// - `username`: as typed or normalized (it is normalized here).
/// - `salt`: base64url, 16 bytes. `kdf`: JSON KDF parameters, checked against the window before
///   anything is derived: [`KdfWindow::DEFAULT`], or up to `kdf_ceiling` (JSON) if given.
///
/// Throws `UnsaidError`: `kdf_params_out_of_window`, `kdf_failed` (e.g. out of memory),
/// `invalid_encoding` (salt), `invalid_argument` (kdf JSON), `invalid_kdf_window`, or a
/// username normalization code.
#[wasm_bindgen(js_name = deriveKeypair)]
pub fn derive_keypair(
    password: &NormalizedPassword,
    realm: &str,
    username: &str,
    salt: &str,
    kdf: &str,
    kdf_ceiling: Option<String>,
) -> Result<KeyPair, WasmError> {
    let username = unsaid_core::normalize_username(username)?;
    let salt = Salt::from_base64(salt)?;
    let kdf = parse_kdf(kdf)?;
    let window = kdf_window(kdf_ceiling)?;
    let (sk, pk) = unsaid_core::derive_keypair(
        &password.0,
        realm.as_bytes(),
        &username,
        &salt,
        &kdf,
        &window,
    )?;
    Ok(KeyPair { sk, pk })
}

/// Derives the key pair of a `schnorr-bcrypt-wrap-v1` record (SPEC §9.6 instant wrapping):
/// `h = bcrypt(password, bcrypt_cost, bcrypt_salt)` over the password **as typed** (no
/// normalization, SPEC §5 exception), then exactly [`derive_keypair`] with `h` as the Argon2id
/// input. `h` never leaves WASM and is wiped before this returns, as is the copy of the password.
///
/// - `password`: as typed; at most [`unsaid_core::MAX_INPUT_LEN`] bytes (bcrypt reads 72).
/// - `bcrypt_cost`, `bcrypt_salt`: `login/start`'s `bcrypt` (cost `4..=16`, SPEC §6; salt
///   base64url, 16 bytes).
/// - `realm`, `username`, `salt`, `kdf`, `kdf_ceiling`: as for [`derive_keypair`].
///
/// Throws `UnsaidError`: `bcrypt_cost_out_of_range`, `empty_string` / `too_long` (password),
/// and the codes of [`derive_keypair`].
#[allow(clippy::too_many_arguments)] // The wrap inputs plus derive_keypair's.
#[wasm_bindgen(js_name = deriveWrappedKeypair)]
pub fn derive_wrapped_keypair(
    password: String,
    bcrypt_cost: u32,
    bcrypt_salt: &str,
    realm: &str,
    username: &str,
    salt: &str,
    kdf: &str,
    kdf_ceiling: Option<String>,
) -> Result<KeyPair, WasmError> {
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(unsaid_core::Error::EmptyString.into());
    }
    if password.len() > unsaid_core::MAX_INPUT_LEN {
        return Err(unsaid_core::Error::TooLong.into());
    }
    let username = unsaid_core::normalize_username(username)?;
    let bcrypt_salt = Salt::from_base64(bcrypt_salt)?;
    let salt = Salt::from_base64(salt)?;
    let kdf = parse_kdf(kdf)?;
    let window = kdf_window(kdf_ceiling)?;
    // The window first: nothing (not even bcrypt) runs for out-of-window parameters.
    window.check(&kdf)?;
    let h = unsaid_core::bcrypt_digest(password.as_bytes(), bcrypt_cost, bcrypt_salt.as_bytes())?;
    let (sk, pk) =
        unsaid_core::derive_wrapped_keypair(&h, realm.as_bytes(), &username, &salt, &kdf, &window)?;
    Ok(KeyPair { sk, pk })
}

/// A Schnorr proof `(R, s)` (SPEC §8.2). Both values are public on the wire (SPEC §8.4).
#[wasm_bindgen]
pub struct Proof(unsaid_core::Proof);

#[wasm_bindgen]
impl Proof {
    /// `R` in base64url (`commitment`, SPEC §8.4).
    #[wasm_bindgen(getter)]
    pub fn commitment(&self) -> String {
        self.0.commitment().to_base64()
    }

    /// `s` in base64url (`response`, SPEC §8.4).
    #[wasm_bindgen(getter)]
    pub fn response(&self) -> String {
        self.0.response().to_base64()
    }
}

/// Proves knowledge of `x` for the SPEC §8.1 statement, with the hedged nonce of SPEC §8.2.
///
/// - `purpose`: `"login"`, `"change-password"` or `"upgrade"`. The last two need `new_record`,
///   the JSON `{"salt","kdf","public_key"}` of the record the proof authorizes (its KDF window
///   is the server's to check); `"login"` must not have one.
/// - `realm`, `username`: as for [`derive_keypair`].
/// - `mode`: the record's `mode` from `login/start` (`"schnorr-v1"` or
///   `"schnorr-bcrypt-wrap-v1"`).
/// - `client_binding`: the binding text (e.g. `"origin:https://example.com"`); absent means
///   `web-unbound` (SPEC §8.3, §13.3). Empty is refused.
/// - `challenge_id`, `nonce`: base64url, from `login/start`.
///
/// Throws `UnsaidError`: `invalid_argument` (purpose, new record, mode), `invalid_encoding`
/// (challenge id, nonce), `empty_string` / `too_long` (realm, binding), or a username code.
#[allow(clippy::too_many_arguments)] // One argument per transcript field (SPEC §8.1).
#[wasm_bindgen]
pub fn prove(
    key: &KeyPair,
    purpose: &str,
    new_record: Option<String>,
    realm: &str,
    username: &str,
    mode: &str,
    client_binding: Option<String>,
    challenge_id: &str,
    nonce: &str,
) -> Result<Proof, WasmError> {
    let purpose = parse_purpose(purpose, new_record)?;
    let username = unsaid_core::normalize_username(username)?;
    let mode = parse_mode(mode)?;
    let challenge_id = ChallengeId::from_base64(challenge_id)?;
    let nonce = Nonce::from_base64(nonce)?;
    let binding = client_binding.as_deref().map_or(WEB_UNBOUND, str::as_bytes);
    let ctx = ProofContext::new(
        purpose,
        realm.as_bytes(),
        &username,
        mode,
        binding,
        challenge_id,
        nonce,
    )?;
    Ok(Proof(unsaid_core::prove(&ctx, &key.sk, &key.pk)))
}
