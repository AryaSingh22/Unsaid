//! S09 "Done when": `wasm-pack test --node crates/unsaid-wasm`.
//!
//! Runs inside Node through wasm-bindgen-test, so it covers what the native unit tests cannot:
//! randomness from `crypto.getRandomValues` (the hedged nonce), Argon2id in WASM, and the
//! thrown `UnsaidError` objects. Byte checks use `test-vectors/v1.json` (SPEC §16).
#![cfg(all(target_arch = "wasm32", target_os = "unknown"))]

use js_sys::Reflect;
use serde_json::Value;
use unsaid_wasm::{
    KeyPair, ServerContext, StoredChallenge, WasmError, decode_login_finish_request,
    derive_keypair, normalize_password, normalize_username, prove,
};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

const VECTORS: &str = include_str!("../../../test-vectors/v1.json");
const ORIGIN: &str = "https://example.com";
const USER_ID: &str = "AAECAwQFBgcICQoLDA0ODw";
const NOW: f64 = 1_800_000_000.0;

fn vector(name: &str) -> Value {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    all["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap()
        .clone()
}

fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v[field].as_str().unwrap()
}

fn derive(v: &Value) -> KeyPair {
    let pw = normalize_password(s(v, "password").to_owned()).unwrap();
    let kp = derive_keypair(
        &pw,
        s(v, "realm"),
        s(v, "username"),
        s(v, "salt"),
        &v["kdf"].to_string(),
        None,
    )
    .unwrap();
    // Dropping the handle zeroizes the normalized bytes (JS would call `free()`).
    drop(pw);
    kp
}

fn active_record(v: &Value) -> String {
    format!(
        r#"{{"record_version":1,"mode":"schnorr-v1","username":"{}","user_id":"{USER_ID}","salt":"{}","kdf":{},"public_key":"{}","email":"user@example.com","status":"active","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#,
        s(v, "username_norm"),
        s(v, "salt"),
        v["kdf"],
        s(v, "public_key"),
    )
}

/// Runs a `login/finish` through the server helpers in the D-040 (6) order.
fn server_login(
    ctx: &ServerContext,
    v: &Value,
    commitment: &str,
    response: &str,
    record: Option<String>,
) -> Result<String, WasmError> {
    let body = serde_json::json!({
        "challenge_id": s(v, "challenge_id"),
        "username": s(v, "username"),
        "commitment": commitment,
        "response": response,
    });
    let finish = decode_login_finish_request(body.to_string().as_bytes())?;
    let challenge = StoredChallenge::new(
        &finish.challenge_id(),
        s(v, "nonce"),
        &finish.username(),
        "login",
        NOW + 60.0,
    )?;
    ctx.check_login_challenge(&finish, &challenge, NOW)?;
    ctx.verify_login_proof(&finish, &challenge, record, NOW)
}

fn js_error(e: WasmError) -> JsValue {
    JsValue::from(e)
}

fn prop(err: &JsValue, key: &str) -> JsValue {
    Reflect::get(err, &JsValue::from_str(key)).unwrap()
}

#[wasm_bindgen_test]
fn login_vector_round_trip_in_wasm() {
    let v = vector("login-ascii");
    assert_eq!(
        normalize_username(s(&v, "username")).unwrap(),
        s(&v, "username_norm")
    );
    let kp = derive(&v);
    // Same bytes as the vectors (Argon2id + wide reduction inside WASM).
    assert_eq!(kp.public_key(), s(&v, "public_key"));

    let proof = prove(
        &kp,
        "login",
        None,
        s(&v, "realm"),
        s(&v, "username"),
        s(&v, "mode"),
        Some(s(&v, "client_binding").to_owned()),
        s(&v, "challenge_id"),
        s(&v, "nonce"),
    )
    .unwrap();
    // The hedged nonce draws from crypto.getRandomValues: a fresh proof differs from the vector.
    assert_ne!(proof.commitment(), s(&v, "commitment"));

    let ctx =
        ServerContext::new(s(&v, "realm"), ORIGIN, false, vec![0x42; 32], None, None).unwrap();
    let rec = active_record(&v);
    assert_eq!(
        server_login(
            &ctx,
            &v,
            &proof.commitment(),
            &proof.response(),
            Some(rec.clone())
        )
        .unwrap(),
        USER_ID
    );
    // The vector's own deterministic proof verifies too.
    assert_eq!(
        server_login(&ctx, &v, s(&v, "commitment"), s(&v, "response"), Some(rec)).unwrap(),
        USER_ID
    );
    // Unknown user: the same proof fails against the dummy key.
    let e = server_login(&ctx, &v, &proof.commitment(), &proof.response(), None).unwrap_err();
    assert_eq!((e.status(), e.code()), (Some(401), "invalid_credentials"));
}

#[wasm_bindgen_test]
fn errors_cross_the_boundary_as_unsaid_error() {
    let e = js_error(normalize_password(String::new()).err().unwrap());
    let err: &js_sys::Error = e.dyn_ref().unwrap();
    assert_eq!(String::from(err.name()), "UnsaidError");
    assert_eq!(String::from(err.message()), "empty_string");
    assert_eq!(prop(&e, "code").as_string().unwrap(), "empty_string");
    assert!(prop(&e, "status").is_undefined());
    assert!(prop(&e, "reason").as_string().is_some());

    // Server-side: the status and the SPEC §8.5 code; the reason is for logs only.
    let e = js_error(decode_login_finish_request(b"[]").err().unwrap());
    assert_eq!(prop(&e, "code").as_string().unwrap(), "invalid_request");
    assert_eq!(prop(&e, "status").as_f64().unwrap(), 400.0);

    let body = br#"{"challenge_id":"x","username":"alice","commitment":"a","response":"b"}"#;
    let e = js_error(decode_login_finish_request(body).err().unwrap());
    let err: &js_sys::Error = e.dyn_ref().unwrap();
    assert_eq!(String::from(err.message()), "invalid_credentials");
    assert_eq!(prop(&e, "status").as_f64().unwrap(), 401.0);
    // The reason names the fault but carries no input.
    let reason = prop(&e, "reason").as_string().unwrap();
    assert!(reason.contains("malformed challenge id"), "{reason}");
}

#[wasm_bindgen_test]
fn fresh_proofs_differ_and_all_verify() {
    // Two proofs for the same statement use different nonces (randomness reaches WASM).
    let v = vector("login-unicode-nfc-and-space-mapping");
    let kp = derive(&v);
    assert_eq!(kp.public_key(), s(&v, "public_key"));
    let mk = || {
        prove(
            &kp,
            "login",
            None,
            s(&v, "realm"),
            s(&v, "username"),
            "schnorr-v1",
            None,
            s(&v, "challenge_id"),
            s(&v, "nonce"),
        )
        .unwrap()
    };
    let (a, b) = (mk(), mk());
    assert_ne!(a.commitment(), b.commitment());
    let ctx = ServerContext::new(s(&v, "realm"), ORIGIN, false, vec![1; 32], None, None).unwrap();
    for p in [a, b] {
        server_login(
            &ctx,
            &v,
            &p.commitment(),
            &p.response(),
            Some(active_record(&v)),
        )
        .unwrap();
    }
}

/// OPAQUE register + login under Node (SPEC §11, S20a): `crypto.getRandomValues` for the OPRF
/// blinds and ephemeral keys, the `kdf_v1` KSF in WASM, and the thrown error of a wrong password.
#[wasm_bindgen_test]
fn opaque_register_and_login_under_node() {
    use unsaid_wasm::{
        decode_opaque_login_finish_request, decode_opaque_login_start_request,
        decode_opaque_register_start_request, generate_opaque_server_setup, opaque_login_finish,
        opaque_login_start, opaque_register_finish, opaque_register_start,
    };
    const REALM: &str = "example.com";
    let mut ctx = ServerContext::new(REALM, ORIGIN, false, vec![0x42; 32], None, None).unwrap();
    ctx.set_opaque_server_setup(generate_opaque_server_setup())
        .unwrap();
    let pw = normalize_password("correct horse battery staple".to_owned()).unwrap();

    let reg = opaque_register_start(&pw).unwrap();
    let body = serde_json::json!({"username": "Alice", "request": reg.message()}).to_string();
    let start = decode_opaque_register_start_request(body.as_bytes()).unwrap();
    let response = ctx.opaque_register_start(&start, None).unwrap();
    let upload = opaque_register_finish(reg, &pw, REALM, "Alice", &response).unwrap();
    let body =
        serde_json::json!({"username": "Alice", "email": "alice@example.com", "upload": upload})
            .to_string();
    let out: Value = serde_json::from_str(
        &ctx.decode_opaque_register_finish_request(body.as_bytes())
            .unwrap(),
    )
    .unwrap();
    let record = format!(
        r#"{{"record_version":1,"mode":"opaque-v1","username":"alice","user_id":"{USER_ID}","opaque_record":"{}","email":"alice@example.com","status":"active","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#,
        s(&out, "opaque_record")
    );

    let login = |password: &str| -> Result<String, WasmError> {
        let p = normalize_password(password.to_owned()).unwrap();
        let client = opaque_login_start(&p).unwrap();
        let body =
            serde_json::json!({"username": "alice", "request": client.message()}).to_string();
        let req = decode_opaque_login_start_request(body.as_bytes()).unwrap();
        let started = ctx.opaque_login_start(&req, Some(record.clone())).unwrap();
        let fin = opaque_login_finish(client, &p, REALM, "alice", &started.response())?;
        // The state is sealed to the challenge id WASM made (R4 I1, D-067).
        let cid = started.challenge_id();
        let body =
            serde_json::json!({"challenge_id": cid, "username": "alice", "finalization": fin})
                .to_string();
        let finish = decode_opaque_login_finish_request(body.as_bytes()).unwrap();
        ctx.verify_opaque_login(
            &finish,
            &cid,
            "alice",
            "opaque-login",
            NOW + 60.0,
            &started.state(),
            Some(0.0),
            Some(record.clone()),
            NOW,
        )
    };
    assert_eq!(login("correct horse battery staple").unwrap(), USER_ID);

    // A wrong password fails on the client, as a thrown `UnsaidError` with no status.
    let err: JsValue = login("incorrect horse battery staple").unwrap_err().into();
    let err: js_sys::Error = err.dyn_into().unwrap();
    assert_eq!(String::from(err.name()), "UnsaidError");
    assert_eq!(
        Reflect::get(&err, &JsValue::from_str("code"))
            .unwrap()
            .as_string()
            .as_deref(),
        Some("invalid_credentials")
    );
    assert!(
        Reflect::get(&err, &JsValue::from_str("status"))
            .unwrap()
            .is_undefined()
    );
}

#[wasm_bindgen_test]
fn policy_prover_bytes_are_the_opaque_string_output() {
    // U+00A0 (no-break space) maps to U+0020; "é" stays one NFC code point (2 bytes).
    let pw = normalize_password("pässwörd\u{a0}é".to_owned()).unwrap();
    let bytes = pw.policy_prover_bytes().to_vec();
    assert_eq!(bytes, "pässwörd é".as_bytes());
    // A fresh copy each time: overwriting one does not touch the handle.
    let first = pw.policy_prover_bytes();
    first.fill(0, 0, first.length());
    assert_eq!(pw.policy_prover_bytes().to_vec(), "pässwörd é".as_bytes());
    drop(pw);
}
