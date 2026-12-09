//! Unsaid wasm-bindgen bindings: one build for the browser (`--target web`) and Node
//! (`--target nodejs`) (SPEC §15, D-007, D-042).
//!
//! - **Client** ([`client`]): [`normalize_password`], [`normalize_username`],
//!   [`normalize_email`], [`derive_keypair`], [`derive_wrapped_keypair`] (wrap mode, SPEC §9.6),
//!   [`prove`]. Secrets stay in WASM behind opaque handles
//!   ([`NormalizedPassword`], [`KeyPair`]); `free()` zeroizes them.
//! - **OPAQUE** ([`opaque`], SPEC §11, D-063): the client state machines over the same
//!   [`NormalizedPassword`] handle, and the server steps as `ServerContext` methods after
//!   `setOpaqueServerSetup`.
//! - **Server** ([`server`]): stateless helpers for a transport that keeps its own storage
//!   (the TypeScript server, S11): strict decoders (reset requests included, S15), the fake salt,
//!   the log references, the client-binding accept set, the challenge checks and the equal-work
//!   proof verification, all thin wrappers over `unsaid-server`.
//!
//! - **Attack lab only** (`insecure_demo`, feature `insecure-demo`, SPEC §14 panel 4, D-072): a
//!   build whose proofs reuse one fixed nonce, with `insecureDemoRecoverKey` (recovers `x` from
//!   two such logins) and `insecureDemoWarning`. Never in a release build (CLAUDE.md rule 7).
//!
//! Every export throws a JS `Error` named `UnsaidError` with a stable `code`, an HTTP `status`
//! for server-side errors, and a data-free `reason` for logs ([`WasmError`]).
//!
//! Randomness comes from `crypto.getRandomValues` through `getrandom`'s `js` feature, which
//! `unsaid-core` enables on `wasm32-unknown-unknown` (SPEC §4).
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

pub mod client;
mod error;
#[cfg(feature = "insecure-demo")]
pub mod insecure_demo;
pub mod opaque;
pub mod server;

pub use client::{
    KeyPair, NormalizedPassword, Proof, derive_keypair, derive_wrapped_keypair, normalize_email,
    normalize_password, normalize_username, prove,
};
pub use error::WasmError;
pub use opaque::{
    OPAQUE_LOGIN_PURPOSE, OpaqueLogin, OpaqueLoginFinish, OpaqueLoginStart, OpaqueLoginStarted,
    OpaqueRegisterStart, OpaqueRegistration, OpaqueResetStart, decode_opaque_login_finish_request,
    decode_opaque_login_start_request, decode_opaque_register_start_request,
    decode_opaque_reset_start_request, generate_opaque_server_setup, opaque_login_finish,
    opaque_login_start, opaque_register_finish, opaque_register_start,
};
pub use server::{
    LegacyLogin, LoginFinish, PasswordChange, ResetComplete, ServerContext, StoredChallenge,
    Upgrade, account_counter_ttl_secs, backoff_secs, decode_legacy_login_request,
    decode_login_finish_request, decode_login_start_request, decode_password_change_start_request,
    decode_reset_request, decode_user_record, decode_verify_request, lock_after_failures,
    pending_ttl_secs, reset_mail_window_secs, reset_mails_per_window, reset_ttl_secs,
    upgrade_token_ttl_secs, wrap_legacy_record,
};

#[cfg(test)]
mod tests {
    //! Native tests of the logic behind the exports. The JS boundary (thrown `UnsaidError`,
    //! handles) is tested under Node in `tests/node.rs` and `scripts/cross_check.mjs`.

    use super::*;

    const REALM: &str = "example.com";
    const ORIGIN: &str = "https://example.com";
    const KDF: &str = r#"{"alg":"argon2id","m_kib":19456,"t":2,"p":1}"#;
    const SALT: &str = "AQIDBAUGBwgJCgsMDQ4PEA";
    const CID: &str = "ICEiIyQlJicoKSorLC0uLw";
    const NONCE: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";
    const T0: f64 = 1_800_000_000.0;

    fn server_ctx(require_binding: bool) -> ServerContext {
        ServerContext::new(REALM, ORIGIN, require_binding, vec![0x42; 32], None, None).unwrap()
    }

    fn key(password: &str) -> KeyPair {
        let pw = normalize_password(password.to_owned()).unwrap();
        derive_keypair(&pw, REALM, "Alice", SALT, KDF, None).unwrap()
    }

    fn record(pk: &str, status: &str) -> String {
        format!(
            r#"{{"record_version":1,"mode":"schnorr-v1","username":"alice","user_id":"AAECAwQFBgcICQoLDA0ODw","salt":"{SALT}","kdf":{KDF},"public_key":"{pk}","email":"alice@example.com","status":"{status}","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#
        )
    }

    fn finish(proof: &Proof, binding: Option<&str>) -> LoginFinish {
        let binding = binding.map_or(String::new(), |b| format!(r#","client_binding":"{b}""#));
        let body = format!(
            r#"{{"challenge_id":"{CID}","username":"Alice","commitment":"{}","response":"{}"{binding}}}"#,
            proof.commitment(),
            proof.response()
        );
        decode_login_finish_request(body.as_bytes()).unwrap()
    }

    fn challenge(purpose: &str) -> StoredChallenge {
        StoredChallenge::new(CID, NONCE, "alice", purpose, T0 + 60.0).unwrap()
    }

    fn login_proof(k: &KeyPair, binding: Option<&str>) -> Proof {
        prove(
            k,
            "login",
            None,
            REALM,
            "alice",
            "schnorr-v1",
            binding.map(str::to_owned),
            CID,
            NONCE,
        )
        .unwrap()
    }

    fn auth_status(e: &WasmError) -> (Option<u16>, &'static str) {
        (e.status(), e.code())
    }

    /// One derivation shared by the login tests (Argon2id is slow in debug builds).
    fn alice() -> &'static KeyPair {
        static KEY: std::sync::OnceLock<KeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| key("correct horse battery staple"))
    }

    #[test]
    fn derive_matches_the_test_vector() {
        // test-vectors/v1.json "login-ascii": username "alice"; "Alice" normalizes to it.
        assert_eq!(
            alice().public_key(),
            "2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"
        );
    }

    #[test]
    fn login_round_trip_through_the_server_helpers() {
        let k = alice();
        let ctx = server_ctx(false);
        let f = finish(&login_proof(k, None), None);
        assert_eq!(f.username(), "alice");
        assert_eq!(f.challenge_id(), CID);
        let c = challenge("login");
        ctx.check_login_challenge(&f, &c, T0).unwrap();
        let rec = record(&k.public_key(), "active");
        assert_eq!(
            ctx.verify_login_proof(&f, &c, Some(rec), T0).unwrap(),
            "AAECAwQFBgcICQoLDA0ODw"
        );
    }

    #[test]
    fn every_authentication_failure_is_the_uniform_401() {
        let k = alice();
        let ctx = server_ctx(false);
        let good = record(&k.public_key(), "active");
        let proof = login_proof(k, None);

        // Unknown user, pending record, wrong key.
        let f = finish(&proof, None);
        let c = challenge("login");
        for rec in [
            None,
            Some(record(&k.public_key(), "pending_verification")),
            Some(record(&k.public_key(), "locked")),
            Some(record(
                "CoXyL66jFVOhJq5YkUtAB9b6KjXtR2DpmAjiFU_ZBEg",
                "active",
            )),
        ] {
            let e = ctx.verify_login_proof(&f, &c, rec, T0).unwrap_err();
            assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"), "{e:?}");
        }
        // Expired, wrong purpose, another user's challenge.
        let e = ctx.check_login_challenge(&f, &c, T0 + 60.0).unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .check_login_challenge(&f, &challenge("upgrade"), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let bob = StoredChallenge::new(CID, NONCE, "bob", "login", T0 + 60.0).unwrap();
        let e = ctx.check_login_challenge(&f, &bob, T0).unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .verify_login_proof(&f, &bob, Some(good.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // A challenge other than the one named in the request.
        let other =
            StoredChallenge::new("MDEyMzQ1Njc4OTo7PD0-Pw", NONCE, "alice", "login", T0 + 60.0)
                .unwrap();
        let e = ctx.check_login_challenge(&f, &other, T0).unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // Binding outside the accept set: a proof bound to another origin.
        let evil = login_proof(k, Some("origin:https://evil.example"));
        let f = finish(&evil, Some("origin:https://evil.example"));
        let e = ctx
            .verify_login_proof(&f, &c, Some(good.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // web-unbound refused when the deployment requires origin binding.
        let f = finish(&proof, None);
        let e = server_ctx(true)
            .verify_login_proof(&f, &c, Some(good.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // ... and an origin-bound proof is accepted there.
        let bound = login_proof(k, Some("origin:https://example.com"));
        let f = finish(&bound, Some("origin:https://example.com"));
        server_ctx(true)
            .verify_login_proof(&f, &c, Some(good), T0)
            .unwrap();
    }

    #[test]
    fn verify_login_attempt_yields_the_unlock_bit_only_for_a_correct_locked_proof() {
        // S33d (SPEC §10.2, D-093).
        let k = alice();
        let ctx = server_ctx(false);
        let c = challenge("login");
        let right = finish(&login_proof(k, None), None);
        let wrong = finish(
            &login_proof(&key("incorrect horse battery staple"), None),
            None,
        );
        let cases = [
            (&right, Some(record(&k.public_key(), "active")), true, false),
            (
                &wrong,
                Some(record(&k.public_key(), "active")),
                false,
                false,
            ),
            (&right, Some(record(&k.public_key(), "locked")), false, true),
            (
                &wrong,
                Some(record(&k.public_key(), "locked")),
                false,
                false,
            ),
            (
                &right,
                Some(record(&k.public_key(), "pending_verification")),
                false,
                false,
            ),
            (&right, None, false, false),
        ];
        for (f, rec, accepted, unlock) in cases {
            let a = ctx.verify_login_attempt(f, &c, rec.clone(), T0).unwrap();
            assert_eq!(a.unlock(), unlock, "{rec:?}");
            match a.user_id_or_throw() {
                Ok(id) => {
                    assert!(accepted);
                    assert_eq!(id, "AAECAwQFBgcICQoLDA0ODw");
                }
                Err(e) => {
                    assert!(!accepted);
                    // The same 401 and reason that `verifyLoginProof` throws.
                    let same = ctx.verify_login_proof(f, &c, rec, T0).unwrap_err();
                    assert_eq!(e, same);
                    assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
                }
            }
        }
        // Before the equation it throws like `verifyLoginProof`: a refused binding.
        let evil = finish(
            &login_proof(k, Some("origin:https://evil.example")),
            Some("origin:https://evil.example"),
        );
        let e = ctx
            .verify_login_attempt(&evil, &c, Some(record(&k.public_key(), "locked")), T0)
            .err()
            .unwrap();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
    }

    #[test]
    fn a_record_that_does_not_decode_or_belongs_to_another_user_is_a_500() {
        let k = alice();
        let ctx = server_ctx(false);
        let f = finish(&login_proof(k, None), None);
        let c = challenge("login");
        let broken = record(&k.public_key(), "active").replace("schnorr-v1", "schnorr-v9");
        let e = ctx
            .verify_login_proof(&f, &c, Some(broken), T0)
            .unwrap_err();
        assert_eq!(e.status(), Some(500));
        let bob = record(&k.public_key(), "active").replace(r#""alice""#, r#""bob""#);
        let e = ctx.verify_login_proof(&f, &c, Some(bob), T0).unwrap_err();
        assert_eq!(e.status(), Some(500));
    }

    #[test]
    fn login_start_params_answer_the_record_or_the_fake_template() {
        let ctx = server_ctx(false);
        let rec = record("2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY", "active");
        assert_eq!(
            ctx.login_start_params("alice", Some(rec.clone())).unwrap(),
            format!(r#"{{"salt":"{SALT}","kdf":{KDF},"mode":"schnorr-v1"}}"#)
        );
        // Unknown: the fake salt and the default KDF, in the same key order.
        let fake = ctx.fake_salt("mallory").unwrap();
        assert_eq!(
            ctx.login_start_params("Mallory", None).unwrap(),
            format!(r#"{{"salt":"{fake}","kdf":{KDF},"mode":"schnorr-v1"}}"#)
        );
        // A broken record or one stored under another name is a 500; a bad name is a 400.
        let e = ctx
            .login_start_params("alice", Some(rec.replace("schnorr-v1", "schnorr-v9")))
            .unwrap_err();
        assert_eq!(e.status(), Some(500));
        let e = ctx.login_start_params("bob", Some(rec)).unwrap_err();
        assert_eq!(e.status(), Some(500));
        let e = ctx.login_start_params("", None).unwrap_err();
        assert_eq!(e.status(), Some(400));
    }

    #[test]
    fn the_template_record_is_a_valid_record_that_never_authenticates() {
        let ctx = server_ctx(false);
        let u = unsaid_core::normalize_username("mallory").unwrap();
        let t = ctx.template_record(&u).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(decode_user_record(&json).unwrap(), json);
        assert_eq!(t.status, unsaid_server::Status::PendingVerification);
        let (_, exists) = ctx.load_record(&u, None).unwrap();
        assert!(!exists);
    }

    #[test]
    fn decoders_are_strict() {
        let bad_bodies: [&[u8]; 5] = [
            b"[]",
            br#"["a","alice","b","c"]"#,
            br#"{"challenge_id":"x","username":"alice","commitment":"a","response":"b","client_binding":null}"#,
            br#"{"challenge_id":"x","username":"alice","commitment":"a","response":"b","extra":1}"#,
            br#"{"challenge_id":"x","username":"","commitment":"a","response":"b"}"#,
        ];
        for body in bad_bodies {
            let e = decode_login_finish_request(body).err().unwrap();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        }
        // A malformed challenge id in a well-formed body is the uniform 401 (SPEC §8.5).
        let e = decode_login_finish_request(
            br#"{"challenge_id":"x","username":"alice","commitment":"a","response":"b"}"#,
        )
        .err()
        .unwrap();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));

        assert_eq!(
            decode_login_start_request(br#"{"username":"Alice"}"#).unwrap(),
            "alice"
        );
        for body in [&br#"{"username":"Alice","x":1}"#[..], b"\"alice\"", b"{}"] {
            let e = decode_login_start_request(body).unwrap_err();
            assert_eq!(e.status(), Some(400));
        }
    }

    #[test]
    fn register_request_is_validated_and_normalized() {
        let ctx = server_ctx(false);
        let body = format!(
            r#"{{"username":"Alice","email":" Alice@Example.COM ","salt":"{SALT}","kdf":{KDF},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#
        );
        let out = ctx.decode_register_request(body.as_bytes()).unwrap();
        assert_eq!(
            out,
            format!(
                r#"{{"username":"alice","email":"alice@example.com","salt":"{SALT}","kdf":{KDF},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#
            )
        );
        // A policy proof passes through, strictly decoded, for the router to verify (D-083).
        let with_proof = body.replace(r#""username""#, r#""policy_proof":"AAAA","username""#);
        let out = ctx.decode_register_request(with_proof.as_bytes()).unwrap();
        assert!(out.ends_with(r#","policy_proof":"AAAA"}"#), "{out}");
        for bad in [
            body.replace("Alice@", "Alice@@"),
            body.replace(r#""m_kib":19456"#, r#""m_kib":1024"#),
            body.replace("2LmlPKmG", "AAAAAAAA"),
            body.replace(r#""username":"Alice""#, r#""username":"""#),
            body.replace(r#""username""#, r#""policy_proof":"AAA=","username""#),
            body.replace(r#""username""#, r#""policy_proof":null,"username""#),
            body.replace(r#""username""#, r#""policy_proof":"","username""#),
        ] {
            let e = ctx.decode_register_request(bad.as_bytes()).unwrap_err();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"), "{bad}");
        }
    }

    #[test]
    fn user_records_are_strict_and_canonical() {
        let rec = record("2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY", "active");
        assert_eq!(decode_user_record(&rec).unwrap(), rec);
        let spaced = rec.replace(',', " ,\n ");
        assert_eq!(decode_user_record(&spaced).unwrap(), rec);
        for bad in [
            rec.replace(r#""record_version":1"#, r#""record_version":2"#),
            rec.replace(r#""alice""#, r#""Alice""#),
            rec.replace(r#""status":"active""#, r#""status":"active","extra":true"#),
            "[]".to_owned(),
        ] {
            let e = decode_user_record(&bad).unwrap_err();
            assert_eq!(e.status(), Some(500), "{bad}");
        }
    }

    #[test]
    fn fake_salt_is_stable_and_secret_dependent() {
        let a = server_ctx(false).fake_salt("Mallory").unwrap();
        assert_eq!(a, server_ctx(false).fake_salt("mallory").unwrap());
        let other = ServerContext::new(REALM, ORIGIN, false, vec![7; 32], None, None).unwrap();
        assert_ne!(a, other.fake_salt("mallory").unwrap());
        assert_ne!(a, server_ctx(false).fake_salt("mallorie").unwrap());
        assert_eq!(
            server_ctx(false).fake_salt("").unwrap_err().status(),
            Some(400)
        );
    }

    #[test]
    fn log_user_ref_is_stable_keyed_and_normalized() {
        let a = server_ctx(false).log_user_ref("Mallory").unwrap();
        assert_eq!(a.len(), 43);
        assert_eq!(a, server_ctx(false).log_user_ref("mallory").unwrap());
        let other = ServerContext::new(REALM, ORIGIN, false, vec![7; 32], None, None).unwrap();
        assert_ne!(a, other.log_user_ref("mallory").unwrap());
        assert_ne!(a, server_ctx(false).log_user_ref("mallorie").unwrap());
        assert_ne!(
            &a[..22],
            server_ctx(false).fake_salt("mallory").unwrap().as_str()
        );
        assert_eq!(
            server_ctx(false).log_user_ref("").unwrap_err().status(),
            Some(400)
        );
    }

    #[test]
    fn server_context_rejects_bad_configuration() {
        let bad = |r: Result<ServerContext, WasmError>| r.err().unwrap().code();
        assert_eq!(
            bad(ServerContext::new(
                REALM,
                ORIGIN,
                false,
                vec![0; 31],
                None,
                None
            )),
            "invalid_argument"
        );
        assert_eq!(
            bad(ServerContext::new(
                "",
                ORIGIN,
                false,
                vec![0; 32],
                None,
                None
            )),
            "invalid_config"
        );
        assert_eq!(
            bad(ServerContext::new(
                REALM,
                "https://Example.com/",
                false,
                vec![0; 32],
                None,
                None
            )),
            "invalid_config"
        );
        let low = r#"{"alg":"argon2id","m_kib":1024,"t":1,"p":1}"#;
        assert_eq!(
            bad(ServerContext::new(
                REALM,
                ORIGIN,
                false,
                vec![0; 32],
                Some(low.into()),
                None
            )),
            "invalid_kdf_window"
        );
        let ctx = ServerContext::new(REALM, ORIGIN, false, vec![0; 32], None, None).unwrap();
        assert_eq!(ctx.default_kdf().unwrap(), KDF);
    }

    #[test]
    fn client_argument_errors() {
        let k = alice();
        let p = |purpose: &str, new: Option<&str>, mode: &str, binding: Option<&str>| {
            prove(
                k,
                purpose,
                new.map(str::to_owned),
                REALM,
                "alice",
                mode,
                binding.map(str::to_owned),
                CID,
                NONCE,
            )
            .err()
            .unwrap()
            .code()
        };
        let new = format!(
            r#"{{"salt":"{SALT}","kdf":{KDF},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#
        );
        assert_eq!(
            p("login", Some(&new), "schnorr-v1", None),
            "invalid_argument"
        );
        assert_eq!(p("upgrade", None, "schnorr-v1", None), "invalid_argument");
        assert_eq!(p("reset", None, "schnorr-v1", None), "invalid_argument");
        assert_eq!(p("login", None, "schnorr-v2", None), "invalid_argument");
        assert_eq!(p("login", None, "schnorr-v1", Some("")), "empty_string");
        let arr = format!(r#"["{SALT}",{KDF},"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"]"#);
        assert_eq!(
            p("upgrade", Some(&arr), "schnorr-v1", None),
            "invalid_argument"
        );
        let dup = new.replacen('{', &format!(r#"{{"salt":"{SALT}","#), 1);
        assert_eq!(
            p("upgrade", Some(&dup), "schnorr-v1", None),
            "invalid_argument"
        );
        // A change-password proof works with a well-formed new record.
        prove(
            k,
            "change-password",
            Some(new),
            REALM,
            "alice",
            "schnorr-v1",
            None,
            CID,
            NONCE,
        )
        .unwrap();

        assert_eq!(
            normalize_password(String::new()).err().unwrap().code(),
            "empty_string"
        );
        assert_eq!(
            normalize_username("a\u{0007}").unwrap_err().code(),
            "disallowed_code_point"
        );
        let pw = normalize_password("pw".to_owned()).unwrap();
        let low = r#"{"alg":"argon2id","m_kib":1024,"t":1,"p":1}"#;
        let e = derive_keypair(&pw, REALM, "alice", SALT, low, None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "kdf_params_out_of_window");
        let e = derive_keypair(&pw, REALM, "alice", "AQID", KDF, None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "invalid_encoding");
        let e = derive_keypair(&pw, REALM, "alice", SALT, "[]", None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "invalid_argument");
    }

    fn change_body(proof: &Proof, new: &str) -> String {
        format!(
            r#"{{"challenge_id":"{CID}","commitment":"{}","response":"{}","new":{new}}}"#,
            proof.commitment(),
            proof.response()
        )
    }

    fn change_proof(k: &KeyPair, purpose: &str, new: Option<&str>) -> Proof {
        prove(
            k,
            purpose,
            new.map(str::to_owned),
            REALM,
            "alice",
            "schnorr-v1",
            None,
            CID,
            NONCE,
        )
        .unwrap()
    }

    /// The new record of the change tests (another key; any valid point will do).
    fn new_record_json() -> String {
        format!(
            r#"{{"salt":"AQEBAQEBAQEBAQEBAQEBAQ","kdf":{KDF},"public_key":"CoXyL66jFVOhJq5YkUtAB9b6KjXtR2DpmAjiFU_ZBEg"}}"#
        )
    }

    #[test]
    fn change_round_trip_through_the_server_helpers() {
        let k = alice();
        let ctx = server_ctx(false);
        let new = new_record_json();
        let body = change_body(&change_proof(k, "change-password", Some(&new)), &new);
        let change = ctx.decode_password_change_request(body.as_bytes()).unwrap();
        assert_eq!(change.challenge_id(), CID);
        assert_eq!(change.new_record().unwrap(), new);
        let c = challenge("change-password");
        ctx.check_change_challenge(&change, &c, "alice", T0)
            .unwrap();
        let rec = record(&k.public_key(), "active");
        assert_eq!(
            ctx.verify_change_proof(&change, &c, "alice", Some(rec), T0)
                .unwrap(),
            "AAECAwQFBgcICQoLDA0ODw"
        );
        decode_password_change_start_request(b"{}").unwrap();
        for bad in [&b"[]"[..], br#"{"username":"alice"}"#, b"null"] {
            let e = decode_password_change_start_request(bad).unwrap_err();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        }
    }

    #[test]
    fn change_rejects_login_proofs_other_records_and_crossed_challenges() {
        let k = alice();
        let ctx = server_ctx(false);
        let new = new_record_json();
        let good = record(&k.public_key(), "active");
        let c = challenge("change-password");
        // A login-purpose proof carried in a change body.
        let body = change_body(&login_proof(k, None), &new);
        let change = ctx.decode_password_change_request(body.as_bytes()).unwrap();
        let e = ctx
            .verify_change_proof(&change, &c, "alice", Some(good.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // A change proof for another new record.
        let other = new.replace("AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg");
        let body = change_body(&change_proof(k, "change-password", Some(&new)), &other);
        let change = ctx.decode_password_change_request(body.as_bytes()).unwrap();
        let e = ctx
            .verify_change_proof(&change, &c, "alice", Some(good.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // A login challenge, or another user's, for a change.
        let body = change_body(&change_proof(k, "change-password", Some(&new)), &new);
        let change = ctx.decode_password_change_request(body.as_bytes()).unwrap();
        let e = ctx
            .check_change_challenge(&change, &challenge("login"), "alice", T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .verify_change_proof(
                &change,
                &challenge("login"),
                "alice",
                Some(good.clone()),
                T0,
            )
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .check_change_challenge(&change, &c, "bob", T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        // Expired; locked record; a stored username that is not normalized is a broken value.
        let e = ctx
            .check_change_challenge(&change, &c, "alice", T0 + 60.0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .verify_change_proof(
                &change,
                &c,
                "alice",
                Some(record(&k.public_key(), "locked")),
                T0,
            )
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = ctx
            .check_change_challenge(&change, &c, "Alice", T0)
            .unwrap_err();
        assert_eq!(e.status(), None);
        // A change challenge is no good for login.
        let f = finish(&login_proof(k, None), None);
        let e = ctx.check_login_challenge(&f, &c, T0).unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
    }

    const KDF_V2: &str = r#"{"alg":"argon2id","m_kib":19456,"t":3,"p":1}"#;

    #[test]
    fn upgrade_round_trip_through_the_server_helpers() {
        let k = alice();
        let raised = ServerContext::new(
            REALM,
            ORIGIN,
            false,
            vec![0x42; 32],
            None,
            Some(KDF_V2.to_owned()),
        )
        .unwrap();
        let old = record(&k.public_key(), "active");
        // Offered for a kdf_v1 record under a raised default; never under the v1 default, nor
        // once the record has the new parameters (SPEC §9.5).
        assert_eq!(
            raised.upgrade_params(&old).unwrap().as_deref(),
            Some(r#"{"kdf":{"alg":"argon2id","m_kib":19456,"t":3,"p":1},"mode":"schnorr-v1"}"#)
        );
        assert_eq!(server_ctx(false).upgrade_params(&old).unwrap(), None);
        let current = old.replace(r#""t":2"#, r#""t":3"#);
        assert_eq!(raised.upgrade_params(&current).unwrap(), None);
        assert_eq!(raised.upgrade_params("{}").unwrap_err().status(), Some(500));

        let new = new_record_json().replace(KDF, KDF_V2);
        let body = change_body(&change_proof(k, "upgrade", Some(&new)), &new);
        let up = raised.decode_upgrade_request(body.as_bytes()).unwrap();
        assert_eq!(up.challenge_id().unwrap(), CID);
        assert_eq!(up.form(), "proof");
        assert_eq!(up.new_record().unwrap(), new);
        let c = challenge("upgrade");
        raised
            .check_upgrade_challenge(&up, &c, "alice", T0)
            .unwrap();
        assert_eq!(
            raised
                .verify_upgrade_proof(&up, &c, "alice", Some(old.clone()), T0)
                .unwrap(),
            "AAECAwQFBgcICQoLDA0ODw"
        );

        // A change-password proof, or a change challenge, is no good for an upgrade.
        let body = change_body(&change_proof(k, "change-password", Some(&new)), &new);
        let wrong = raised.decode_upgrade_request(body.as_bytes()).unwrap();
        let e = raised
            .verify_upgrade_proof(&wrong, &c, "alice", Some(old.clone()), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = raised
            .check_upgrade_challenge(&up, &challenge("change-password"), "alice", T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let e = raised
            .verify_upgrade_proof(&up, &challenge("login"), "alice", Some(old), T0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));

        // `new` below the default, or an `upgrade_token` (S17): 400 before the challenge id.
        let low = new_record_json();
        let body = change_body(&change_proof(k, "upgrade", Some(&low)), &low).replace(CID, "x");
        let e = raised
            .decode_upgrade_request(body.as_bytes())
            .err()
            .unwrap();
        assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        let body = change_body(&change_proof(k, "upgrade", Some(&new)), &new)
            .replace(r#""new":"#, r#""upgrade_token":"t","new":"#);
        let e = raised
            .decode_upgrade_request(body.as_bytes())
            .err()
            .unwrap();
        assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
    }

    /// "correctbatteryhorsestapler" at cost 4 (a published bcrypt vector).
    const LEGACY: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";

    fn legacy_record(status: &str) -> String {
        format!(
            r#"{{"record_version":1,"mode":"legacy-bcrypt","username":"alice","user_id":"AAECAwQFBgcICQoLDA0ODw","legacy_hash":"{LEGACY}","email":"alice@example.com","status":"{status}","record_rev":0,"created_at":"2027-01-15T08:00:00Z","updated_at":"2027-01-15T08:00:00Z"}}"#
        )
    }

    fn legacy_body(username: &str, password: &str) -> Vec<u8> {
        format!(r#"{{"username":"{username}","password":"{password}"}}"#).into_bytes()
    }

    #[test]
    fn legacy_login_through_the_server_helpers() {
        let mut ctx = server_ctx(false);
        ctx.set_legacy_dummy_cost(4).unwrap();
        for bad in [0, 3, 17, 31] {
            assert_eq!(
                server_ctx(false)
                    .set_legacy_dummy_cost(bad)
                    .unwrap_err()
                    .code(),
                "invalid_config"
            );
        }
        let rec = legacy_record("active");
        assert_eq!(decode_user_record(&rec).unwrap(), rec);

        // login/start: the legacy mode with the template's salt and kdf.
        let start = ctx.login_start_params("Alice", Some(rec.clone())).unwrap();
        let unknown = ctx.login_start_params("Alice", None).unwrap();
        assert_eq!(
            start,
            unknown.replace(r#""mode":"schnorr-v1""#, r#""mode":"legacy-bcrypt""#)
        );

        let ok = decode_legacy_login_request(legacy_body("Alice", "correctbatteryhorsestapler"))
            .unwrap();
        assert_eq!(ok.username(), "alice");
        assert_eq!(
            ctx.verify_legacy_login(&ok, Some(rec.clone())).unwrap(),
            "AAECAwQFBgcICQoLDA0ODw"
        );
        // Unknown user, wrong password, inactive record, a schnorr-v1 record: the uniform 401.
        let wrong = decode_legacy_login_request(legacy_body("alice", "wrong")).unwrap();
        let schnorr = record(&alice().public_key(), "active");
        for (login, stored) in [
            (&ok, None),
            (&wrong, Some(rec.clone())),
            (&ok, Some(legacy_record("locked"))),
            (&ok, Some(legacy_record("pending_verification"))),
            (&ok, Some(schnorr)),
        ] {
            let e = ctx.verify_legacy_login(login, stored).unwrap_err();
            assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        }
        // Another user's record, or a broken one: 500.
        let bob = rec.replace(r#""alice""#, r#""bob""#);
        assert_eq!(
            ctx.verify_legacy_login(&ok, Some(bob))
                .unwrap_err()
                .status(),
            Some(500)
        );
        let broken = rec.replace("$04$", "$03$");
        assert_eq!(decode_user_record(&broken).unwrap_err().status(), Some(500));

        // Strict body; a bad username is 400.
        for bad in [
            br#"{"username":"alice"}"#.to_vec(),
            br#"{"username":"alice","password":null}"#.to_vec(),
            br#"{"username":"alice","password":"x","x":1}"#.to_vec(),
            br#"["alice","x"]"#.to_vec(),
            legacy_body("", "x"),
        ] {
            let e = decode_legacy_login_request(bad).err().unwrap();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        }
    }

    #[test]
    fn upgrade_token_form_through_the_server_helpers() {
        let ctx = server_ctx(false);
        let new = new_record_json();
        let token = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";
        let body = format!(r#"{{"upgrade_token":"{token}","new":{new}}}"#);
        let up = ctx.decode_upgrade_request(body.as_bytes()).unwrap();
        assert_eq!(up.form(), "token");
        assert_eq!(up.new_record().unwrap(), new);
        // SHA-256 of the 32 token bytes, as stored by the transport.
        let expected = unsaid_server::VerificationToken::from_base64(token)
            .unwrap()
            .hash()
            .to_base64();
        assert_eq!(up.token_hash().unwrap(), expected);
        assert_eq!(up.challenge_id().unwrap_err().status(), Some(500));
        let c = challenge("upgrade");
        assert_eq!(
            ctx.check_upgrade_challenge(&up, &c, "alice", T0)
                .unwrap_err()
                .status(),
            Some(500)
        );
        // A malformed token is the uniform 401; an invalid `new` is 400 first.
        let e = ctx
            .decode_upgrade_request(body.replace(token, "short").as_bytes())
            .err()
            .unwrap();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        let low = body
            .replace(r#""m_kib":19456"#, r#""m_kib":1024"#)
            .replace(token, "short");
        let e = ctx.decode_upgrade_request(low.as_bytes()).err().unwrap();
        assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        // 15 min, long enough for a second factor (R3 I3, D-058).
        assert_eq!(upgrade_token_ttl_secs(), 900.0);
    }

    #[test]
    fn change_body_validates_new_first() {
        let ctx = server_ctx(false);
        let new = new_record_json();
        let proof = change_proof(alice(), "change-password", Some(&new));
        let good = change_body(&proof, &new);
        // `new` out of window or malformed: 400, even with a malformed challenge id.
        for bad in [
            good.replace(r#""m_kib":19456"#, r#""m_kib":1024"#),
            good.replace("CoXyL66jFVOhJq5YkUtAB9b6KjXtR2DpmAjiFU_ZBEg", "AAAA"),
            good.replace(r#"BEg"}}"#, r#"BEg","policy_proof":"x"}}"#),
            good.replace(r#""m_kib":19456"#, r#""m_kib":1024"#)
                .replace(CID, "x"),
        ] {
            assert_ne!(bad, good);
            let e = ctx
                .decode_password_change_request(bad.as_bytes())
                .err()
                .unwrap();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"), "{bad}");
        }
        // A good `new` with a malformed challenge id: the uniform 401.
        let e = ctx
            .decode_password_change_request(good.replace(CID, "x").as_bytes())
            .err()
            .unwrap();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
    }

    #[test]
    fn backoff_and_lock_constants_follow_d041() {
        assert_eq!(backoff_secs(4), 0.0);
        assert_eq!(backoff_secs(5), 1.0);
        assert_eq!(backoff_secs(6), 2.0);
        assert_eq!(backoff_secs(15), 900.0);
        assert_eq!(backoff_secs(u32::MAX), 900.0);
        assert_eq!(lock_after_failures(), 50);
        assert_eq!(account_counter_ttl_secs(), 2_592_000.0); // 30 days, D-048
    }

    #[test]
    fn times_from_js_are_strict() {
        for t in [-1.0, 0.5, f64::NAN, f64::INFINITY, 1e13] {
            assert!(
                StoredChallenge::new(CID, NONCE, "alice", "login", t).is_err(),
                "{t}"
            );
        }
        // A stored challenge's username must already be normalized.
        assert!(StoredChallenge::new(CID, NONCE, "Alice", "login", T0).is_err());
    }
    #[test]
    fn verify_requests_decode_to_the_token_hash() {
        let token = unsaid_server::VerificationToken::from_bytes([7u8; 32]);
        let b64 = token.to_base64().to_string();
        let body = format!(r#"{{"token":"{b64}"}}"#);
        // SHA-256 of the bytes (checked against `sha2` directly in unsaid-server's verify.rs).
        let expected = token.hash().to_base64();
        assert_eq!(decode_verify_request(body.as_bytes()).unwrap(), expected);
        // A malformed body is 400; a malformed token in a good body is the uniform 401.
        for (bad, status) in [
            (r#"{"token":1}"#.to_owned(), 400),
            (r#"{"token":"a","x":1}"#.to_owned(), 400),
            ("{".to_owned(), 400),
            (r#"{"token":"short"}"#.to_owned(), 401),
            (format!(r#"{{"token":"{b64}="}}"#), 401),
        ] {
            let e = decode_verify_request(bad.as_bytes()).unwrap_err();
            assert_eq!(e.status(), Some(status), "{bad}");
            let code = if status == 400 {
                "invalid_request"
            } else {
                "invalid_credentials"
            };
            assert_eq!(e.code(), code);
            assert!(!e.reason().contains(&b64));
        }
        assert_eq!(pending_ttl_secs(), 86_400.0);
    }

    #[test]
    fn reset_requests_decode_strictly() {
        assert_eq!(
            decode_reset_request(br#"{"email":" Alice@Example.COM "}"#).unwrap(),
            "alice@example.com"
        );
        for bad in [
            &br#"{"email":"nope"}"#[..],
            br#"{"email":1}"#,
            br#"{"email":"a@b","x":1}"#,
            b"{}",
        ] {
            let e = decode_reset_request(bad).unwrap_err();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"));
        }
        assert_eq!(reset_ttl_secs(), 900.0);
        assert_eq!(reset_mails_per_window(), 3);
        assert_eq!(reset_mail_window_secs(), 3600.0);

        let ctx = server_ctx(false);
        let token = unsaid_server::VerificationToken::from_bytes([9u8; 32]);
        let b64 = token.to_base64().to_string();
        let new = new_record_json();
        let body = format!(r#"{{"token":"{b64}","new":{new}}}"#);
        let r = ctx.decode_reset_complete_request(body.as_bytes()).unwrap();
        assert_eq!(r.token_hash(), token.hash().to_base64());
        assert_eq!(r.new_record().unwrap(), new);
        // `new` first: out of window or malformed is 400, even with a bad token.
        for bad in [
            body.replace(r#""m_kib":19456"#, r#""m_kib":1024"#),
            body.replace(r#""m_kib":19456"#, r#""m_kib":1024"#)
                .replace(&b64, "x"),
            body.replace("CoXyL66j", "AAAAAAAA"),
            body.replace(r#""token""#, r#""username":"alice","token""#),
        ] {
            let e = ctx
                .decode_reset_complete_request(bad.as_bytes())
                .err()
                .unwrap();
            assert_eq!(auth_status(&e), (Some(400), "invalid_request"), "{bad}");
        }
        // A bad token with a good `new` is the uniform 401; its reason never quotes it.
        for bad_token in ["x", &format!("{b64}="), &b64[..42]] {
            let e = ctx
                .decode_reset_complete_request(body.replace(&b64, bad_token).as_bytes())
                .err()
                .unwrap();
            assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
            assert!(!e.reason().contains(&b64));
        }
    }

    #[test]
    fn log_email_ref_is_keyed_and_normalized() {
        let a = server_ctx(false)
            .log_email_ref("Alice@Example.com")
            .unwrap();
        assert_eq!(a.len(), 43);
        assert_eq!(
            a,
            server_ctx(false)
                .log_email_ref("alice@example.com")
                .unwrap()
        );
        assert_ne!(
            a,
            server_ctx(false).log_email_ref("bob@example.com").unwrap()
        );
        let other = ServerContext::new(REALM, ORIGIN, false, vec![7; 32], None, None).unwrap();
        assert_ne!(a, other.log_email_ref("alice@example.com").unwrap());
        assert_eq!(
            server_ctx(false)
                .log_email_ref("nope")
                .unwrap_err()
                .status(),
            Some(400)
        );
    }

    #[test]
    fn wrap_then_login_through_the_helpers() {
        // The tool's step (SPEC §9.6 instant wrapping): the hash is gone, the record is wrapped.
        let wrapped = wrap_legacy_record(&legacy_record("active"), REALM, None, T0).unwrap();
        assert!(!wrapped.contains("legacy_hash") && !wrapped.contains("Muh7DAHskb6QbtCvdxcie"));
        assert_eq!(decode_user_record(&wrapped).unwrap(), wrapped);
        let r: serde_json::Value = serde_json::from_str(&wrapped).unwrap();
        assert_eq!(r["mode"], "schnorr-bcrypt-wrap-v1");
        assert_eq!(r["record_rev"], 1);
        assert_eq!(r["bcrypt"]["cost"], 4);
        assert_eq!(r["bcrypt"]["variant"], "2b");
        assert_eq!(r["bcrypt"]["wrapped_at"], "2027-01-15T08:00:00Z");
        // Only legacy records; a strict record decode first.
        let e = wrap_legacy_record(&wrapped, REALM, None, T0).unwrap_err();
        assert_eq!(e.code(), "invalid_argument");
        assert_eq!(
            wrap_legacy_record("{}", REALM, None, T0)
                .unwrap_err()
                .code(),
            "internal_error"
        );
        let low = r#"{"alg":"argon2id","m_kib":19456,"t":1,"p":1}"#;
        let e =
            wrap_legacy_record(&legacy_record("active"), REALM, Some(low.into()), T0).unwrap_err();
        assert_eq!(e.code(), "kdf_params_out_of_window");

        // login/start: the record's salt, kdf and mode, plus bcrypt {cost, salt}.
        let mut ctx = server_ctx(false);
        let start: serde_json::Value = serde_json::from_str(
            &ctx.login_start_params("alice", Some(wrapped.clone()))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(start["mode"], "schnorr-bcrypt-wrap-v1");
        assert_eq!(start["salt"], r["salt"]);
        assert_eq!(
            start["bcrypt"],
            serde_json::json!({"cost": 4, "salt": r["bcrypt"]["salt"]})
        );

        // The client: bcrypt of the password as typed, then the record's salt and kdf.
        let wrap_key = |password: &str| {
            derive_wrapped_keypair(
                password.to_owned(),
                4,
                start["bcrypt"]["salt"].as_str().unwrap(),
                REALM,
                "Alice",
                start["salt"].as_str().unwrap(),
                &start["kdf"].to_string(),
                None,
            )
        };
        let k = wrap_key("correctbatteryhorsestapler").unwrap();
        assert_eq!(k.public_key(), r["public_key"].as_str().unwrap());
        let proof = |k: &KeyPair, mode: &str| {
            prove(k, "login", None, REALM, "alice", mode, None, CID, NONCE).unwrap()
        };
        let c = challenge("login");
        let ok = finish(&proof(&k, "schnorr-bcrypt-wrap-v1"), None);
        assert_eq!(
            ctx.verify_login_proof(&ok, &c, Some(wrapped.clone()), T0)
                .unwrap(),
            "AAECAwQFBgcICQoLDA0ODw"
        );
        // Always offered the upgrade to schnorr-v1.
        assert!(
            ctx.upgrade_params(&wrapped)
                .unwrap()
                .unwrap()
                .contains("schnorr-v1")
        );
        // The schnorr-v1 transcript, or a wrong password, is the uniform 401.
        for bad in [
            finish(&proof(&k, "schnorr-v1"), None),
            finish(
                &proof(
                    &wrap_key("correctbatteryhorsestaple").unwrap(),
                    "schnorr-bcrypt-wrap-v1",
                ),
                None,
            ),
        ] {
            let e = ctx
                .verify_login_proof(&bad, &c, Some(wrapped.clone()), T0)
                .unwrap_err();
            assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        }
        // Past the upgrade period even the right proof fails (SPEC §9.6).
        ctx.set_wrap_max_age_secs(100.0).unwrap();
        assert!(
            ctx.verify_login_proof(&ok, &c, Some(wrapped.clone()), T0 + 99.0)
                .is_ok()
        );
        let e = ctx
            .verify_login_proof(&ok, &c, Some(wrapped), T0 + 100.0)
            .unwrap_err();
        assert_eq!(auth_status(&e), (Some(401), "invalid_credentials"));
        assert_eq!(
            ctx.set_wrap_max_age_secs(0.0).unwrap_err().code(),
            "invalid_config"
        );
        assert_eq!(
            ctx.set_wrap_max_age_secs(1.5).unwrap_err().code(),
            "invalid_argument"
        );

        // Client-side input checks: cost window, empty password, out-of-window kdf.
        let salt = start["bcrypt"]["salt"].as_str().unwrap();
        let e = derive_wrapped_keypair("pw".into(), 17, salt, REALM, "alice", SALT, KDF, None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "bcrypt_cost_out_of_range");
        let e = derive_wrapped_keypair(String::new(), 4, salt, REALM, "alice", SALT, KDF, None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "empty_string");
        let e = derive_wrapped_keypair("pw".into(), 4, salt, REALM, "alice", SALT, low, None)
            .err()
            .unwrap();
        assert_eq!(e.code(), "kdf_params_out_of_window");
    }

    #[test]
    fn normalize_email_matches_the_server_rule() {
        assert_eq!(
            normalize_email("  Alice@Example.COM ").unwrap(),
            "alice@example.com"
        );
        for bad in ["", "alice", "a@b@c", "a b@c", "@x"] {
            let e = normalize_email(bad).unwrap_err();
            assert_eq!(e.code(), "invalid_email", "{bad:?}");
            assert_eq!(e.status(), None);
        }
    }
}
