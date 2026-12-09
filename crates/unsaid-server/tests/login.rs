//! S07 "Done when": register, login/start and login/finish against the in-memory stores
//! (SPEC §8.3, §8.4, §10.1–10.3, §10.7, §13.3).

mod common;

use std::sync::Mutex;

use common::*;
use unsaid_core::{
    ChallengeId, KdfParams, Nonce, NormalizedUsername, Timestamp, kdf_v1, normalize_username,
};
use unsaid_server::{
    Admission, Attempt, AuthFault, BackendError, Challenge, ChallengePurpose, ChallengeStore,
    IpEndpoint, IpKey, LoginFinishRequest, LoginStartRequest, NormalizedEmail, RateLimiter,
    RecordMode, RegisterRequest, RequestFault, ServerError, Status, UserStore, decode_request,
};

fn auth_fault(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

/// SPEC §10.1: every 401 has the same status and body, whatever the fault.
fn assert_uniform_401(e: &ServerError) {
    assert_eq!(e.status(), 401, "{e:?}");
    assert_eq!(
        serde_json::to_string(&e.body().unwrap()).unwrap(),
        r#"{"error":"invalid_credentials"}"#
    );
    assert_eq!(e.retry_after_secs(), None);
}

// ---- Done when: real login works ----

#[test]
fn real_login_works() {
    let server = server();
    let reg = server.register(IP, &ALICE.register_request()).unwrap();
    let user_id = reg.created.unwrap();
    assert_eq!(
        serde_json::to_string(&reg.response()).unwrap(),
        r#"{"status":"check_email"}"#
    );
    server
        .users()
        .set_status(&ALICE.username, Status::Active)
        .unwrap();

    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    assert_eq!(start.salt, ALICE.salt);
    assert_eq!(start.kdf, ALICE.kdf);
    assert_eq!(start.mode, RecordMode::SchnorrV1);
    assert_eq!(start.expires_at.unix_seconds(), T0 + 60);

    let ok = server
        .login_finish(&ALICE.finish_request(&start, None))
        .unwrap();
    assert_eq!(ok.user_id, user_id);
    assert_eq!(
        serde_json::to_string(&ok.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
}

#[test]
fn real_login_through_json_bodies() {
    let server = server();
    register_active(&server, &ALICE);
    let start_body = serde_json::to_vec(&ALICE.start_request()).unwrap();
    let start = server
        .login_start(
            IP,
            &decode_request::<LoginStartRequest>(&start_body).unwrap(),
        )
        .unwrap();
    // The client decodes the response strictly and proves over it.
    let wire = serde_json::to_string(&start).unwrap();
    let start = serde_json::from_str(&wire).unwrap();
    let finish_body = serde_json::to_vec(&ALICE.finish_request(&start, None)).unwrap();
    let finish = decode_request::<LoginFinishRequest>(&finish_body).unwrap();
    assert!(server.login_finish(&finish).is_ok());
}

#[test]
fn wrong_password_fails() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let e = server
        .login_finish(&ALICE_WRONG_PASSWORD.finish_request(&start, None))
        .unwrap_err();
    assert_uniform_401(&e);
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

// ---- Done when: replayed finish fails ----

#[test]
fn replayed_finish_fails() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let req = ALICE.finish_request(&start, None);
    assert!(server.login_finish(&req).is_ok());
    let e = server.login_finish(&req).unwrap_err();
    assert_uniform_401(&e);
    assert_eq!(auth_fault(e), AuthFault::UnknownChallenge);
}

#[test]
fn a_failed_finish_also_consumes_the_challenge() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    assert!(
        server
            .login_finish(&ALICE_WRONG_PASSWORD.finish_request(&start, None))
            .is_err()
    );
    let e = server
        .login_finish(&ALICE.finish_request(&start, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownChallenge);
}

// ---- Done when: expired challenge fails ----

#[test]
fn expired_challenge_fails() {
    let server = server();
    register_active(&server, &ALICE);

    // Still valid one second before expiry.
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    server.clock().advance(59);
    assert!(
        server
            .login_finish(&ALICE.finish_request(&start, None))
            .is_ok()
    );

    // Expired at exactly `expires_at` (TTL 60 s, SPEC §8.4) and later.
    for wait in [60, 3_600] {
        let start = server.login_start(IP, &ALICE.start_request()).unwrap();
        server.clock().advance(wait);
        let e = server
            .login_finish(&ALICE.finish_request(&start, None))
            .unwrap_err();
        assert_uniform_401(&e);
        assert_eq!(auth_fault(e), AuthFault::ExpiredChallenge);
    }
}

// ---- Done when: challenge for user A used for user B fails ----

#[test]
fn challenge_for_a_used_for_b_fails() {
    let server = server();
    register_active(&server, &ALICE);
    register_active(&server, &BOB);

    // Bob proves correctly for his own account, but over Alice's challenge.
    let alice_start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let mut bob_view = alice_start.clone();
    bob_view.salt = BOB.salt;
    let e = server
        .login_finish(&BOB.finish_request(&bob_view, None))
        .unwrap_err();
    assert_uniform_401(&e);
    assert_eq!(auth_fault(e), AuthFault::UsernameMismatch);

    // Alice's valid proof, resubmitted under Bob's username.
    let alice_start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let mut req = ALICE.finish_request(&alice_start, None);
    req.username = BOB.typed_username.to_owned();
    let e = server.login_finish(&req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UsernameMismatch);
}

#[test]
fn challenge_for_another_purpose_fails() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    // A change-password challenge for the same user (S14 will issue these).
    let id = ChallengeId::from_bytes([0xCC; 16]);
    server
        .challenges()
        .put(Challenge {
            id,
            nonce: start.nonce,
            username: ALICE.username.clone(),
            purpose: ChallengePurpose::ChangePassword,
            expires_at: start.expires_at,
        })
        .unwrap();
    let mut other = start.clone();
    other.challenge_id = id;
    let e = server
        .login_finish(&ALICE.finish_request(&other, None))
        .unwrap_err();
    assert_uniform_401(&e);
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
}

// ---- Done when: unknown-user start has the same shape and a stable salt ----

#[test]
fn unknown_user_start_has_same_shape_and_stable_salt() {
    let server = server();
    register_active(&server, &ALICE);
    let real = server.login_start(IP, &ALICE.start_request()).unwrap();
    let start = |u: &str| {
        server
            .login_start(
                IP,
                &LoginStartRequest {
                    username: u.to_owned(),
                },
            )
            .unwrap()
    };
    let fake = start("mallory");

    // Same JSON shape: the same keys, the same value types and lengths.
    let shape = |v: &serde_json::Value| -> Vec<(String, String)> {
        v.as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let kind = match v {
                    serde_json::Value::String(s) => format!("string/{}", s.len()),
                    serde_json::Value::Object(o) => {
                        format!("object/{:?}", o.keys().collect::<Vec<_>>())
                    }
                    other => format!("{other:?}"),
                };
                (k.clone(), kind)
            })
            .collect()
    };
    let real_json = serde_json::to_value(&real).unwrap();
    let fake_json = serde_json::to_value(&fake).unwrap();
    assert_eq!(shape(&real_json), shape(&fake_json));
    // `Value` sorts keys; the wire text keeps the struct order, the same for both.
    let key_order = |text: String| {
        ["challenge_id", "nonce", "salt", "kdf", "mode", "expires_at"]
            .map(|k| text.find(&format!("\"{k}\":")).unwrap())
    };
    let real_order = key_order(serde_json::to_string(&real).unwrap());
    assert!(real_order.is_sorted(), "{real_order:?}");
    assert_eq!(
        real_order.map(|_| ()),
        key_order(serde_json::to_string(&fake).unwrap()).map(|_| ())
    );
    assert!(key_order(serde_json::to_string(&fake).unwrap()).is_sorted());
    assert_eq!(real_json.as_object().unwrap().len(), 6);

    // The fake template: current default kdf, schnorr-v1, a real stored challenge.
    assert_eq!(fake.kdf, kdf_v1());
    assert_eq!(fake.mode, RecordMode::SchnorrV1);
    assert_eq!(fake.expires_at, real.expires_at);
    assert_ne!(fake.challenge_id, real.challenge_id);
    assert_eq!(server.challenges().len().unwrap(), 2);

    // Stable per normalized username; different across usernames.
    assert_eq!(start("mallory").salt, fake.salt);
    assert_eq!(start("MALLORY").salt, fake.salt);
    server.clock().advance(86_400);
    assert_eq!(start("mallory").salt, fake.salt);
    assert_ne!(start("mallet").salt, fake.salt);
    // A fresh challenge every time.
    assert_ne!(start("mallory").nonce, fake.nonce);
}

#[test]
fn unknown_user_finish_always_fails() {
    let server = server();
    let start = server
        .login_start(
            IP,
            &LoginStartRequest {
                username: "mallory".into(),
            },
        )
        .unwrap();
    let e = server
        .login_finish(&unknown_finish_request("mallory", &start))
        .unwrap_err();
    assert_uniform_401(&e);
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

#[test]
fn unknown_user_with_another_users_key_fails() {
    // Alice's correct proof under a username that has no record: the dummy key is used.
    let server = server();
    register_active(&server, &ALICE);
    let start = server
        .login_start(
            IP,
            &LoginStartRequest {
                username: "carol".into(),
            },
        )
        .unwrap();
    let mut req = ALICE.finish_request(&start, None);
    req.username = "carol".into();
    let e = server.login_finish(&req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

// ---- pending and locked records (SPEC §10.2 OQ-16) ----

#[test]
fn pending_and_locked_records_never_log_in() {
    let server = server();
    server.register(IP, &ALICE.register_request()).unwrap();
    for status in [Status::PendingVerification, Status::Locked] {
        server.users().set_status(&ALICE.username, status).unwrap();
        let start = server.login_start(IP, &ALICE.start_request()).unwrap();
        // start answers exactly as for an active account.
        assert_eq!(start.salt, ALICE.salt);
        assert_eq!(start.kdf, ALICE.kdf);
        let e = server
            .login_finish(&ALICE.finish_request(&start, None))
            .unwrap_err();
        assert_uniform_401(&e);
        assert_eq!(auth_fault(e), AuthFault::ProofRejected, "{status:?}");
    }
}

// ---- client binding (SPEC §13.3; SPEC §16 "valid proof bound to another origin") ----

#[test]
fn client_binding_accept_set() {
    const OURS: &str = "origin:https://example.com";
    const OTHER: &str = "origin:https://evil.example";
    for require in [false, true] {
        let server = server_with(config().with_require_origin_binding(require), NoRateLimit);
        register_active(&server, &ALICE);
        let login = |binding: Option<&str>| {
            let start = server.login_start(IP, &ALICE.start_request()).unwrap();
            server.login_finish(&ALICE.finish_request(&start, binding))
        };
        assert!(login(Some(OURS)).is_ok(), "require = {require}");
        // A valid proof bound to another origin is rejected, whatever the flag says.
        let e = login(Some(OTHER)).unwrap_err();
        assert_uniform_401(&e);
        assert_eq!(auth_fault(e), AuthFault::ClientBindingRejected);
        for unbound in [None, Some("web-unbound")] {
            let r = login(unbound);
            if require {
                assert_eq!(auth_fault(r.unwrap_err()), AuthFault::ClientBindingRejected);
            } else {
                assert!(r.is_ok());
            }
        }
    }
}

#[test]
fn binding_is_bound_by_the_transcript() {
    // A proof made unbound cannot be relabelled as origin-bound: the transcript differs.
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let mut req = ALICE.finish_request(&start, None);
    req.client_binding = Some("origin:https://example.com".into());
    let e = server.login_finish(&req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

// ---- 400 vs 401 (SPEC §8.5) ----

#[test]
fn bad_proof_fields_are_the_uniform_401() {
    let server = server();
    register_active(&server, &ALICE);
    let identity = "A".repeat(43);
    // ℓ (the group order) encoded little-endian: a non-canonical scalar.
    let l_bytes: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let non_canonical_s = unsaid_core::encoding::encode(&l_bytes);
    type Edit = Box<dyn Fn(&mut LoginFinishRequest)>;
    let cases: Vec<(Edit, AuthFault)> = vec![
        (
            Box::new(|r| r.challenge_id = "not base64!".into()),
            AuthFault::MalformedChallengeId,
        ),
        (
            Box::new(|r| r.challenge_id = "AAAA".into()),
            AuthFault::MalformedChallengeId,
        ),
        (
            Box::new(|r| r.challenge_id = ChallengeId::from_bytes([7; 16]).to_base64()),
            AuthFault::UnknownChallenge,
        ),
        (
            Box::new(move |r| r.commitment = identity.clone()),
            AuthFault::MalformedCommitment,
        ),
        (
            Box::new(|r| r.commitment = "x".into()),
            AuthFault::MalformedCommitment,
        ),
        (
            Box::new(move |r| r.response = non_canonical_s.clone()),
            AuthFault::MalformedResponse,
        ),
        (
            Box::new(|r| r.response = String::new()),
            AuthFault::MalformedResponse,
        ),
        (
            Box::new(|r| r.client_binding = Some(String::new())),
            AuthFault::ClientBindingRejected,
        ),
    ];
    for (edit, fault) in cases {
        let start = server.login_start(IP, &ALICE.start_request()).unwrap();
        let mut req = ALICE.finish_request(&start, None);
        edit(&mut req);
        let e = server.login_finish(&req).unwrap_err();
        assert_uniform_401(&e);
        assert_eq!(auth_fault(e), fault);
    }
}

#[test]
fn bad_username_is_400_and_does_not_consume_the_challenge() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    let mut req = ALICE.finish_request(&start, None);
    req.username = "bad name".into();
    let e = server.login_finish(&req).unwrap_err();
    assert_eq!(e.status(), 400);
    assert!(matches!(
        e,
        ServerError::InvalidRequest(RequestFault::Username(_))
    ));
    // The challenge is still there.
    assert!(
        server
            .login_finish(&ALICE.finish_request(&start, None))
            .is_ok()
    );

    let e = server
        .login_start(
            IP,
            &LoginStartRequest {
                username: String::new(),
            },
        )
        .unwrap_err();
    assert_eq!(e.status(), 400);
    assert_eq!(
        serde_json::to_string(&e.body().unwrap()).unwrap(),
        r#"{"error":"invalid_request"}"#
    );
}

// ---- register (SPEC §8.4, §10.3) ----

#[test]
fn register_free_and_taken_look_the_same() {
    let server = server();
    let first = server.register(IP, &ALICE.register_request()).unwrap();
    // Same username (different case), different key and email.
    let mut again = BOB.register_request();
    again.username = "ALICE".into();
    let second = server.register(IP, &again).unwrap();
    assert!(first.created.is_some());
    assert_eq!(second.created, None);
    assert_eq!(first.response(), second.response());
    // The original record is untouched.
    let stored = server
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(stored.public_key, Some(ALICE.pk));
    assert_eq!(stored.email.as_str(), "alice@example.com");
    assert_eq!(stored.status, Status::PendingVerification);
    assert_eq!(stored.username.as_str(), "alice");
    assert_eq!(stored.record_rev, 0);
    assert_eq!(stored.created_at, Timestamp::from_unix_seconds(T0).unwrap());
}

#[test]
fn register_rejects_invalid_requests() {
    let server = server();
    let mut low_kdf = ALICE.register_request();
    low_kdf.kdf = KdfParams { t: 1, ..kdf_v1() };
    let mut bad_email = ALICE.register_request();
    bad_email.email = "not-an-email".into();
    let mut bad_user = ALICE.register_request();
    bad_user.username = "has space".into();
    for (req, fault) in [
        (low_kdf, RequestFault::KdfOutOfWindow),
        (bad_email, RequestFault::Email),
    ] {
        assert_eq!(
            server.register(IP, &req).unwrap_err(),
            ServerError::InvalidRequest(fault)
        );
    }
    assert!(matches!(
        server.register(IP, &bad_user).unwrap_err(),
        ServerError::InvalidRequest(RequestFault::Username(_))
    ));

    // Body-level rejections: identity key, malformed policy_proof, wrong shapes.
    let good = serde_json::to_value(ALICE.register_request()).unwrap();
    let with = |k: &str, v: serde_json::Value| {
        let mut b = good.clone();
        b.as_object_mut().unwrap().insert(k.into(), v);
        serde_json::to_vec(&b).unwrap()
    };
    // A well-formed policy_proof is accepted (strict base64url, bounded; D-083) and round-trips.
    let max = unsaid_core::encoding::encode(&vec![7u8; unsaid_server::MAX_POLICY_PROOF_LEN]);
    for proof in ["AAAA".to_owned(), max] {
        let req =
            decode_request::<RegisterRequest>(&with("policy_proof", proof.clone().into())).unwrap();
        assert_eq!(
            req.policy_proof.as_ref().map(|p| p.as_str()),
            Some(proof.as_str())
        );
        let back = serde_json::to_value(&req).unwrap();
        assert_eq!(back["policy_proof"], serde_json::Value::from(proof));
    }
    let too_long =
        unsaid_core::encoding::encode(&vec![7u8; unsaid_server::MAX_POLICY_PROOF_LEN + 1]);
    for body in [
        with("public_key", "A".repeat(43).into()),
        with("policy_proof", "".into()),
        with("policy_proof", "AAAA=".into()),
        with("policy_proof", "AA+A".into()),
        with("policy_proof", "AAB".into()),
        with("policy_proof", too_long.into()),
        with("policy_proof", serde_json::Value::Null),
        with("policy_proof", 1.into()),
        with("salt", "AAAA".into()),
        with(
            "kdf",
            serde_json::json!({"alg": "argon2id", "m_kib": 19456, "t": 2}),
        ),
        b"[]".to_vec(),
    ] {
        let e = decode_request::<RegisterRequest>(&body).unwrap_err();
        assert_eq!(e.status(), 400);
    }
    assert!(server.challenges().is_empty().unwrap());
}

// ---- rate limiter hook (the S08 thresholds are in tests/rate_limit.rs) ----

/// Records calls; refuses everything after `allow` attempts.
struct Recording {
    allow: usize,
    attempts: Mutex<Vec<NormalizedUsername>>,
    successes: Mutex<Vec<NormalizedUsername>>,
}

impl RateLimiter for Recording {
    fn begin_attempt(
        &self,
        username: &NormalizedUsername,
        _now: Timestamp,
    ) -> Result<Attempt, BackendError> {
        let mut a = self.attempts.lock().unwrap();
        a.push(username.clone());
        Ok(if a.len() > self.allow {
            Attempt::Limited {
                retry_after_secs: 7,
            }
        } else {
            Attempt::Verify {
                lock_if_rejected: false,
            }
        })
    }

    fn record_success(&self, username: &NormalizedUsername) -> Result<(), BackendError> {
        self.successes.lock().unwrap().push(username.clone());
        Ok(())
    }

    fn record_registration(&self, _: &NormalizedUsername, _: bool) -> Result<(), BackendError> {
        Ok(())
    }

    fn take_registration_mail(
        &self,
        _: &NormalizedEmail,
        _: Timestamp,
    ) -> Result<bool, BackendError> {
        Ok(true)
    }

    fn take_ip_token(
        &self,
        _: IpEndpoint,
        _: IpKey,
        _: Timestamp,
    ) -> Result<Admission, BackendError> {
        Ok(Admission::Proceed)
    }
}

#[test]
fn rate_limiter_counts_before_verifying_and_limits_unknown_users_too() {
    let server = server_with(
        config(),
        Recording {
            allow: 2,
            attempts: Mutex::default(),
            successes: Mutex::default(),
        },
    );
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    assert!(
        server
            .login_finish(&ALICE.finish_request(&start, None))
            .is_ok()
    );
    let start = server
        .login_start(
            IP,
            &LoginStartRequest {
                username: "mallory".into(),
            },
        )
        .unwrap();
    assert!(
        server
            .login_finish(&unknown_finish_request("mallory", &start))
            .is_err()
    );
    // Third attempt: limited, for a known and an unknown user alike, without verifying.
    for client_start in [
        ALICE.start_request(),
        LoginStartRequest {
            username: "mallory".into(),
        },
    ] {
        let start = server.login_start(IP, &client_start).unwrap();
        let req = if client_start.username == "mallory" {
            unknown_finish_request("mallory", &start)
        } else {
            ALICE.finish_request(&start, None)
        };
        let e = server.login_finish(&req).unwrap_err();
        assert_eq!(e.status(), 429);
        assert_eq!(e.retry_after_secs(), Some(7));
        assert_eq!(
            serde_json::to_string(&e.body().unwrap()).unwrap(),
            r#"{"error":"rate_limited"}"#
        );
    }
    let limiter = server.limiter();
    assert_eq!(limiter.attempts.lock().unwrap().len(), 4);
    assert_eq!(
        *limiter.successes.lock().unwrap(),
        std::slice::from_ref(&ALICE.username)
    );
    // Keyed by normalized username.
    assert_eq!(
        limiter.attempts.lock().unwrap()[0],
        normalize_username("alice").unwrap()
    );
}

#[test]
fn nonce_and_id_are_fresh() {
    let server = server();
    let mut ids = std::collections::HashSet::new();
    let mut nonces = std::collections::HashSet::<Nonce>::new();
    for _ in 0..100 {
        let s = server.login_start(IP, &ALICE.start_request()).unwrap();
        assert!(ids.insert(s.challenge_id));
        assert!(nonces.insert(s.nonce));
    }
}
