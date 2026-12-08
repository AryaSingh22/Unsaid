//! The lazy bcrypt migration on the reference model (SPEC §9.6, D-024, D-054, S17): an imported
//! `legacy-bcrypt` account logs in once through `legacy/login`, upgrades with the token, and from
//! then on logs in only with a proof; no bcrypt hash remains.
//!
//! The session requirement of `upgrade` belongs to the transport: [`Server::upgrade_with_token`]
//! takes the session's user. The deployed flow is tested end to end in
//! `packages/server/test/legacy.test.ts`.

mod common;

use std::sync::LazyLock;

use common::{
    ALICE, Client, IP, NoRateLimit, T0, TestServer, config, register_active, server_with,
};
use unsaid_core::{KdfParams, Timestamp, kdf_v1, normalize_username};
use unsaid_server::{
    AuthFault, InMemoryRateLimiter, LegacyHash, LegacyLoginRequest, LegacyLoginSuccess,
    NewRecordPayload, PasswordChangeStartRequest, RateLimiter, RecordMode, RequestFault,
    ServerError, Status, UPGRADE_TOKEN_TTL_SECS, UpgradeBody, UpgradeTokenRequest, UserId,
    UserRecord, UserStore, decode_request,
};
use unsaid_server::{NormalizedEmail, ServerSecret};

/// Published bcrypt vectors (cost 4), used as the imported hashes.
const CAROL_PASSWORD: &str = "correctbatteryhorsestapler";
const CAROL_HASH: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const DAVE_PASSWORD: &str = "password";
const DAVE_HASH: &str = "$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96";

/// Carol's password derived as a `schnorr-v1` key (fresh salt, kdf_v1): her upgraded record.
static CAROL: LazyLock<Client> =
    LazyLock::new(|| common::client("Carol", "carol@example.com", CAROL_PASSWORD, 7));
static DAVE: LazyLock<Client> =
    LazyLock::new(|| common::client("dave", "dave@example.com", DAVE_PASSWORD, 8));

/// A server whose dummy bcrypt has the imported hashes' cost (SPEC §9.6 step 2: "same cost").
fn legacy_server<L: RateLimiter>(limiter: L) -> TestServer<L> {
    server_with(config().with_legacy_dummy_cost(4).unwrap(), limiter)
}

fn legacy_record(c: &Client, hash: &str, id: u8) -> UserRecord {
    let t = Timestamp::from_unix_seconds(T0 - 86_400).unwrap();
    UserRecord {
        record_version: UserRecord::VERSION,
        mode: RecordMode::LegacyBcrypt,
        username: c.username.clone(),
        user_id: UserId::from_bytes([id; 16]),
        salt: None,
        kdf: None,
        public_key: None,
        legacy_hash: Some(LegacyHash::parse(hash).unwrap()),
        bcrypt: None,
        opaque_record: None,
        email: NormalizedEmail::parse(c.email).unwrap(),
        status: Status::Active,
        record_rev: 0,
        created_at: t,
        updated_at: t,
    }
}

/// Imports Carol (id 7) and Dave (id 8) as `legacy-bcrypt` accounts.
fn import<L: RateLimiter>(s: &TestServer<L>) {
    assert!(
        s.users()
            .import_legacy(legacy_record(&CAROL, CAROL_HASH, 7))
            .unwrap()
    );
    assert!(
        s.users()
            .import_legacy(legacy_record(&DAVE, DAVE_HASH, 8))
            .unwrap()
    );
}

fn record<L: RateLimiter>(s: &TestServer<L>, c: &Client) -> UserRecord {
    s.users().find_by_username(&c.username).unwrap().unwrap()
}

fn legacy_req(typed: &str, password: &str) -> LegacyLoginRequest {
    LegacyLoginRequest {
        username: typed.to_owned(),
        password: password.to_owned(),
    }
}

fn token_req(ok: &LegacyLoginSuccess, new: NewRecordPayload) -> UpgradeTokenRequest {
    UpgradeTokenRequest {
        upgrade_token: ok.upgrade.upgrade_token.to_base64().to_string(),
        new,
    }
}

fn auth_fault(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

#[test]
fn a_legacy_user_logs_in_once_via_the_legacy_path_then_only_via_unsaid() {
    let s = legacy_server(NoRateLimit);
    import(&s);

    // Step 1: login/start reveals the mode; salt and kdf are the unknown-user template's.
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    assert_eq!(st.mode, RecordMode::LegacyBcrypt);
    let unknown = s
        .login_start(
            IP,
            &unsaid_server::LoginStartRequest {
                username: "nobody".into(),
            },
        )
        .unwrap();
    assert_eq!(st.kdf, unknown.kdf);
    assert_eq!(st.kdf, kdf_v1());
    let secret = ServerSecret::from_bytes([0x42; 32]);
    assert_eq!(st.salt, secret.fake_salt(&CAROL.username).unwrap());

    // A proof cannot log a legacy record in: it has no key.
    let e = s
        .login_finish(&CAROL.finish_request(&st, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // Step 2–3: the password travels once; a session-worthy success with a token offer.
    let ok = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap();
    assert_eq!(ok.user_id, UserId::from_bytes([7; 16]));
    assert_eq!(ok.upgrade.kdf, kdf_v1());
    assert_eq!(ok.upgrade.mode, RecordMode::SchnorrV1);
    assert_eq!(
        ok.upgrade.expires_at.unix_seconds(),
        T0 + UPGRADE_TOKEN_TTL_SECS
    );
    let body = serde_json::to_value(ok.response()).unwrap();
    let up = body["upgrade"].as_object().unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(
        up.keys().collect::<Vec<_>>(),
        ["expires_at", "kdf", "mode", "upgrade_token"],
        "exactly the SPEC §9.6 offer"
    );
    assert_eq!(up["upgrade_token"].as_str().unwrap().len(), 43);
    assert_eq!(up["mode"], "schnorr-v1");
    assert!(!format!("{ok:?}").contains(up["upgrade_token"].as_str().unwrap()));
    // Still legacy until the upgrade.
    assert_eq!(record(&s, &CAROL).mode, RecordMode::LegacyBcrypt);

    // Step 4: the token upgrades the record and deletes the bcrypt hash in one step.
    let before = record(&s, &CAROL);
    let up = s
        .upgrade_with_token(&CAROL.username, &token_req(&ok, CAROL.new_payload()))
        .unwrap();
    assert_eq!(up.user_id, ok.user_id);
    let after = record(&s, &CAROL);
    assert_eq!(after.mode, RecordMode::SchnorrV1);
    assert_eq!(after.legacy_hash, None, "no bcrypt hash remains");
    assert_eq!(
        (after.salt, after.kdf, after.public_key),
        (Some(CAROL.salt), Some(kdf_v1()), Some(CAROL.pk))
    );
    assert_eq!(after.record_rev, before.record_rev + 1);
    assert_eq!(after.record_version, UserRecord::VERSION);
    let json = serde_json::to_string(&after).unwrap();
    assert!(
        !json.contains("legacy_hash") && !json.contains("$2b$"),
        "{json}"
    );

    // From now on only Unsaid: the legacy path refuses the (correct) password …
    let e = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::LegacyRejected);
    // … the token is spent …
    let e = s
        .upgrade_with_token(&CAROL.username, &token_req(&ok, CAROL.new_payload()))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownUpgradeToken);
    // … and a proof logs in, with no further upgrade offer.
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    assert_eq!((st.mode, st.salt), (RecordMode::SchnorrV1, CAROL.salt));
    let done = s.login_finish(&CAROL.finish_request(&st, None)).unwrap();
    assert_eq!(done.user_id, ok.user_id);
    assert_eq!(done.upgrade, None);
}

#[test]
fn the_upgrade_token_is_bound_single_use_and_short_lived() {
    let s = legacy_server(NoRateLimit);
    import(&s);
    let carol = s
        .legacy_login(IP, &legacy_req("carol", CAROL_PASSWORD))
        .unwrap();

    // Malformed: the uniform 401.
    let mut bad = token_req(&carol, CAROL.new_payload());
    bad.upgrade_token = "not a token".into();
    let e = s.upgrade_with_token(&CAROL.username, &bad).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::MalformedUpgradeToken);

    // `new` is checked first: below the default (or outside the window) is 400 and leaves the
    // token usable.
    let mut low = CAROL.new_payload();
    low.kdf = KdfParams { t: 1, ..kdf_v1() };
    let e = s
        .upgrade_with_token(&CAROL.username, &token_req(&carol, low))
        .unwrap_err();
    assert!(matches!(
        e,
        ServerError::InvalidRequest(RequestFault::KdfOutOfWindow)
    ));

    // Bound to its user: Dave's session cannot spend Carol's token, even with his own record.
    let e = s
        .upgrade_with_token(&DAVE.username, &token_req(&carol, DAVE.new_payload()))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownUpgradeToken);
    assert_eq!(record(&s, &DAVE).mode, RecordMode::LegacyBcrypt);

    // A later legacy login replaces the token: the first one is dead.
    let again = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap();
    let e = s
        .upgrade_with_token(&CAROL.username, &token_req(&carol, CAROL.new_payload()))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownUpgradeToken);

    // Expired at exactly `UPGRADE_TOKEN_TTL_SECS` (15 minutes).
    s.clock().advance(UPGRADE_TOKEN_TTL_SECS);
    let e = s
        .upgrade_with_token(&CAROL.username, &token_req(&again, CAROL.new_payload()))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownUpgradeToken);
    let r = record(&s, &CAROL);
    assert_eq!(r.mode, RecordMode::LegacyBcrypt);
    assert!(r.legacy_hash.is_some(), "a failed upgrade changes nothing");

    // The next legacy login offers a fresh token that works.
    let fresh = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap();
    s.upgrade_with_token(&CAROL.username, &token_req(&fresh, CAROL.new_payload()))
        .unwrap();
    assert_eq!(record(&s, &CAROL).legacy_hash, None);
}

#[test]
fn everyone_but_an_active_legacy_user_with_the_right_password_gets_the_uniform_401() {
    let s = legacy_server(NoRateLimit);
    import(&s);
    register_active(&s, &ALICE);
    let rejected =
        |typed: &str, pw: &str| auth_fault(s.legacy_login(IP, &legacy_req(typed, pw)).unwrap_err());

    assert_eq!(rejected("Carol", "wrong"), AuthFault::LegacyRejected);
    assert_eq!(rejected("Carol", ""), AuthFault::LegacyRejected);
    // Dave's password on Carol's account.
    assert_eq!(rejected("Carol", DAVE_PASSWORD), AuthFault::LegacyRejected);
    assert_eq!(
        rejected("nobody", CAROL_PASSWORD),
        AuthFault::LegacyRejected
    );
    // A schnorr-v1 account never logs in with a password, whatever it is.
    assert_eq!(
        rejected("Alice", "correct horse battery staple"),
        AuthFault::LegacyRejected
    );
    // Locked or pending legacy records fail even with the right password.
    s.users()
        .set_status(&DAVE.username, Status::Locked)
        .unwrap();
    assert_eq!(rejected("dave", DAVE_PASSWORD), AuthFault::LegacyRejected);
    s.users()
        .set_status(&DAVE.username, Status::PendingVerification)
        .unwrap();
    assert_eq!(rejected("dave", DAVE_PASSWORD), AuthFault::LegacyRejected);
    s.users()
        .set_status(&DAVE.username, Status::Active)
        .unwrap();
    s.legacy_login(IP, &legacy_req("DAVE", DAVE_PASSWORD))
        .unwrap();

    // A username that fails normalization is 400, before anything else.
    let e = s.legacy_login(IP, &legacy_req("", "x")).unwrap_err();
    assert!(matches!(
        e,
        ServerError::InvalidRequest(RequestFault::Username(_))
    ));
}

#[test]
fn legacy_login_is_rate_limited_and_counted_like_login_finish() {
    let s = legacy_server(InMemoryRateLimiter::default());
    import(&s);

    // Per account (SPEC §10.4): 5 failures, then backoff; the attempt refused is not counted.
    for _ in 0..5 {
        let e = s
            .legacy_login(IP, &legacy_req("Carol", "wrong"))
            .unwrap_err();
        assert_eq!(auth_fault(e), AuthFault::LegacyRejected);
    }
    let e = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap_err();
    assert!(matches!(
        e,
        ServerError::RateLimited {
            retry_after_secs: 1
        }
    ));
    // A success after the wait clears the counter.
    s.clock().advance(1);
    s.legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap();
    s.legacy_login(IP, &legacy_req("Carol", "wrong"))
        .unwrap_err();

    // The 50th consecutive counted failure locks the record; then the right password fails.
    for _ in 0..49 {
        s.clock().advance(900);
        s.legacy_login(IP, &legacy_req("dave", "wrong"))
            .unwrap_err();
    }
    assert_eq!(record(&s, &DAVE).status, Status::Active);
    s.clock().advance(900);
    s.legacy_login(IP, &legacy_req("dave", "wrong"))
        .unwrap_err();
    assert_eq!(record(&s, &DAVE).status, Status::Locked);
    s.clock().advance(900);
    let e = s
        .legacy_login(IP, &legacy_req("dave", DAVE_PASSWORD))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::LegacyRejected);
}

#[test]
fn legacy_login_has_its_own_per_ip_bucket() {
    let s = legacy_server(InMemoryRateLimiter::default());
    import(&s);
    // The default bucket: 30 per minute. Unknown names, so no account counter interferes.
    for i in 0..30 {
        let e = s
            .legacy_login(IP, &legacy_req(&format!("nobody{i}"), "x"))
            .unwrap_err();
        assert_eq!(auth_fault(e), AuthFault::LegacyRejected);
    }
    let e = s.legacy_login(IP, &legacy_req("nobody", "x")).unwrap_err();
    assert!(matches!(e, ServerError::RateLimited { .. }));
    // login/start has a bucket of its own.
    s.login_start(IP, &CAROL.start_request()).unwrap();
}

#[test]
fn a_legacy_session_user_cannot_change_the_password_by_proof() {
    let s = legacy_server(NoRateLimit);
    import(&s);
    let st = s
        .password_change_start(&CAROL.username, &PasswordChangeStartRequest {})
        .unwrap();
    assert_eq!(st.mode, RecordMode::LegacyBcrypt);
    let e = s
        .password_change(&CAROL.username, &CAROL.change_request(&st, &DAVE))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

#[test]
fn a_reset_drops_the_legacy_hash_and_the_upgrade_token() {
    let s = legacy_server(NoRateLimit);
    import(&s);
    let ok = s
        .legacy_login(IP, &legacy_req("Carol", CAROL_PASSWORD))
        .unwrap();
    let r = record(&s, &CAROL);
    assert!(
        s.users()
            .reset_credentials(
                &r.user_id,
                r.record_rev,
                &unsaid_core::NewRecord {
                    salt: CAROL.salt,
                    kdf: CAROL.kdf,
                    public_key: CAROL.pk,
                },
                Timestamp::from_unix_seconds(T0).unwrap()
            )
            .unwrap()
    );
    let after = record(&s, &CAROL);
    assert_eq!(
        (after.mode, after.legacy_hash),
        (RecordMode::SchnorrV1, None)
    );
    let e = s
        .upgrade_with_token(&CAROL.username, &token_req(&ok, CAROL.new_payload()))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownUpgradeToken);
}

#[test]
fn upgrade_bodies_are_exactly_one_form() {
    let new = serde_json::to_string(&CAROL.new_payload()).unwrap();
    let token = "A".repeat(43);
    let proof = format!(
        r#""challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","commitment":"c","response":"r","new":{new}"#
    );
    let decode = |body: String| decode_request::<UpgradeBody>(body.as_bytes());

    match decode(format!(r#"{{"upgrade_token":"{token}","new":{new}}}"#)).unwrap() {
        UpgradeBody::Token(t) => assert_eq!(t.upgrade_token, token),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        decode(format!("{{{proof}}}")).unwrap(),
        UpgradeBody::Proof(_)
    ));
    assert!(matches!(
        decode(format!(r#"{{{proof},"client_binding":"web-unbound"}}"#)).unwrap(),
        UpgradeBody::Proof(_)
    ));
    for bad in [
        // Both, neither, incomplete, binding with a token, nulls, duplicates, extras, arrays.
        format!(r#"{{{proof},"upgrade_token":"{token}"}}"#),
        format!(r#"{{"new":{new}}}"#),
        format!(r#"{{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","commitment":"c","new":{new}}}"#),
        format!(r#"{{"upgrade_token":"{token}","client_binding":"web-unbound","new":{new}}}"#),
        format!(r#"{{"upgrade_token":null,"new":{new}}}"#),
        format!(r#"{{"upgrade_token":"{token}","upgrade_token":"{token}","new":{new}}}"#),
        format!(r#"{{"upgrade_token":"{token}","new":{new},"x":1}}"#),
        format!(r#"{{"upgrade_token":"{token}"}}"#),
        format!(r#"["{token}",{new}]"#),
    ] {
        assert!(decode(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn passwords_and_tokens_never_reach_debug_output() {
    let req = legacy_req("Carol", CAROL_PASSWORD);
    let d = format!("{req:?}");
    assert!(d.contains("Carol") && !d.contains(CAROL_PASSWORD), "{d}");
    let t = UpgradeTokenRequest {
        upgrade_token: "secret-token-value".into(),
        new: CAROL.new_payload(),
    };
    assert!(!format!("{t:?}").contains("secret-token-value"));
    let r = legacy_record(&CAROL, CAROL_HASH, 7);
    assert!(!format!("{r:?}").contains(&CAROL_HASH[7..]));
    // A username that the normalizer changes still finds the record.
    assert_eq!(normalize_username("CAROL").unwrap(), CAROL.username);
}
