//! S13: enumeration-safe registration and email verification (SPEC §9.1, §10.3, D-050), on the
//! reference model.

mod common;

use common::*;
use unsaid_core::normalize_username;
use unsaid_server::{
    AuthFault, PENDING_TTL_SECS, RegisterRequest, RegistrationMail, ServerError, Status, UserStore,
    VerifyRequest,
};

fn req(username: &str, email: &str) -> RegisterRequest {
    let mut r = ALICE.register_request();
    username.clone_into(&mut r.username);
    email.clone_into(&mut r.email);
    r
}

fn status_of(server: &TestServer, username: &str) -> Option<Status> {
    server
        .users()
        .find_by_username(&normalize_username(username).unwrap())
        .unwrap()
        .map(|r| r.status)
}

fn activate(server: &TestServer, username: &str) {
    assert!(
        server
            .users()
            .set_status(&normalize_username(username).unwrap(), Status::Active)
            .unwrap()
    );
}

fn unknown_token(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

/// The four free/taken × username/email cases (R2 S13 note) all answer the same, and each
/// queues exactly one mail, always to the request's address.
#[test]
fn every_case_answers_the_same_and_mails_the_requester_once() {
    let server = server();
    // An active account: alice / alice@example.com.
    assert!(
        server
            .register(IP, &req("alice", "alice@example.com"))
            .unwrap()
            .created
            .is_some()
    );
    activate(&server, "alice");

    let cases = [
        // (request, created, expected mail)
        (req("bob", "bob@example.com"), true, "verify"),
        (req("alice", "alice@example.com"), false, "account_exists"),
        (req("carol", "alice@example.com"), false, "account_exists"),
        (req("alice", "dave@example.com"), false, "username_taken"),
    ];
    let mut responses = Vec::new();
    for (r, created, kind) in &cases {
        let reg = server.register(IP, r).unwrap();
        assert_eq!(reg.created.is_some(), *created, "{}", r.username);
        let mail = reg
            .mail
            .as_ref()
            .expect("under the cap, every register mails");
        let got = match mail {
            RegistrationMail::Verify { .. } => "verify",
            RegistrationMail::AccountExists { .. } => "account_exists",
            RegistrationMail::UsernameTaken { .. } => "username_taken",
        };
        assert_eq!(got, *kind, "{}", r.username);
        assert_eq!(
            mail.to().as_str(),
            r.email,
            "the mail goes to the requester"
        );
        responses.push(serde_json::to_string(&reg.response()).unwrap());
    }
    assert!(responses.iter().all(|r| r == r#"{"status":"check_email"}"#));
    // The taken paths stored nothing.
    assert_eq!(status_of(&server, "carol"), None);
    let alice = server
        .users()
        .find_by_username(&normalize_username("alice").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(alice.email.as_str(), "alice@example.com");
    assert_eq!(alice.public_key, Some(ALICE.pk));
}

#[test]
fn the_registration_never_prints_its_token() {
    let server = server();
    let reg = server.register(IP, &req("bob", "bob@example.com")).unwrap();
    let token = verify_request(&reg.mail).token.clone();
    let dbg = format!("{reg:?}");
    assert!(!dbg.contains(&token), "{dbg}");
    assert!(!format!("{:?}", verify_request(&reg.mail)).contains(&token));
}

#[test]
fn verification_activates_once_without_a_session() {
    let server = server();
    let reg = server.register(IP, &req("bob", "bob@example.com")).unwrap();
    let body = verify_request(&reg.mail);
    // Pending cannot log in.
    assert_eq!(status_of(&server, "bob"), Some(Status::PendingVerification));
    let ok = server.verify(&body).unwrap();
    assert_eq!(Some(ok.user_id), reg.created);
    assert_eq!(
        serde_json::to_string(&ok.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
    let rec = server
        .users()
        .find_by_username(&normalize_username("bob").unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, Status::Active);
    assert_eq!(rec.record_rev, 1);
    // Single use.
    let again = server.verify(&body).unwrap_err();
    assert_eq!(again.status(), 401);
    assert_eq!(unknown_token(again), AuthFault::UnknownToken);
}

#[test]
fn verified_accounts_can_log_in() {
    let server = server();
    register_active(&server, &ALICE);
    let start = server.login_start(IP, &ALICE.start_request()).unwrap();
    assert!(
        server
            .login_finish(&ALICE.finish_request(&start, None))
            .is_ok()
    );
}

#[test]
fn malformed_unknown_and_expired_tokens_are_the_uniform_401() {
    let server = server();
    let reg = server.register(IP, &req("bob", "bob@example.com")).unwrap();
    let good = verify_request(&reg.mail);
    let other = VerifyRequest {
        token: "A".repeat(43),
    };
    for (body, fault) in [
        (
            VerifyRequest {
                token: String::new(),
            },
            AuthFault::MalformedToken,
        ),
        (
            VerifyRequest {
                token: format!("{}=", good.token),
            },
            AuthFault::MalformedToken,
        ),
        (
            VerifyRequest {
                token: good.token[..42].to_owned(),
            },
            AuthFault::MalformedToken,
        ),
        (other, AuthFault::UnknownToken),
    ] {
        let e = server.verify(&body).unwrap_err();
        assert_eq!(e.status(), 401);
        assert_eq!(
            serde_json::to_string(&e.body().unwrap()).unwrap(),
            r#"{"error":"invalid_credentials"}"#
        );
        assert_eq!(unknown_token(e), fault);
    }
    // 24 h later the token (and the record) are dead.
    server.clock().advance(PENDING_TTL_SECS);
    assert_eq!(
        unknown_token(server.verify(&good).unwrap_err()),
        AuthFault::UnknownToken
    );
    assert_eq!(status_of(&server, "bob"), Some(Status::PendingVerification));
}

#[test]
fn a_new_registration_for_the_same_address_replaces_the_pending_one() {
    let server = server();
    let first = server.register(IP, &req("bob", "bob@example.com")).unwrap();
    // Same address, same name, new key: replaced, the old token dies.
    let mut second_req = req("bob", "bob@example.com");
    second_req.public_key = BOB.pk;
    let second = server.register(IP, &second_req).unwrap();
    assert!(second.created.is_some());
    assert_ne!(second.created, first.created);
    assert_eq!(
        unknown_token(server.verify(&verify_request(&first.mail)).unwrap_err()),
        AuthFault::UnknownToken
    );
    // Same address, another name: replaced again, and "bob" is free.
    let third = server
        .register(IP, &req("bobby", "bob@example.com"))
        .unwrap();
    assert!(third.created.is_some());
    assert_eq!(status_of(&server, "bob"), None);
    assert!(server.verify(&verify_request(&second.mail)).is_err());
    server.verify(&verify_request(&third.mail)).unwrap();
    assert_eq!(status_of(&server, "bobby"), Some(Status::Active));
}

#[test]
fn a_pending_name_with_another_address_stays_held_until_it_expires() {
    let server = server();
    let first = server.register(IP, &req("bob", "bob@example.com")).unwrap();
    let squat = server
        .register(IP, &req("bob", "mallory@example.com"))
        .unwrap();
    assert_eq!(squat.created, None);
    assert!(matches!(
        squat.mail,
        Some(RegistrationMail::UsernameTaken { .. })
    ));
    // One second before expiry it is still held; at expiry it is free and replaced.
    server.clock().advance(PENDING_TTL_SECS - 1);
    assert_eq!(
        server
            .register(IP, &req("bob", "mallory@example.com"))
            .unwrap()
            .created,
        None
    );
    server.clock().advance(1);
    let later = server
        .register(IP, &req("bob", "mallory@example.com"))
        .unwrap();
    assert!(later.created.is_some());
    assert!(server.verify(&verify_request(&first.mail)).is_err());
    // bob@example.com is free again too.
    assert!(
        server
            .register(IP, &req("robert", "bob@example.com"))
            .unwrap()
            .created
            .is_some()
    );
}

#[test]
fn an_expired_pending_address_is_free_for_any_name() {
    let server = server();
    server.register(IP, &req("bob", "bob@example.com")).unwrap();
    server.clock().advance(PENDING_TTL_SECS);
    let r = server
        .register(IP, &req("robert", "bob@example.com"))
        .unwrap();
    assert!(r.created.is_some());
    assert_eq!(status_of(&server, "bob"), None);
}

#[test]
fn locked_accounts_hold_their_address_and_name() {
    let server = server();
    register_active(&server, &ALICE);
    let now = unsaid_server::Clock::now(server.clock()).unwrap();
    server.users().lock(&ALICE.username, now).unwrap();
    let a = server.register(IP, &req("someone", ALICE.email)).unwrap();
    assert!(matches!(
        a.mail,
        Some(RegistrationMail::AccountExists { .. })
    ));
    let b = server
        .register(IP, &req("alice", "new@example.com"))
        .unwrap();
    assert!(matches!(
        b.mail,
        Some(RegistrationMail::UsernameTaken { .. })
    ));
}
