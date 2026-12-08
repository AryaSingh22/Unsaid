//! The upgrade flow on the reference model (SPEC §9.5, S16): an offer in `login/finish` for a
//! record older than the server's defaults, then `upgrade` with purpose `upgrade`.
//!
//! The session requirement (OQ-10) belongs to the transport: [`Server::upgrade`] takes the
//! session's user, as `password/change` does. It is tested end to end in
//! `packages/server/test/upgrade.test.ts`.

mod common;

use std::sync::LazyLock;

use common::{
    ALICE, ALICE_WRONG_PASSWORD, BOB, Client, IP, REALM, TestServer, config, register_active,
    server, server_with,
};
use unsaid_core::{
    KdfParams, KdfWindow, NewRecord, ProofContext, Purpose, Salt, WEB_UNBOUND, derive_keypair,
    kdf_v1, normalize_password, prove,
};
use unsaid_server::{
    AuthFault, InMemoryRateLimiter, NewRecordPayload, RateLimiter, RecordMode, RequestFault,
    ServerError, Status, UpgradeOffer, UpgradeRequest, UserRecord, UserStore, decode_request,
    upgrade_due,
};

/// The raised default: one more Argon2 pass than `kdf_v1`.
const KDF_V2: KdfParams = KdfParams {
    t: 3,
    ..KdfParams::V1
};

/// Alice's password derived again with a fresh salt and [`KDF_V2`]: her upgraded key.
static ALICE_V2: LazyLock<Client> = LazyLock::new(|| {
    client_with(
        "Alice",
        "alice@example.com",
        "correct horse battery staple",
        5,
        KDF_V2,
    )
});

fn client_with(
    typed: &'static str,
    email: &'static str,
    password: &str,
    salt: u8,
    kdf: KdfParams,
) -> Client {
    let mut c = common::client(typed, email, password, salt);
    let pw = normalize_password(password).unwrap();
    let (sk, pk) = derive_keypair(
        &pw,
        REALM,
        &c.username,
        &Salt::from_bytes([salt; 16]),
        &kdf,
        &KdfWindow::DEFAULT,
    )
    .unwrap();
    c.kdf = kdf;
    c.sk = sk;
    c.pk = pk;
    c
}

/// A server whose default `kdf` is [`KDF_V2`], so `kdf_v1` records are due for an upgrade.
fn raised<L: RateLimiter>(limiter: L) -> TestServer<L> {
    server_with(config().with_default_kdf(KDF_V2).unwrap(), limiter)
}

fn auth_fault(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

fn record<L: RateLimiter>(s: &TestServer<L>) -> UserRecord {
    s.users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap()
}

/// Logs `who` in with `signer`'s key and returns the offer (`None` if there was none).
fn login<L: RateLimiter>(s: &TestServer<L>, signer: &Client) -> Option<UpgradeOffer> {
    let st = s.login_start(IP, &signer.start_request()).unwrap();
    s.login_finish(&signer.finish_request(&st, None))
        .unwrap()
        .upgrade
}

fn as_new(p: NewRecordPayload) -> NewRecord {
    NewRecord {
        salt: p.salt,
        kdf: p.kdf,
        public_key: p.public_key,
    }
}

/// An `upgrade` body proving with `signer`'s key over `offer`'s challenge for `purpose`,
/// carrying `new` on the wire. The transcript mode is the current record's (`schnorr-v1`).
fn upgrade_request_with(
    signer: &Client,
    offer: &UpgradeOffer,
    purpose: Purpose,
    new: NewRecordPayload,
) -> UpgradeRequest {
    let ctx = ProofContext::new(
        purpose,
        REALM,
        &signer.username,
        RecordMode::SchnorrV1.proof_mode().unwrap(),
        WEB_UNBOUND,
        offer.challenge_id,
        offer.nonce,
    )
    .unwrap();
    let proof = prove(&ctx, &signer.sk, &signer.pk);
    UpgradeRequest {
        challenge_id: offer.challenge_id.to_base64(),
        commitment: proof.commitment().to_base64(),
        response: proof.response().to_base64(),
        client_binding: None,
        new,
    }
}

/// A correct `upgrade` body: `signer`'s (old) key authorizes `next`'s record.
fn upgrade_request(signer: &Client, offer: &UpgradeOffer, next: &Client) -> UpgradeRequest {
    let new = next.new_payload();
    upgrade_request_with(signer, offer, Purpose::Upgrade(as_new(new)), new)
}

#[test]
fn an_old_record_is_upgraded_on_login_and_the_next_login_uses_the_new_params() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let before = record(&s);
    assert_eq!(before.kdf, Some(kdf_v1()));

    // Login with the old parameters; the success carries the offer (SPEC §9.5, OQ-17).
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    assert_eq!((st.salt, st.kdf), (ALICE.salt, kdf_v1()));
    let ok = s.login_finish(&ALICE.finish_request(&st, None)).unwrap();
    assert_eq!(ok.user_id, before.user_id);
    let offer = ok.upgrade.expect("an upgrade offer");
    assert_eq!((offer.kdf, offer.mode), (KDF_V2, RecordMode::SchnorrV1));
    let body = serde_json::to_value(ok.response()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "status": "ok",
            "upgrade": {
                "kdf": {"alg": "argon2id", "m_kib": 19456, "t": 3, "p": 1},
                "mode": "schnorr-v1",
                "challenge_id": offer.challenge_id.to_base64(),
                "nonce": offer.nonce.to_base64(),
                "expires_at": "2027-01-15T08:01:00Z",
            }
        })
    );

    // The client derives the new key from the same password and proves the old one.
    let done = s
        .upgrade(&ALICE.username, &upgrade_request(&ALICE, &offer, &ALICE_V2))
        .unwrap();
    assert_eq!(done.user_id, before.user_id);
    assert_eq!(
        serde_json::to_string(&done.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
    let after = record(&s);
    assert_eq!(
        (after.salt, after.kdf, after.public_key),
        (Some(ALICE_V2.salt), Some(KDF_V2), Some(ALICE_V2.pk))
    );
    assert_eq!(after.mode, RecordMode::SchnorrV1);
    assert_eq!(after.record_version, UserRecord::VERSION);
    assert_eq!(after.record_rev, before.record_rev + 1);
    assert_eq!(
        (after.user_id, &after.email, after.status),
        (before.user_id, &before.email, Status::Active)
    );
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 0);

    // The next login uses the new parameters and is offered nothing.
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    assert_eq!((st.salt, st.kdf), (ALICE_V2.salt, KDF_V2));
    let ok = s.login_finish(&ALICE_V2.finish_request(&st, None)).unwrap();
    assert_eq!(ok.upgrade, None);
    assert_eq!(
        serde_json::to_string(&ok.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
    // The old key no longer logs in.
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    let e = s
        .login_finish(&ALICE.finish_request(&st, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

#[test]
fn a_current_record_gets_no_offer_and_no_extra_challenge() {
    let s = server();
    register_active(&s, &ALICE);
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    let ok = s.login_finish(&ALICE.finish_request(&st, None)).unwrap();
    assert_eq!(ok.upgrade, None);
    assert_eq!(
        serde_json::to_string(&ok.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
    assert!(s.challenges().is_empty().unwrap());
}

#[test]
fn upgrade_due_compares_every_cost_with_the_default() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let mut r = record(&s);
    let cfg = s.config();
    assert!(upgrade_due(cfg, &r), "kdf_v1 is below t = 3");
    r.kdf = Some(KDF_V2);
    assert!(!upgrade_due(cfg, &r), "equal to the default");
    r.kdf = Some(KdfParams {
        m_kib: 65536,
        t: 4,
        p: 2,
        ..KDF_V2
    });
    assert!(!upgrade_due(cfg, &r), "every cost above the default");
    r.kdf = Some(KdfParams {
        m_kib: 65536,
        t: 2,
        ..KDF_V2
    });
    assert!(
        upgrade_due(cfg, &r),
        "more memory does not make up for fewer passes"
    );
}

#[test]
fn an_unused_offer_comes_again_at_the_next_login() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let first = login(&s, &ALICE).expect("offer");
    let second = login(&s, &ALICE).expect("offer again");
    assert_ne!(first.challenge_id, second.challenge_id);
    // Either still works once (each is its own single-use challenge).
    s.upgrade(&ALICE.username, &upgrade_request(&ALICE, &first, &ALICE_V2))
        .unwrap();
    // The second offer was for the old record: its proof no longer verifies.
    let e = s
        .upgrade(
            &ALICE.username,
            &upgrade_request(&ALICE, &second, &ALICE_V2),
        )
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
}

#[test]
fn only_an_upgrade_proof_over_an_upgrade_challenge_of_the_session_user_is_accepted() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    register_active(&s, &BOB);
    let before = record(&s);
    let new = ALICE_V2.new_payload();

    // A login proof over the upgrade challenge, carrying a valid `new`.
    let offer = login(&s, &ALICE).unwrap();
    let req = upgrade_request_with(&ALICE, &offer, Purpose::Login, new);
    let e = s.upgrade(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // A change-password proof for the same `new` (the purpose label differs).
    let offer = login(&s, &ALICE).unwrap();
    let req = upgrade_request_with(&ALICE, &offer, Purpose::ChangePassword(as_new(new)), new);
    let e = s.upgrade(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // An upgrade proof for one `new` record does not authorize another (ACTION, SPEC §8.1).
    let offer = login(&s, &ALICE).unwrap();
    let mut other = new;
    other.salt = Salt::from_bytes([9; 16]);
    let req = upgrade_request_with(&ALICE, &offer, Purpose::Upgrade(as_new(new)), other);
    let e = s.upgrade(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // A login challenge cannot be used for an upgrade …
    let ls = s.login_start(IP, &ALICE.start_request()).unwrap();
    let as_offer = UpgradeOffer {
        kdf: KDF_V2,
        mode: RecordMode::SchnorrV1,
        challenge_id: ls.challenge_id,
        nonce: ls.nonce,
        expires_at: ls.expires_at,
    };
    let e = s
        .upgrade(
            &ALICE.username,
            &upgrade_request(&ALICE, &as_offer, &ALICE_V2),
        )
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
    // … nor an upgrade challenge for a login …
    let offer = login(&s, &ALICE).unwrap();
    let st = unsaid_server::LoginStartResponse {
        challenge_id: offer.challenge_id,
        nonce: offer.nonce,
        salt: ALICE.salt,
        kdf: kdf_v1(),
        mode: RecordMode::SchnorrV1,
        expires_at: offer.expires_at,
        bcrypt: None,
    };
    let e = s
        .login_finish(&ALICE.finish_request(&st, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
    // … or for a password change.
    let offer = login(&s, &ALICE).unwrap();
    st_change_with(&s, &offer);

    // Alice's upgrade challenge, presented under Bob's session.
    let offer = login(&s, &ALICE).unwrap();
    let e = s
        .upgrade(&BOB.username, &upgrade_request(&ALICE, &offer, &ALICE_V2))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UsernameMismatch);

    assert_eq!(record(&s).public_key, before.public_key);
    assert_eq!(record(&s).record_rev, before.record_rev);
}

/// Presents `offer`'s upgrade challenge to `password/change`: a purpose mismatch.
fn st_change_with<L: RateLimiter>(s: &TestServer<L>, offer: &UpgradeOffer) {
    let st = unsaid_server::LoginStartResponse {
        challenge_id: offer.challenge_id,
        nonce: offer.nonce,
        salt: ALICE.salt,
        kdf: kdf_v1(),
        mode: RecordMode::SchnorrV1,
        expires_at: offer.expires_at,
        bcrypt: None,
    };
    let e = s
        .password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_V2))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
}

#[test]
fn a_new_record_below_the_default_or_the_window_is_400_before_the_challenge_is_consumed() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let offer = login(&s, &ALICE).unwrap();

    // `kdf_v1` is inside the window but below the default: the record would stay due.
    let e = s
        .upgrade(&ALICE.username, &upgrade_request(&ALICE, &offer, &ALICE))
        .unwrap_err();
    assert_eq!(
        e,
        ServerError::InvalidRequest(RequestFault::KdfBelowDefault)
    );
    let mut req = upgrade_request(&ALICE, &offer, &ALICE_V2);
    req.new.kdf.m_kib = 1024; // Below the window floor.
    let e = s.upgrade(&ALICE.username, &req).unwrap_err();
    assert_eq!(e, ServerError::InvalidRequest(RequestFault::KdfOutOfWindow));
    // Neither consumed the challenge: a correct request with it succeeds.
    s.upgrade(&ALICE.username, &upgrade_request(&ALICE, &offer, &ALICE_V2))
        .unwrap();
    // A spent challenge, and a malformed one, are the uniform 401.
    let e = s
        .upgrade(&ALICE.username, &upgrade_request(&ALICE, &offer, &ALICE_V2))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownChallenge);
    let mut req = upgrade_request(&ALICE, &offer, &ALICE_V2);
    req.challenge_id = "x".into();
    let e = s.upgrade(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::MalformedChallengeId);
}

#[test]
fn a_wrong_old_key_is_the_uniform_401_counted_and_changes_nothing() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let before = record(&s);
    let offer = login(&s, &ALICE).unwrap();
    let e = s
        .upgrade(
            &ALICE.username,
            &upgrade_request(&ALICE_WRONG_PASSWORD, &offer, &ALICE_V2),
        )
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
    assert_eq!(record(&s), before);
    // Every proof verification counts (SPEC §10.4).
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 1);
}

#[test]
fn a_record_locked_after_the_offer_is_not_upgraded() {
    let s = raised(InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let offer = login(&s, &ALICE).unwrap();
    s.users()
        .set_status(&ALICE.username, Status::Locked)
        .unwrap();
    let before = record(&s);
    let e = s
        .upgrade(&ALICE.username, &upgrade_request(&ALICE, &offer, &ALICE_V2))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
    assert_eq!(record(&s), before);
}

const UPGRADE: &str = r#"{"challenge_id":"AAAAAAAAAAAAAAAAAAAAAA","commitment":"c","response":"r","new":{"salt":"AQIDBAUGBwgJCgsMDQ4PEA","kdf":{"alg":"argon2id","m_kib":19456,"t":3,"p":1},"public_key":"2LmlPKmG5p52t8nSeQK1dDIHOHwZLlzDWdvcO4eLtCY"}}"#;

#[test]
fn upgrade_request_shapes() {
    let r: UpgradeRequest = decode_request(UPGRADE.as_bytes()).unwrap();
    assert_eq!(r.client_binding, None);
    assert_eq!(serde_json::to_string(&r).unwrap(), UPGRADE);
    for bad in [
        // The `upgrade_token` form arrives with S17; both forms together never.
        UPGRADE.replace(r#""r","#, r#""r","upgrade_token":"t","#),
        UPGRADE.replace(r#""r","#, r#""r","client_binding":null,"#),
        UPGRADE.replace(r#""r","#, r#""r","username":"alice","#),
        UPGRADE.replace(r#""p":1}"#, r#""p":1},"policy_proof":"p""#),
        UPGRADE.replace(r#""commitment":"c","#, ""),
        "{}".to_owned(),
        "[]".to_owned(),
    ] {
        let e = decode_request::<UpgradeRequest>(bad.as_bytes()).unwrap_err();
        assert_eq!(e.status(), 400, "{bad}");
    }
    let r: UpgradeRequest =
        decode_request(UPGRADE.replace(r#""r","#, r#""SECRET-S","#).as_bytes()).unwrap();
    let dbg = format!("{r:?}");
    assert!(!dbg.contains("SECRET-S"), "{dbg}");
    assert!(dbg.contains("<redacted>"));
}
