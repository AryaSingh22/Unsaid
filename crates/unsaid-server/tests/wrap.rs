//! Instant bcrypt wrapping on the reference model (SPEC §9.6, D-055, S18): a store of imported
//! `legacy-bcrypt` accounts is wrapped ([`wrap_legacy_record`], what `tools/migrate-bcrypt` does);
//! no hash remains; each user logs in with the old password through a proof in the
//! `schnorr-bcrypt-wrap-v1` transcript (the client recomputes the bcrypt digest `h`); the login
//! offers the upgrade, and after it the record is `schnorr-v1`. A wrapped record not upgraded
//! within the configured period no longer logs in.
//!
//! The deployed flow (MongoDB, the real tool and the real client) is tested end to end in
//! `tools/migrate-bcrypt/test/migrate.test.ts`.

mod common;

use std::sync::LazyLock;

use common::{Client, IP, NoRateLimit, T0, TestServer, config, server_with};
use unsaid_core::{
    BcryptDigest, KdfWindow, NewRecord, ProofContext, PublicKey, Purpose, SecretKey, Timestamp,
    WEB_UNBOUND, bcrypt_digest, derive_wrapped_keypair, kdf_v1, prove,
};
use unsaid_server::{
    AuthFault, BcryptVariant, LegacyHash, LoginFinishRequest, LoginStartResponse, NormalizedEmail,
    PasswordResetCompleteRequest, PasswordResetRequest, RecordMode, ServerConfig, ServerError,
    Status, UpgradeOffer, UpgradeRequest, UserId, UserRecord, UserStore, wrap_legacy_record,
};

/// Published bcrypt vectors (cost 4), used as the imported hashes.
const CAROL_PASSWORD: &str = "correctbatteryhorsestapler";
const CAROL_HASH: &str = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
const DAVE_PASSWORD: &str = "password";
const DAVE_HASH: &str = "$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96";

/// Their passwords as `schnorr-v1` keys (the upgraded records).
static CAROL: LazyLock<Client> =
    LazyLock::new(|| common::client("Carol", "carol@example.com", CAROL_PASSWORD, 7));
static DAVE: LazyLock<Client> =
    LazyLock::new(|| common::client("dave", "dave@example.com", DAVE_PASSWORD, 8));

const DAY: u64 = 86_400;

fn legacy_record(c: &Client, hash: &str, id: u8) -> UserRecord {
    let t = Timestamp::from_unix_seconds(T0 - DAY).unwrap();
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

/// Imports Carol and Dave, then wraps both, as the migration tool does.
fn wrapped_server(cfg: ServerConfig) -> TestServer {
    let s = server_with(cfg, NoRateLimit);
    let now = Timestamp::from_unix_seconds(T0).unwrap();
    for (c, hash, id) in [(&*CAROL, CAROL_HASH, 7), (&*DAVE, DAVE_HASH, 8)] {
        let legacy = legacy_record(c, hash, id);
        assert!(s.users().import_legacy(legacy.clone()).unwrap());
        let wrapped =
            wrap_legacy_record(b"example.com", &legacy, &kdf_v1(), &KdfWindow::DEFAULT, now)
                .unwrap();
        assert!(s.users().wrap_legacy(wrapped.clone()).unwrap());
        // A second wrap of the same revision changes nothing.
        assert!(!s.users().wrap_legacy(wrapped).unwrap());
    }
    s
}

fn record(s: &TestServer, c: &Client) -> UserRecord {
    s.users().find_by_username(&c.username).unwrap().unwrap()
}

/// What the client does with a wrap answer (SPEC §9.6): `h = bcrypt(password as typed)` with the
/// answer's cost and salt, then the record's salt and kdf, with `h` as the KDF input.
fn wrap_key(c: &Client, password: &str, st: &LoginStartResponse) -> (SecretKey, PublicKey) {
    let b = st.bcrypt.expect("a wrap answer carries bcrypt");
    let h: BcryptDigest = bcrypt_digest(password.as_bytes(), b.cost, b.salt.as_bytes()).unwrap();
    derive_wrapped_keypair(
        &h,
        b"example.com",
        &c.username,
        &st.salt,
        &st.kdf,
        &KdfWindow::DEFAULT,
    )
    .unwrap()
}

fn finish(
    c: &Client,
    key: (&SecretKey, &PublicKey),
    st: &LoginStartResponse,
    mode: unsaid_core::Mode,
) -> LoginFinishRequest {
    let ctx = ProofContext::new(
        Purpose::Login,
        b"example.com",
        &c.username,
        mode,
        WEB_UNBOUND,
        st.challenge_id,
        st.nonce,
    )
    .unwrap();
    let proof = prove(&ctx, key.0, key.1);
    LoginFinishRequest {
        challenge_id: st.challenge_id.to_base64(),
        username: c.typed_username.to_owned(),
        commitment: proof.commitment().to_base64(),
        response: proof.response().to_base64(),
        client_binding: None,
    }
}

/// The upgrade body: the wrap key (old) authorizes `next`'s `schnorr-v1` record.
fn upgrade(
    c: &Client,
    key: &(SecretKey, PublicKey),
    offer: &UpgradeOffer,
    next: &Client,
) -> UpgradeRequest {
    let new = next.new_payload();
    let purpose = Purpose::Upgrade(NewRecord {
        salt: new.salt,
        kdf: new.kdf,
        public_key: new.public_key,
    });
    let ctx = ProofContext::new(
        purpose,
        b"example.com",
        &c.username,
        unsaid_core::Mode::SchnorrBcryptWrapV1,
        WEB_UNBOUND,
        offer.challenge_id,
        offer.nonce,
    )
    .unwrap();
    let proof = prove(&ctx, &key.0, &key.1);
    UpgradeRequest {
        challenge_id: offer.challenge_id.to_base64(),
        commitment: proof.commitment().to_base64(),
        response: proof.response().to_base64(),
        client_binding: None,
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
fn wrapped_users_log_in_with_their_old_passwords_and_move_to_schnorr_v1() {
    let s = wrapped_server(config());

    // The migration deleted every hash; the records are wrapped and keep their identity.
    for (c, hash, variant) in [
        (&*CAROL, CAROL_HASH, BcryptVariant::TwoB),
        (&*DAVE, DAVE_HASH, BcryptVariant::TwoA),
    ] {
        let r = record(&s, c);
        assert_eq!(r.mode, RecordMode::SchnorrBcryptWrapV1);
        assert_eq!(r.legacy_hash, None);
        assert_eq!(r.record_rev, 1);
        let w = r.bcrypt.unwrap();
        assert_eq!((w.variant, w.cost), (variant, 4));
        assert_eq!(w.wrapped_at.unix_seconds(), T0);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(&hash[29..]), "digest gone: {json}");
    }

    for (c, password) in [(&*CAROL, CAROL_PASSWORD), (&*DAVE, DAVE_PASSWORD)] {
        // login/start: the record's salt and kdf, its mode, and the bcrypt cost and salt.
        let st = s.login_start(IP, &c.start_request()).unwrap();
        let r = record(&s, c);
        assert_eq!(st.mode, RecordMode::SchnorrBcryptWrapV1);
        assert_eq!((Some(st.salt), Some(st.kdf)), (r.salt, r.kdf));
        assert_eq!(st.bcrypt, Some(r.bcrypt.unwrap().start()));
        let body = serde_json::to_value(&st).unwrap();
        let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "bcrypt",
                "challenge_id",
                "expires_at",
                "kdf",
                "mode",
                "nonce",
                "salt"
            ]
        );
        assert_eq!(
            body["bcrypt"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["cost", "salt"]
        );

        // The old password, through h, logs in; the success offers the upgrade.
        let key = wrap_key(c, password, &st);
        assert_eq!(Some(key.1), r.public_key);
        let ok = s
            .login_finish(&finish(
                c,
                (&key.0, &key.1),
                &st,
                unsaid_core::Mode::SchnorrBcryptWrapV1,
            ))
            .unwrap();
        let offer = ok.upgrade.expect("a wrapped record is always due");
        assert_eq!(offer.mode, RecordMode::SchnorrV1);
        assert_eq!(offer.kdf, kdf_v1());

        // The upgrade proves the wrap key over the new schnorr-v1 record.
        let next = if c.username == CAROL.username {
            &*CAROL
        } else {
            &*DAVE
        };
        s.upgrade(&c.username, &upgrade(c, &key, &offer, next))
            .unwrap();
        let after = record(&s, c);
        assert_eq!(after.mode, RecordMode::SchnorrV1);
        assert_eq!(after.bcrypt, None);
        assert_eq!(after.public_key, Some(next.pk));
        assert_eq!(after.record_rev, 2);

        // The next login is plain schnorr-v1, with no bcrypt field and no offer.
        let st = s.login_start(IP, &c.start_request()).unwrap();
        assert_eq!((st.mode, st.bcrypt), (RecordMode::SchnorrV1, None));
        let ok = s.login_finish(&next.finish_request(&st, None)).unwrap();
        assert_eq!(ok.upgrade, None);
    }
}

#[test]
fn wrong_password_wrong_transcript_and_plain_keys_are_rejected() {
    let s = wrapped_server(config());
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();

    // A wrong password gives another h, so another key.
    let wrong = wrap_key(&CAROL, "correctbatteryhorsestaple", &st);
    let e = s
        .login_finish(&finish(
            &CAROL,
            (&wrong.0, &wrong.1),
            &st,
            unsaid_core::Mode::SchnorrBcryptWrapV1,
        ))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // The right key in the schnorr-v1 transcript: the mode label is bound (SPEC §8.1).
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    let right = wrap_key(&CAROL, CAROL_PASSWORD, &st);
    let e = s
        .login_finish(&finish(
            &CAROL,
            (&right.0, &right.1),
            &st,
            unsaid_core::Mode::SchnorrV1,
        ))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // The password's own (normalized, Argon2id-only) key is not the wrap key.
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    let e = s
        .login_finish(&finish(
            &CAROL,
            (&CAROL.sk, &CAROL.pk),
            &st,
            unsaid_core::Mode::SchnorrBcryptWrapV1,
        ))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // Still wrapped, nothing changed.
    assert_eq!(record(&s, &CAROL).mode, RecordMode::SchnorrBcryptWrapV1);
    assert_eq!(record(&s, &CAROL).record_rev, 1);
}

#[test]
fn a_wrapped_record_not_upgraded_within_the_period_needs_a_reset() {
    let s = wrapped_server(config().with_wrap_max_age_secs(30 * DAY).unwrap());

    // One second before the end of the period the old password still logs in.
    s.clock()
        .set(Timestamp::from_unix_seconds(T0 + 30 * DAY - 1).unwrap());
    let st = s.login_start(IP, &DAVE.start_request()).unwrap();
    let key = wrap_key(&DAVE, DAVE_PASSWORD, &st);
    assert!(
        s.login_finish(&finish(
            &DAVE,
            (&key.0, &key.1),
            &st,
            unsaid_core::Mode::SchnorrBcryptWrapV1
        ))
        .is_ok()
    );

    // From the end of the period on, even the right proof is the uniform 401.
    s.clock()
        .set(Timestamp::from_unix_seconds(T0 + 30 * DAY).unwrap());
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    let key = wrap_key(&CAROL, CAROL_PASSWORD, &st);
    let e = s
        .login_finish(&finish(
            &CAROL,
            (&key.0, &key.1),
            &st,
            unsaid_core::Mode::SchnorrBcryptWrapV1,
        ))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // The owner resets (SPEC §9.4): the record becomes schnorr-v1 and the wrap fields go.
    let mail = s
        .reset_request(
            IP,
            &PasswordResetRequest {
                email: CAROL.email.to_owned(),
            },
        )
        .unwrap()
        .mail
        .unwrap();
    s.reset_complete(&PasswordResetCompleteRequest {
        token: mail.token.to_base64().to_string(),
        new: CAROL.new_payload(),
    })
    .unwrap();
    let after = record(&s, &CAROL);
    assert_eq!((after.mode, after.bcrypt), (RecordMode::SchnorrV1, None));
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    assert!(s.login_finish(&CAROL.finish_request(&st, None)).is_ok());
}

#[test]
fn a_locked_wrapped_record_past_its_period_still_gets_the_unlock_mail() {
    // S33d (D-093): `tools/force-reset` locks wrapped records past their period (D-090). A
    // correct proof with the old password still verifies against the wrap key, so it counts as
    // correct for the unlock mail, whose link is the reset those owners need anyway. An expired
    // record that is not locked mails nothing (only `locked` unlocks by mail).
    let s = wrapped_server(config().with_wrap_max_age_secs(30 * DAY).unwrap());
    s.clock()
        .set(Timestamp::from_unix_seconds(T0 + 30 * DAY).unwrap());
    let attempt = |c: &Client, password: &str| {
        let st = s.login_start(IP, &c.start_request()).unwrap();
        let key = wrap_key(c, password, &st);
        s.login_finish_mail(&finish(
            c,
            (&key.0, &key.1),
            &st,
            unsaid_core::Mode::SchnorrBcryptWrapV1,
        ))
    };

    // Expired and active: the uniform 401, no mail.
    let out = attempt(&DAVE, DAVE_PASSWORD);
    assert_eq!(
        auth_fault(out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());

    // Expired and locked (as force-reset leaves it): the uniform 401 and one unlock mail.
    assert!(
        s.users()
            .set_status(&CAROL.username, Status::Locked)
            .unwrap()
    );
    let wrong = attempt(&CAROL, DAVE_PASSWORD);
    assert!(wrong.unlock_mail.is_none());
    let out = attempt(&CAROL, CAROL_PASSWORD);
    assert_eq!(
        auth_fault(out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    let mail = out.unlock_mail.expect("unlock mail");
    assert_eq!(mail.to.as_str(), "carol@example.com");

    // The link resets the account to `schnorr-v1`, which then logs in.
    s.reset_complete(&PasswordResetCompleteRequest {
        token: mail.token.to_base64().to_string(),
        new: CAROL.new_payload(),
    })
    .unwrap();
    let after = record(&s, &CAROL);
    assert_eq!(
        (after.mode, after.status, after.bcrypt),
        (RecordMode::SchnorrV1, Status::Active, None)
    );
    let st = s.login_start(IP, &CAROL.start_request()).unwrap();
    assert!(s.login_finish(&CAROL.finish_request(&st, None)).is_ok());
}

#[test]
fn only_legacy_records_are_wrapped() {
    let s = wrapped_server(config());
    let now = Timestamp::from_unix_seconds(T0).unwrap();
    // A wrapped record is not legacy any more.
    let w = record(&s, &CAROL);
    assert!(wrap_legacy_record(b"example.com", &w, &kdf_v1(), &KdfWindow::DEFAULT, now).is_err());
    // The store refuses a stale revision or a record that is not wrapped.
    let mut stale = w.clone();
    stale.record_rev = 7;
    assert!(!s.users().wrap_legacy(stale).unwrap());
}
