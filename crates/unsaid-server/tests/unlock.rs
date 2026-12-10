//! The unlock mail on the reference model (SPEC §10.2, §10.4, R3 M5, D-090, D-093, S33d): a
//! **correct** login proof for a `locked` Schnorr record still gets the uniform 401, and queues
//! one unlock (reset) mail under the reset mail cap; a wrong proof for a locked or an active
//! record, an unknown username, a pending record and a record without a Schnorr key queue none.
//! Every counted rejection makes exactly one `issue_unlock` call (equal store work).

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::{
    ALICE, ALICE_WRONG_PASSWORD, BOB, Client, IP, NoRateLimit, T0, config, register_active, server,
    unknown_finish_request,
};
use unsaid_core::{NewRecord, NormalizedUsername, Timestamp};
use unsaid_server::{
    AuthFault, BackendError, ChallengeStore, InMemoryChallengeStore, InMemoryUserStore, LegacyHash,
    LoginFinishRequest, LoginFinished, LoginStartRequest, ManualClock, NormalizedEmail,
    PasswordResetCompleteRequest, PasswordResetRequest, PendingReset, PendingUpgrade,
    PendingVerification, RESET_MAIL_WINDOW_SECS, RESET_MAILS_PER_WINDOW, RecordMode,
    RegisterOutcome, ResetIssue, Server, ServerError, ServerSecret, Status, UnlockEntry, UserId,
    UserRecord, UserStore, VerificationTokenHash,
};

fn auth_fault(e: &ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => *f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

/// One `login/start` + `login/finish` for `prover`'s key under `prover`'s username.
fn login<U: UserStore>(
    s: &Server<U, InMemoryChallengeStore, ManualClock, NoRateLimit>,
    prover: &Client,
) -> LoginFinished {
    let st = s.login_start(IP, &prover.start_request()).unwrap();
    s.login_finish_mail(&prover.finish_request(&st, None))
}

fn lock(s: &common::TestServer, c: &Client) {
    assert!(s.users().set_status(&c.username, Status::Locked).unwrap());
}

#[test]
fn a_correct_proof_for_a_locked_account_mails_one_unlock_link_and_still_fails() {
    let s = server();
    register_active(&s, &ALICE);
    lock(&s, &ALICE);

    let out = login(&s, &ALICE);
    let e = out.result.unwrap_err();
    assert_eq!(e.status(), 401);
    assert_eq!(auth_fault(&e), AuthFault::ProofRejected);
    let mail = out.unlock_mail.expect("one unlock mail");
    assert_eq!(mail.to.as_str(), "alice@example.com");
    assert_eq!(mail.username, ALICE.username);
    // The record is untouched: still locked.
    let rec = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, Status::Locked);

    // The link is an ordinary reset link: it unlocks the account (SPEC §9.4).
    s.reset_complete(&PasswordResetCompleteRequest {
        token: mail.token.to_base64().to_string(),
        new: ALICE.new_payload(),
    })
    .unwrap();
    let rec = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, Status::Active);
    let out = login(&s, &ALICE);
    assert!(out.result.is_ok());
    assert!(out.unlock_mail.is_none());
}

#[test]
fn wrong_proofs_unknown_users_and_pending_records_mail_nothing() {
    let s = server();
    register_active(&s, &ALICE);
    register_active(&s, &BOB);
    lock(&s, &ALICE);

    // Locked + wrong.
    let out = login(&s, &ALICE_WRONG_PASSWORD);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());

    // Active + wrong: Bob's username, Alice's key.
    let st = s.login_start(IP, &BOB.start_request()).unwrap();
    let mut req = ALICE.finish_request(&st, None);
    req.username = BOB.typed_username.to_owned();
    let out = s.login_finish_mail(&req);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());

    // Unknown user.
    let st = s
        .login_start(
            IP,
            &LoginStartRequest {
                username: "carol".into(),
            },
        )
        .unwrap();
    let out = s.login_finish_mail(&unknown_finish_request("carol", &st));
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());

    // Pending + correct (OQ-16: the owner verifies by mail, not by unlock).
    let pending = common::client("dora", "dora@example.com", "dora's long passphrase", 9);
    s.register(IP, &pending.register_request()).unwrap();
    let out = login(&s, &pending);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());

    // A proof that does not decode for a locked account: counted, never correct.
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    let mut req = ALICE.finish_request(&st, None);
    req.client_binding = Some("origin:https://evil.example".into());
    let out = s.login_finish_mail(&req);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ClientBindingRejected
    );
    assert!(out.unlock_mail.is_none());
}

#[test]
fn a_locked_legacy_record_has_no_key_and_mails_nothing() {
    // Schnorr modes only (D-090): `legacy-bcrypt` (and `opaque-v1`) records have no `X`, so the
    // verifier uses the dummy key and the bit is never set; their owners unlock by reset.
    let s = server();
    let t = Timestamp::from_unix_seconds(T0).unwrap();
    let legacy = UserRecord {
        record_version: UserRecord::VERSION,
        mode: RecordMode::LegacyBcrypt,
        username: ALICE.username.clone(),
        user_id: UserId::from_bytes([5; 16]),
        salt: None,
        kdf: None,
        public_key: None,
        legacy_hash: Some(
            LegacyHash::parse("$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie")
                .unwrap(),
        ),
        bcrypt: None,
        opaque_record: None,
        email: NormalizedEmail::parse(ALICE.email).unwrap(),
        status: Status::Active,
        record_rev: 0,
        created_at: t,
        updated_at: t,
    };
    assert!(s.users().import_legacy(legacy).unwrap());
    lock(&s, &ALICE);
    let out = login(&s, &ALICE);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());
}

#[test]
fn login_finished_debug_redacts_the_unlock_bit() {
    // `Some(unlock_mail)` next to a 401 means "correct password for a locked account" (D-093).
    let s = server();
    register_active(&s, &ALICE);
    lock(&s, &ALICE);
    let out = login(&s, &ALICE);
    assert!(out.unlock_mail.is_some());
    let shown = format!("{out:?}");
    assert!(shown.contains("unlock_mail: \"<redacted>\""), "{shown}");
    assert!(
        !shown.contains("ResetMail") && !shown.contains("Some("),
        "{shown}"
    );
}

#[test]
fn unlock_mails_share_the_reset_cap_of_three_per_address_per_hour() {
    let s = server();
    register_active(&s, &ALICE);
    lock(&s, &ALICE);

    for i in 0..RESET_MAILS_PER_WINDOW {
        assert!(login(&s, &ALICE).unlock_mail.is_some(), "mail {i}");
    }
    // Past the cap: still the uniform 401, no mail; a reset request is capped too.
    let out = login(&s, &ALICE);
    assert_eq!(
        auth_fault(&out.result.unwrap_err()),
        AuthFault::ProofRejected
    );
    assert!(out.unlock_mail.is_none());
    let reset = s
        .reset_request(
            IP,
            &PasswordResetRequest {
                email: ALICE.email.to_owned(),
            },
        )
        .unwrap();
    assert!(reset.mail.is_none());

    // A new window: mail again.
    s.clock().advance(RESET_MAIL_WINDOW_SECS);
    assert!(login(&s, &ALICE).unlock_mail.is_some());

    // And reset requests count toward the same cap.
    s.clock().advance(RESET_MAIL_WINDOW_SECS);
    for _ in 0..RESET_MAILS_PER_WINDOW {
        let r = s
            .reset_request(
                IP,
                &PasswordResetRequest {
                    email: ALICE.email.to_owned(),
                },
            )
            .unwrap();
        assert!(r.mail.is_some());
    }
    assert!(login(&s, &ALICE).unlock_mail.is_none());
}

/// Counts `issue_unlock` calls and forwards everything to the in-memory store.
#[derive(Default)]
struct Counting {
    inner: InMemoryUserStore,
    unlocks: AtomicUsize,
}

impl UserStore for Counting {
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError> {
        self.inner.find_by_username(username)
    }
    fn find_by_user_id(&self, user_id: &UserId) -> Result<Option<UserRecord>, BackendError> {
        self.inner.find_by_user_id(user_id)
    }
    fn register_pending(
        &self,
        record: UserRecord,
        pending: PendingVerification,
        now: Timestamp,
    ) -> Result<RegisterOutcome, BackendError> {
        self.inner.register_pending(record, pending, now)
    }
    fn activate(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.inner.activate(token_hash, now)
    }
    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError> {
        self.inner.lock(username, now)
    }
    fn swap_credentials(
        &self,
        username: &NormalizedUsername,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.inner
            .swap_credentials(username, expected_rev, new, now)
    }
    fn issue_reset(
        &self,
        email: &NormalizedEmail,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<ResetIssue, BackendError> {
        self.inner.issue_reset(email, pending, now)
    }
    fn issue_unlock(
        &self,
        entry: UnlockEntry<'_>,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.unlocks.fetch_add(1, Ordering::SeqCst);
        self.inner.issue_unlock(entry, pending, now)
    }
    fn consume_reset(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.inner.consume_reset(token_hash, now)
    }
    fn reset_credentials(
        &self,
        user_id: &UserId,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.inner
            .reset_credentials(user_id, expected_rev, new, now)
    }
    fn set_upgrade_token(
        &self,
        username: &NormalizedUsername,
        pending: PendingUpgrade,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.inner.set_upgrade_token(username, pending, now)
    }
    fn upgrade_legacy(
        &self,
        username: &NormalizedUsername,
        token_hash: &VerificationTokenHash,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.inner.upgrade_legacy(username, token_hash, new, now)
    }
}

#[test]
fn every_counted_rejection_makes_exactly_one_unlock_write() {
    let s = Server::new(
        config(),
        ServerSecret::from_bytes([0x42; 32]),
        Counting::default(),
        InMemoryChallengeStore::new(),
        ManualClock::new(Timestamp::from_unix_seconds(T0).unwrap()),
        NoRateLimit,
    );
    for c in [&*ALICE, &*BOB] {
        let reg = s.register(IP, &c.register_request()).unwrap();
        s.verify(&common::verify_request(&reg.mail)).unwrap();
    }
    s.users()
        .inner
        .set_status(&ALICE.username, Status::Locked)
        .unwrap();
    let count = || s.users().unlocks.load(Ordering::SeqCst);
    let mut expect = 0;
    let mut once = |what: &str, req: &LoginFinishRequest, mails: bool| {
        let out = s.login_finish_mail(req);
        assert_eq!(out.result.unwrap_err().status(), 401, "{what}");
        assert_eq!(out.unlock_mail.is_some(), mails, "{what}");
        expect += 1;
        assert_eq!(count(), expect, "{what}");
    };

    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    once("locked + correct", &ALICE.finish_request(&st, None), true);
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    once(
        "locked + wrong",
        &ALICE_WRONG_PASSWORD.finish_request(&st, None),
        false,
    );
    let st = s.login_start(IP, &BOB.start_request()).unwrap();
    let mut req = ALICE.finish_request(&st, None);
    req.username = BOB.typed_username.to_owned();
    once("active + wrong", &req, false);
    let unknown = LoginStartRequest {
        username: "carol".into(),
    };
    let st = s.login_start(IP, &unknown).unwrap();
    once("unknown", &unknown_finish_request("carol", &st), false);
    let st = s.login_start(IP, &BOB.start_request()).unwrap();
    let mut req = BOB.finish_request(&st, None);
    req.commitment = "not base64url!".into();
    once("malformed commitment", &req, false);

    // Not counted (the challenge is gone) and successes: no unlock write.
    let before = count();
    assert!(s.login_finish_mail(&req).result.is_err());
    let st = s.login_start(IP, &BOB.start_request()).unwrap();
    assert!(
        s.login_finish_mail(&BOB.finish_request(&st, None))
            .result
            .is_ok()
    );
    assert_eq!(count(), before);
}

/// `verify_login_attempt` on `prover`'s proof for `rec` (or no record), at `T0`.
fn verdict(
    s: &common::TestServer,
    prover: &Client,
    rec: Option<&UserRecord>,
) -> unsaid_server::LoginVerdict {
    let st = s.login_start(IP, &prover.start_request()).unwrap();
    let req = prover.finish_request(&st, None);
    let challenge = s.challenges().consume(&st.challenge_id).unwrap().unwrap();
    let cfg = config();
    let proof = unsaid_server::decode_login_proof(&cfg, &req).unwrap();
    unsaid_server::verify_login_attempt(
        &cfg,
        &ServerSecret::from_bytes([0x42; 32]),
        &prover.username,
        &challenge,
        &proof,
        rec,
        Timestamp::from_unix_seconds(T0).unwrap(),
    )
    .unwrap()
}

#[test]
fn the_bit_is_set_only_for_a_correct_proof_on_a_locked_record() {
    let s = server();
    register_active(&s, &ALICE);
    let mut rec = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    // (status, prover) → (accepted, unlock)
    let cases = [
        (Status::Active, &*ALICE, true, false),
        (Status::Active, &*ALICE_WRONG_PASSWORD, false, false),
        (Status::Locked, &*ALICE, false, true),
        (Status::Locked, &*ALICE_WRONG_PASSWORD, false, false),
        (Status::PendingVerification, &*ALICE, false, false),
    ];
    for (status, prover, accepted, unlock) in cases {
        rec.status = status;
        let v = verdict(&s, prover, Some(&rec));
        assert_eq!(v.user_id().is_some(), accepted, "{status:?}");
        assert_eq!(bool::from(v.unlock()), unlock, "{status:?}");
        assert_eq!(v.into_result().is_ok(), accepted);
    }
    // No record: never accepted, never unlocked.
    let v = verdict(&s, &ALICE, None);
    assert!(v.user_id().is_none() && !bool::from(v.unlock()));

    // The bit never reaches a log through `Debug`.
    rec.status = Status::Locked;
    let dbg = format!("{:?}", verdict(&s, &ALICE, Some(&rec)));
    assert_eq!(
        dbg,
        "LoginVerdict { user_id: None, unlock: \"<redacted>\" }"
    );
}
