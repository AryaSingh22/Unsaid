//! `password/reset/request` + `password/reset/complete` on the reference model (SPEC §9.4, S15,
//! D-052).
//!
//! Session revocation belongs to the transport and is tested in
//! `packages/server/test/reset.test.ts`.

mod common;

use std::sync::LazyLock;

use common::{ALICE, BOB, Client, IP, T0, config, register_active, server, server_with};
use unsaid_core::{NewRecord, NormalizedUsername, Timestamp};
use unsaid_server::{
    AuthFault, BackendError, InMemoryChallengeStore, InMemoryRateLimiter, InMemoryUserStore,
    ManualClock, NormalizedEmail, PasswordResetCompleteRequest, PasswordResetRequest, PendingReset,
    PendingUpgrade, PendingVerification, RESET_MAIL_WINDOW_SECS, RESET_MAILS_PER_WINDOW,
    RESET_TTL_SECS, RegisterOutcome, RequestFault, ResetIssue, ResetMail, Server, ServerError,
    ServerSecret, Status, UnlockEntry, UserId, UserRecord, UserStore, VerificationTokenHash,
};

/// Alice after a reset: same username, new password, new salt.
static ALICE_NEW: LazyLock<Client> =
    LazyLock::new(|| common::client("Alice", "alice@example.com", "a brand new passphrase", 3));

fn auth_fault(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

fn request(email: &str) -> PasswordResetRequest {
    PasswordResetRequest {
        email: email.to_owned(),
    }
}

/// The `password/reset/complete` body for a reset mail's token and `next`'s record.
fn complete(mail: &ResetMail, next: &Client) -> PasswordResetCompleteRequest {
    PasswordResetCompleteRequest {
        token: mail.token.to_base64().to_string(),
        new: next.new_payload(),
    }
}

fn record<U: UserStore, L: unsaid_server::RateLimiter>(
    s: &Server<U, InMemoryChallengeStore, ManualClock, L>,
    user: &NormalizedUsername,
) -> UserRecord {
    s.users().find_by_username(user).unwrap().unwrap()
}

/// Requests a reset for `client`'s address and returns the mail (which must have been queued).
fn mail_for<U: UserStore, L: unsaid_server::RateLimiter>(
    s: &Server<U, InMemoryChallengeStore, ManualClock, L>,
    client: &Client,
) -> ResetMail {
    s.reset_request(IP, &request(client.email))
        .unwrap()
        .mail
        .expect("a reset mail")
}

fn logs_in<U: UserStore, L: unsaid_server::RateLimiter>(
    s: &Server<U, InMemoryChallengeStore, ManualClock, L>,
    client: &Client,
) -> bool {
    let st = s.login_start(IP, &client.start_request()).unwrap();
    s.login_finish(&client.finish_request(&st, None)).is_ok()
}

#[test]
fn reset_replaces_the_record_and_only_the_new_password_logs_in() {
    let s = server_with(config(), InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    // A failed login leaves a counter that the reset clears (SPEC §9.4, §10.4).
    let st = s.login_start(IP, &ALICE.start_request()).unwrap();
    s.login_finish(&ALICE_NEW.finish_request(&st, None))
        .unwrap_err();
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 1);
    let before = record(&s, &ALICE.username);

    // The email is normalized like at registration.
    let req = s
        .reset_request(IP, &request("  Alice@Example.COM "))
        .unwrap();
    assert_eq!(
        serde_json::to_string(&req.response()).unwrap(),
        r#"{"status":"check_email"}"#
    );
    let mail = req.mail.expect("a reset mail for a known address");
    assert_eq!(mail.to.as_str(), "alice@example.com");
    assert_eq!(mail.username, ALICE.username);

    let done = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
    assert_eq!(done.user_id, before.user_id);
    assert_eq!(
        serde_json::to_string(&done.response()).unwrap(),
        r#"{"status":"ok"}"#
    );
    let after = record(&s, &ALICE.username);
    assert_eq!(
        (after.salt, after.kdf, after.public_key),
        (
            Some(ALICE_NEW.salt),
            Some(ALICE_NEW.kdf),
            Some(ALICE_NEW.pk)
        )
    );
    assert_eq!(after.status, Status::Active);
    assert_eq!(after.record_rev, before.record_rev + 1);
    assert_eq!(after.updated_at, Timestamp::from_unix_seconds(T0).unwrap());
    assert_eq!(
        (
            after.user_id,
            &after.email,
            &after.username,
            after.created_at
        ),
        (
            before.user_id,
            &before.email,
            &before.username,
            before.created_at
        )
    );
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 0);

    assert!(!logs_in(&s, &ALICE));
    assert!(logs_in(&s, &ALICE_NEW));
}

#[test]
fn a_reused_token_is_the_uniform_401_and_changes_nothing() {
    let s = server();
    register_active(&s, &ALICE);
    let mail = mail_for(&s, &ALICE);
    s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
    let after = record(&s, &ALICE.username);
    // The same link again, even with another new record.
    let e = s.reset_complete(&complete(&mail, &ALICE)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownResetToken);
    assert_eq!(record(&s, &ALICE.username), after);
}

#[test]
fn an_expired_token_is_the_uniform_401() {
    let s = server();
    register_active(&s, &ALICE);
    let before = record(&s, &ALICE.username);
    let mail = mail_for(&s, &ALICE);
    s.clock().advance(RESET_TTL_SECS);
    let e = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownResetToken);
    assert_eq!(record(&s, &ALICE.username), before);

    // One second before the deadline it still works.
    let mail = mail_for(&s, &ALICE);
    s.clock().advance(RESET_TTL_SECS - 1);
    s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
}

#[test]
fn an_unknown_email_gets_the_same_response_and_no_mail() {
    let s = server();
    register_active(&s, &ALICE);
    let known = s.reset_request(IP, &request(ALICE.email)).unwrap();
    let unknown = s.reset_request(IP, &request("nobody@example.com")).unwrap();
    assert!(known.mail.is_some());
    assert!(unknown.mail.is_none());
    assert_eq!(
        serde_json::to_string(&known.response()).unwrap(),
        serde_json::to_string(&unknown.response()).unwrap()
    );
    // A bad address is a 400 (it depends only on the request).
    let e = s.reset_request(IP, &request("not-an-address")).unwrap_err();
    assert_eq!(e, ServerError::InvalidRequest(RequestFault::Email));
}

#[test]
fn an_invalid_new_record_is_400_and_does_not_consume_the_token() {
    let s = server();
    register_active(&s, &ALICE);
    let mail = mail_for(&s, &ALICE);
    let mut bad = complete(&mail, &ALICE_NEW);
    bad.new.kdf.m_kib = 1024; // Below the window floor.
    let e = s.reset_complete(&bad).unwrap_err();
    assert_eq!(e, ServerError::InvalidRequest(RequestFault::KdfOutOfWindow));
    // `new` is checked before the token, so a bad `new` with a bad token is still a 400.
    bad.token = "x".into();
    assert_eq!(s.reset_complete(&bad).unwrap_err().status(), 400);
    // A malformed token with a good `new` is the uniform 401.
    let mut req = complete(&mail, &ALICE_NEW);
    req.token = "x".into();
    let e = s.reset_complete(&req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::MalformedResetToken);
    // The link still works.
    s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
}

#[test]
fn reset_unlocks_a_locked_account() {
    let s = server_with(config(), InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    s.users().lock(&ALICE.username, s.clock().now_ts()).unwrap();
    assert_eq!(record(&s, &ALICE.username).status, Status::Locked);
    // A locked account gets a token like an active one (OQ-16).
    let mail = mail_for(&s, &ALICE);
    s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
    assert_eq!(record(&s, &ALICE.username).status, Status::Active);
    assert!(logs_in(&s, &ALICE_NEW));
}

#[test]
fn reset_activates_a_pending_account_and_kills_its_verification_link() {
    let s = server();
    let reg = s.register(IP, &ALICE.register_request()).unwrap();
    assert_eq!(
        record(&s, &ALICE.username).status,
        Status::PendingVerification
    );
    let mail = mail_for(&s, &ALICE);
    s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap();
    let after = record(&s, &ALICE.username);
    assert_eq!(after.status, Status::Active);
    assert_eq!(after.public_key, Some(ALICE_NEW.pk));
    // SPEC §9.1 step 7: the mailbox is proven; the old verification link is dead.
    let e = s.verify(&common::verify_request(&reg.mail)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownToken);
    // The pending record no longer expires: a day later it is still there and logs in.
    s.clock().advance(2 * unsaid_server::PENDING_TTL_SECS);
    assert!(logs_in(&s, &ALICE_NEW));
}

#[test]
fn an_expired_pending_account_gets_no_token() {
    let s = server();
    s.register(IP, &ALICE.register_request()).unwrap();
    s.clock().advance(unsaid_server::PENDING_TTL_SECS);
    let r = s.reset_request(IP, &request(ALICE.email)).unwrap();
    assert!(r.mail.is_none());
}

#[test]
fn a_replaced_pending_registration_takes_its_reset_links_with_it() {
    let s = server();
    s.register(IP, &ALICE.register_request()).unwrap();
    let mail = mail_for(&s, &ALICE);
    // A new registration for the same address replaces the pending record (SPEC §9.1 step 6).
    let mut again = BOB.register_request();
    again.email = ALICE.email.to_owned();
    assert!(s.register(IP, &again).unwrap().created.is_some());
    let e = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ResetAccountGone);
    // The token was consumed anyway.
    let e = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownResetToken);
}

#[test]
fn reset_mails_are_capped_per_address_per_hour_and_one_use_ends_every_link() {
    let s = server();
    register_active(&s, &ALICE);
    register_active(&s, &BOB);
    let mails: Vec<ResetMail> = (0..RESET_MAILS_PER_WINDOW)
        .map(|_| mail_for(&s, &ALICE))
        .collect();
    // Over the cap: still 202, no token, no mail.
    for _ in 0..3 {
        let r = s.reset_request(IP, &request(ALICE.email)).unwrap();
        assert!(r.mail.is_none());
    }
    // The cap is per address: Bob is unaffected.
    mail_for(&s, &BOB);

    // Every issued link is live; using one ends the others (single use per address).
    s.reset_complete(&complete(&mails[1], &ALICE_NEW)).unwrap();
    for m in [&mails[0], &mails[2]] {
        let e = s.reset_complete(&complete(m, &ALICE)).unwrap_err();
        assert_eq!(auth_fault(e), AuthFault::UnknownResetToken);
    }
    // Still capped until the window ends, then a new one opens.
    s.clock().advance(RESET_MAIL_WINDOW_SECS - 1);
    assert!(
        s.reset_request(IP, &request(ALICE.email))
            .unwrap()
            .mail
            .is_none()
    );
    s.clock().advance(1);
    mail_for(&s, &ALICE);
}

#[test]
fn reset_request_has_its_own_per_ip_bucket() {
    let rate = unsaid_server::IpRateConfig::new(2, 60).unwrap();
    let s = server_with(config(), InMemoryRateLimiter::new(rate));
    s.reset_request(IP, &request("a@example.com")).unwrap();
    s.reset_request(IP, &request("b@example.com")).unwrap();
    let e = s.reset_request(IP, &request("c@example.com")).unwrap_err();
    assert_eq!(e.status(), 429);
    // Other endpoints keep their own buckets.
    s.login_start(IP, &ALICE.start_request()).unwrap();
}

#[test]
fn the_replacement_is_a_compare_and_swap_on_record_rev() {
    let s = server();
    register_active(&s, &ALICE);
    let r = record(&s, &ALICE.username);
    let new = NewRecord {
        salt: ALICE_NEW.salt,
        kdf: ALICE_NEW.kdf,
        public_key: ALICE_NEW.pk,
    };
    let now = Timestamp::from_unix_seconds(T0 + 5).unwrap();
    let users = s.users();
    assert!(
        !users
            .reset_credentials(&r.user_id, r.record_rev + 1, &new, now)
            .unwrap()
    );
    assert!(
        users
            .reset_credentials(&r.user_id, r.record_rev, &new, now)
            .unwrap()
    );
    assert!(
        !users
            .reset_credentials(&r.user_id, r.record_rev, &new, now)
            .unwrap()
    );
    assert!(
        !users
            .reset_credentials(&UserId::from_bytes([9; 16]), 0, &new, now)
            .unwrap()
    );
}

/// A user store that locks the account (bumping `record_rev`) between the read and the swap.
struct LockBeforeSwap(InMemoryUserStore);

impl UserStore for LockBeforeSwap {
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError> {
        self.0.find_by_username(username)
    }
    fn find_by_user_id(&self, user_id: &UserId) -> Result<Option<UserRecord>, BackendError> {
        self.0.find_by_user_id(user_id)
    }
    fn register_pending(
        &self,
        record: UserRecord,
        pending: PendingVerification,
        now: Timestamp,
    ) -> Result<RegisterOutcome, BackendError> {
        self.0.register_pending(record, pending, now)
    }
    fn activate(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.0.activate(token_hash, now)
    }
    fn lock(&self, username: &NormalizedUsername, now: Timestamp) -> Result<(), BackendError> {
        self.0.lock(username, now)
    }
    fn swap_credentials(
        &self,
        username: &NormalizedUsername,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.0.swap_credentials(username, expected_rev, new, now)
    }
    fn issue_reset(
        &self,
        email: &NormalizedEmail,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<ResetIssue, BackendError> {
        self.0.issue_reset(email, pending, now)
    }
    fn issue_unlock(
        &self,
        entry: UnlockEntry<'_>,
        pending: PendingReset,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.0.issue_unlock(entry, pending, now)
    }
    fn consume_reset(
        &self,
        token_hash: &VerificationTokenHash,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.0.consume_reset(token_hash, now)
    }
    fn reset_credentials(
        &self,
        user_id: &UserId,
        expected_rev: u64,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        if let Some(r) = self.0.find_by_user_id(user_id)? {
            self.0.lock(&r.username, now)?;
        }
        self.0.reset_credentials(user_id, expected_rev, new, now)
    }

    fn set_upgrade_token(
        &self,
        username: &NormalizedUsername,
        pending: PendingUpgrade,
        now: Timestamp,
    ) -> Result<bool, BackendError> {
        self.0.set_upgrade_token(username, pending, now)
    }

    fn upgrade_legacy(
        &self,
        username: &NormalizedUsername,
        token_hash: &VerificationTokenHash,
        new: &NewRecord,
        now: Timestamp,
    ) -> Result<Option<UserId>, BackendError> {
        self.0.upgrade_legacy(username, token_hash, new, now)
    }
}

#[test]
fn a_lost_swap_is_409_and_the_token_stays_consumed() {
    let s = Server::new(
        config(),
        ServerSecret::from_bytes([0x42; 32]),
        LockBeforeSwap(InMemoryUserStore::new()),
        InMemoryChallengeStore::new(),
        ManualClock::new(Timestamp::from_unix_seconds(T0).unwrap()),
        common::NoRateLimit,
    );
    let reg = s.register(IP, &ALICE.register_request()).unwrap();
    s.verify(&common::verify_request(&reg.mail)).unwrap();
    let mail = mail_for(&s, &ALICE);
    let e = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap_err();
    assert_eq!(e, ServerError::Conflict);
    let after = record(&s, &ALICE.username);
    assert_eq!(after.status, Status::Locked);
    assert_ne!(after.public_key, Some(ALICE_NEW.pk));
    let e = s.reset_complete(&complete(&mail, &ALICE_NEW)).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownResetToken);
}

/// `Clock::now` without the `Result`, for test brevity.
trait NowTs {
    fn now_ts(&self) -> Timestamp;
}

impl NowTs for ManualClock {
    fn now_ts(&self) -> Timestamp {
        unsaid_server::Clock::now(self).unwrap()
    }
}
