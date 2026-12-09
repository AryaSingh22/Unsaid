//! `password/change/start` + `password/change` on the reference model (SPEC §9.3, S14).
//!
//! Session handling (revoking every session, a new token for the current one) belongs to the
//! transport and is tested in `packages/server/test/change.test.ts`.

mod common;

use std::sync::{Barrier, LazyLock};

use common::{
    ALICE, ALICE_WRONG_PASSWORD, BOB, Client, IP, config, register_active, server, server_with,
};
use unsaid_core::{NewRecord, NormalizedUsername, Purpose, Timestamp, normalize_username};
use unsaid_server::{
    AuthFault, BackendError, InMemoryChallengeStore, InMemoryRateLimiter, InMemoryUserStore,
    LoginStartResponse, ManualClock, NormalizedEmail, PasswordChangeStartRequest, PendingReset,
    PendingUpgrade, PendingVerification, RegisterOutcome, RequestFault, ResetIssue, Server,
    ServerError, ServerSecret, Status, UnlockEntry, UserId, UserRecord, UserStore,
    VerificationTokenHash,
};

/// Alice after a change: same username, new password, new salt.
static ALICE_NEW: LazyLock<Client> =
    LazyLock::new(|| common::client("Alice", "alice@example.com", "a brand new passphrase", 3));
/// A second candidate new password, for the race.
static ALICE_OTHER: LazyLock<Client> = LazyLock::new(|| {
    common::client(
        "Alice",
        "alice@example.com",
        "another brand new passphrase",
        4,
    )
});

fn auth_fault(e: ServerError) -> AuthFault {
    match e {
        ServerError::InvalidCredentials(f) => f,
        other => panic!("expected the uniform 401, got {other:?}"),
    }
}

fn start<U: UserStore, L: unsaid_server::RateLimiter>(
    s: &Server<U, InMemoryChallengeStore, ManualClock, L>,
    user: &NormalizedUsername,
) -> LoginStartResponse {
    s.password_change_start(user, &PasswordChangeStartRequest {})
        .unwrap()
}

fn record<L: unsaid_server::RateLimiter>(
    s: &common::TestServer<L>,
    user: &NormalizedUsername,
) -> UserRecord {
    s.users().find_by_username(user).unwrap().unwrap()
}

#[test]
fn change_swaps_the_record_and_only_the_new_password_logs_in() {
    let s = server();
    register_active(&s, &ALICE);
    let before = record(&s, &ALICE.username);

    let st = start(&s, &ALICE.username);
    // The login-start shape with the record's parameters (OQ-8).
    assert_eq!(
        (st.salt, st.kdf, st.mode),
        (before.salt.unwrap(), before.kdf.unwrap(), before.mode)
    );
    let done = s
        .password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap();
    assert_eq!(done.user_id, before.user_id);
    assert_eq!(
        serde_json::to_string(&done.response()).unwrap(),
        r#"{"status":"ok"}"#
    );

    let after = record(&s, &ALICE.username);
    assert_eq!(after.salt, Some(ALICE_NEW.salt));
    assert_eq!(after.public_key, Some(ALICE_NEW.pk));
    assert_eq!(after.record_rev, before.record_rev + 1);
    assert_eq!(after.status, Status::Active);
    assert_eq!(
        (after.user_id, &after.email),
        (before.user_id, &before.email)
    );

    // The old password no longer logs in; the new one does.
    let ls = s.login_start(IP, &ALICE.start_request()).unwrap();
    assert_eq!(ls.salt, ALICE_NEW.salt);
    let e = s
        .login_finish(&ALICE.finish_request(&ls, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
    let ls = s.login_start(IP, &ALICE.start_request()).unwrap();
    s.login_finish(&ALICE_NEW.finish_request(&ls, None))
        .unwrap();
}

#[test]
fn wrong_old_password_is_the_uniform_401_counted_and_changes_nothing() {
    let s = server_with(config(), InMemoryRateLimiter::default());
    register_active(&s, &ALICE);
    let before = record(&s, &ALICE.username);
    let st = start(&s, &ALICE.username);
    let e = s
        .password_change(
            &ALICE.username,
            &ALICE_WRONG_PASSWORD.change_request(&st, &ALICE_NEW),
        )
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
    assert_eq!(record(&s, &ALICE.username), before);
    // Every proof verification counts (SPEC §10.4): a stolen session gets no free guesses.
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 1);
    // The challenge is spent.
    let e = s
        .password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownChallenge);
    // A correct change clears the counter.
    let st = start(&s, &ALICE.username);
    s.password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap();
    assert_eq!(s.limiter().failures(&ALICE.username).unwrap(), 0);
}

#[test]
fn a_login_purpose_proof_is_rejected_for_change_and_challenges_do_not_cross() {
    let s = server();
    register_active(&s, &ALICE);
    let before = record(&s, &ALICE.username);

    // A login proof over a change challenge, carrying a valid `new`.
    let st = start(&s, &ALICE.username);
    let req = ALICE.change_request_with(&st, Purpose::Login, ALICE_NEW.new_payload(), None);
    let e = s.password_change(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // A change proof for one `new` record does not authorize another (ACTION, SPEC §8.1).
    let st = start(&s, &ALICE.username);
    let other = ALICE_OTHER.new_payload();
    let signed = ALICE_NEW.new_payload();
    let req = ALICE.change_request_with(
        &st,
        Purpose::ChangePassword(NewRecord {
            salt: signed.salt,
            kdf: signed.kdf,
            public_key: signed.public_key,
        }),
        other,
        None,
    );
    let e = s.password_change(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);

    // A login challenge cannot be used for a change …
    let ls = s.login_start(IP, &ALICE.start_request()).unwrap();
    let e = s
        .password_change(&ALICE.username, &ALICE.change_request(&ls, &ALICE_NEW))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
    // … nor a change challenge for a login.
    let st = start(&s, &ALICE.username);
    let e = s
        .login_finish(&ALICE.finish_request(&st, None))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::PurposeMismatch);
    // A change challenge issued for another user's session.
    register_active(&s, &BOB);
    let st = start(&s, &BOB.username);
    let e = s
        .password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UsernameMismatch);

    assert_eq!(record(&s, &ALICE.username), before);
}

#[test]
fn an_invalid_new_record_is_400_before_the_challenge_is_consumed() {
    let s = server();
    register_active(&s, &ALICE);
    let st = start(&s, &ALICE.username);
    let mut req = ALICE.change_request(&st, &ALICE_NEW);
    req.new.kdf.m_kib = 1024; // Below the window floor.
    let e = s.password_change(&ALICE.username, &req).unwrap_err();
    assert_eq!(e, ServerError::InvalidRequest(RequestFault::KdfOutOfWindow));
    // The challenge is still there: a correct request with it succeeds.
    s.password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap();
    // A malformed challenge id in a well-formed body is the uniform 401.
    let mut req = ALICE_NEW.change_request(&start(&s, &ALICE.username), &ALICE);
    req.challenge_id = "x".into();
    let e = s.password_change(&ALICE.username, &req).unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::MalformedChallengeId);
}

#[test]
fn inactive_or_missing_records_cannot_change() {
    let s = server();
    // No record for the session's user: start is the uniform 401.
    let ghost = normalize_username("ghost").unwrap();
    let e = s
        .password_change_start(&ghost, &PasswordChangeStartRequest {})
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::UnknownSessionUser);

    // A locked record answers start (as login/start does) but never changes.
    register_active(&s, &ALICE);
    let st = start(&s, &ALICE.username);
    s.users()
        .set_status(&ALICE.username, Status::Locked)
        .unwrap();
    let before = record(&s, &ALICE.username);
    let e = s
        .password_change(&ALICE.username, &ALICE.change_request(&st, &ALICE_NEW))
        .unwrap_err();
    assert_eq!(auth_fault(e), AuthFault::ProofRejected);
    assert_eq!(record(&s, &ALICE.username), before);
}

#[test]
fn the_swap_is_a_compare_and_swap_on_record_rev() {
    let users = InMemoryUserStore::new();
    let s = server();
    register_active(&s, &ALICE);
    let r = record(&s, &ALICE.username);
    let new = NewRecord {
        salt: ALICE_NEW.salt,
        kdf: ALICE_NEW.kdf,
        public_key: ALICE_NEW.pk,
    };
    let now = Timestamp::from_unix_seconds(common::T0 + 5).unwrap();
    assert!(
        !s.users()
            .swap_credentials(&ALICE.username, r.record_rev + 1, &new, now)
            .unwrap()
    );
    assert!(
        s.users()
            .swap_credentials(&ALICE.username, r.record_rev, &new, now)
            .unwrap()
    );
    // The same expected rev again: lost.
    assert!(
        !s.users()
            .swap_credentials(&ALICE.username, r.record_rev, &new, now)
            .unwrap()
    );
    let after = record(&s, &ALICE.username);
    assert_eq!(after.record_rev, r.record_rev + 1);
    assert_eq!(after.updated_at, now);
    // A missing record never swaps.
    assert!(
        !users
            .swap_credentials(&ALICE.username, 0, &new, now)
            .unwrap()
    );
}

/// A user store whose swaps wait until `n` callers have arrived, so concurrent changes both
/// verify against the same `record_rev` before either swaps.
struct RacingStore {
    inner: InMemoryUserStore,
    barrier: Barrier,
}

impl UserStore for RacingStore {
    fn find_by_username(
        &self,
        username: &NormalizedUsername,
    ) -> Result<Option<UserRecord>, BackendError> {
        self.inner.find_by_username(username)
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
        self.barrier.wait();
        self.inner
            .swap_credentials(username, expected_rev, new, now)
    }

    fn find_by_user_id(&self, user_id: &UserId) -> Result<Option<UserRecord>, BackendError> {
        self.inner.find_by_user_id(user_id)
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
fn concurrent_changes_one_wins_the_other_is_409() {
    let s = Server::new(
        config(),
        ServerSecret::from_bytes([0x42; 32]),
        RacingStore {
            inner: InMemoryUserStore::new(),
            barrier: Barrier::new(2),
        },
        InMemoryChallengeStore::new(),
        ManualClock::new(Timestamp::from_unix_seconds(common::T0).unwrap()),
        common::NoRateLimit,
    );
    let reg = s.register(IP, &ALICE.register_request()).unwrap();
    s.verify(&common::verify_request(&reg.mail)).unwrap();
    let before = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();

    let a = ALICE.change_request(&start(&s, &ALICE.username), &ALICE_NEW);
    let b = ALICE.change_request(&start(&s, &ALICE.username), &ALICE_OTHER);
    let (ra, rb) = std::thread::scope(|t| {
        let ha = t.spawn(|| s.password_change(&ALICE.username, &a));
        let hb = t.spawn(|| s.password_change(&ALICE.username, &b));
        (ha.join().unwrap(), hb.join().unwrap())
    });
    let after = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(after.record_rev, before.record_rev + 1, "exactly one swap");
    match (ra, rb) {
        (Ok(_), Err(ServerError::Conflict)) => assert_eq!(after.public_key, Some(ALICE_NEW.pk)),
        (Err(ServerError::Conflict), Ok(_)) => assert_eq!(after.public_key, Some(ALICE_OTHER.pk)),
        other => panic!("expected one success and one 409, got {other:?}"),
    }
    assert_eq!(ServerError::Conflict.status(), 409);
    assert_eq!(
        serde_json::to_string(&ServerError::Conflict.body().unwrap()).unwrap(),
        r#"{"error":"conflict"}"#
    );
}
