//! S08 "Done when": rate limiting and lockout (SPEC §10.4) through the real `Server` with the
//! real `InMemoryRateLimiter` and a manual clock. Every threshold is covered: no backoff below 5
//! failures, 1 s at 5, doubling to the 15-minute cap, the lock at 50, the per-IP bucket edges,
//! and the resets (success, registration of a new record). A locked account rejects even a
//! correct proof.

mod common;

use std::net::IpAddr;

use common::*;
use unsaid_core::normalize_username;
use unsaid_server::{
    BACKOFF_CAP_SECS, Clock, InMemoryRateLimiter, IpRateConfig, LOCK_AFTER_FAILURES,
    LoginStartRequest, ServerError, Status, UserStore, backoff_secs,
};

type Limited = TestServer<InMemoryRateLimiter>;

/// Per-account tests: a per-IP rate too large to trip, so only the account limits act.
fn account_server() -> Limited {
    server_with(
        config(),
        InMemoryRateLimiter::new(IpRateConfig::new(u32::MAX, 1).unwrap()),
    )
}

/// Per-IP tests: SPEC §10.4's default rate, 30 per minute.
fn ip_server() -> Limited {
    server_with(config(), InMemoryRateLimiter::default())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    /// The uniform 401.
    Unauthorized,
    /// 429 with this `Retry-After`.
    Limited(u64),
}

/// Maps a result to an [`Outcome`], checking that 401 and 429 have their exact wire form.
fn outcome<T>(r: Result<T, ServerError>) -> Outcome {
    let Err(e) = r else {
        return Outcome::Ok;
    };
    let body = serde_json::to_string(&e.body().unwrap()).unwrap();
    match e.status() {
        401 => {
            assert_eq!(body, r#"{"error":"invalid_credentials"}"#);
            assert_eq!(e.retry_after_secs(), None);
            Outcome::Unauthorized
        }
        429 => {
            assert_eq!(body, r#"{"error":"rate_limited"}"#);
            Outcome::Limited(e.retry_after_secs().unwrap())
        }
        other => panic!("unexpected {other}: {e:?}"),
    }
}

/// A full start + finish for `client`, at the current time.
fn login(s: &Limited, client: &Client) -> Outcome {
    let start = s.login_start(IP, &client.start_request()).unwrap();
    outcome(s.login_finish(&client.finish_request(&start, None)))
}

/// A full start + finish for an unknown username.
fn login_unknown(s: &Limited, typed: &str) -> Outcome {
    let start = s
        .login_start(
            IP,
            &LoginStartRequest {
                username: typed.to_owned(),
            },
        )
        .unwrap();
    outcome(s.login_finish(&unknown_finish_request(typed, &start)))
}

fn failures(s: &Limited, typed: &str) -> u32 {
    s.limiter()
        .failures(&normalize_username(typed).unwrap())
        .unwrap()
}

fn status(s: &Limited, client: &Client) -> Status {
    s.users()
        .find_by_username(&client.username)
        .unwrap()
        .unwrap()
        .status
}

/// Fails as `typed` until the counter reaches `n`, waiting out each backoff exactly.
fn fail_until(s: &Limited, typed: &str, n: u32, attempt: impl Fn() -> Outcome) {
    while failures(s, typed) < n {
        s.clock().advance(backoff_secs(failures(s, typed)));
        assert_eq!(attempt(), Outcome::Unauthorized);
    }
}

// ---- per-account backoff ----

#[test]
fn backoff_schedule_covers_every_threshold() {
    let s = account_server();
    register_active(&s, &ALICE);
    // Failures 1–4: no backoff at all, even within the same second.
    for n in 1..=4 {
        assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
        assert_eq!(failures(&s, "alice"), n);
    }
    // The 5th failure starts backoff.
    assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    // After n failures the wait is 1, 2, 4, … 512 s, then the 15-minute cap.
    let schedule: [(u32, u64); 16] = [
        (5, 1),
        (6, 2),
        (7, 4),
        (8, 8),
        (9, 16),
        (10, 32),
        (11, 64),
        (12, 128),
        (13, 256),
        (14, 512),
        (15, 900),
        (16, 900),
        (17, 900),
        (18, 900),
        (19, 900),
        (20, 900),
    ];
    for (n, wait) in schedule {
        assert_eq!(failures(&s, "alice"), n);
        assert_eq!(backoff_secs(n), wait);
        // Immediately: refused with the full wait, and a correct proof is not verified either.
        assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Limited(wait));
        assert_eq!(login(&s, &ALICE), Outcome::Limited(wait));
        // One second short: still refused.
        s.clock().advance(wait - 1);
        assert_eq!(login(&s, &ALICE), Outcome::Limited(1));
        // On time: verified (and failed) again.
        s.clock().advance(1);
        assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    }
    assert_eq!(failures(&s, "alice"), 21);
    assert_eq!(status(&s, &ALICE), Status::Active);
}

#[test]
fn refused_attempts_are_not_counted() {
    let s = account_server();
    register_active(&s, &ALICE);
    fail_until(&s, "alice", 5, || login(&s, &ALICE_WRONG_PASSWORD));
    for _ in 0..100 {
        assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Limited(1));
    }
    assert_eq!(failures(&s, "alice"), 5, "refusals are not verifications");
    s.clock().advance(1);
    assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Limited(2));
}

#[test]
fn success_resets_the_counter() {
    let s = account_server();
    register_active(&s, &ALICE);
    fail_until(&s, "alice", 7, || login(&s, &ALICE_WRONG_PASSWORD));
    assert_eq!(login(&s, &ALICE), Outcome::Limited(4));
    s.clock().advance(4);
    assert_eq!(login(&s, &ALICE), Outcome::Ok);
    assert_eq!(failures(&s, "alice"), 0);
    // A fresh run of failures: four free ones, backoff from the fifth.
    for _ in 0..5 {
        assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    }
    assert_eq!(login(&s, &ALICE), Outcome::Limited(1));
}

/// SPEC §10.4: "Parallel requests with pre-fetched challenges cannot bypass backoff."
#[test]
fn parallel_finishes_with_prefetched_challenges_cannot_bypass_backoff() {
    let s = account_server();
    register_active(&s, &ALICE);
    let reqs: Vec<_> = (0..20)
        .map(|_| {
            let start = s.login_start(IP, &ALICE.start_request()).unwrap();
            ALICE_WRONG_PASSWORD.finish_request(&start, None)
        })
        .collect();
    let server = &s;
    let outcomes: Vec<Outcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = reqs
            .iter()
            .map(|req| scope.spawn(move || outcome(server.login_finish(req))))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let verified = outcomes
        .iter()
        .filter(|o| **o == Outcome::Unauthorized)
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| **o == Outcome::Limited(1))
        .count();
    // Exactly the 5 free attempts were verified; everything else hit the 1 s backoff.
    assert_eq!((verified, refused), (5, 15), "{outcomes:?}");
    assert_eq!(failures(&s, "alice"), 5);
}

// ---- lockout ----

#[test]
fn lock_at_50_failures_rejects_even_a_correct_proof() {
    let s = account_server();
    register_active(&s, &ALICE);
    fail_until(&s, "alice", LOCK_AFTER_FAILURES - 1, || {
        login(&s, &ALICE_WRONG_PASSWORD)
    });
    let before = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(before.status, Status::Active, "49 failures do not lock");
    assert_eq!(before.record_rev, 1, "verification bumped it once");

    // The 50th failure locks the record.
    s.clock().advance(BACKOFF_CAP_SECS);
    assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    let locked = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!(locked.status, Status::Locked);
    assert_eq!(locked.record_rev, 2, "a lock invalidates in-flight swaps");
    assert_eq!(locked.updated_at, s.clock().now().unwrap());

    // Backoff stays at the cap; once it has passed, a correct proof is verified and still fails.
    assert_eq!(login(&s, &ALICE), Outcome::Limited(BACKOFF_CAP_SECS));
    s.clock().advance(BACKOFF_CAP_SECS);
    assert_eq!(login(&s, &ALICE), Outcome::Unauthorized);
    assert_eq!(
        failures(&s, "alice"),
        51,
        "a locked login never resets the counter"
    );
    assert_eq!(status(&s, &ALICE), Status::Locked);
    // Further failures leave the record as it is.
    s.clock().advance(BACKOFF_CAP_SECS);
    assert_eq!(login(&s, &ALICE_WRONG_PASSWORD), Outcome::Unauthorized);
    let after = s
        .users()
        .find_by_username(&ALICE.username)
        .unwrap()
        .unwrap();
    assert_eq!((after.status, after.record_rev), (Status::Locked, 2));
}

#[test]
fn the_lock_counts_failures_not_attempts() {
    let s = account_server();
    register_active(&s, &ALICE);
    fail_until(&s, "alice", LOCK_AFTER_FAILURES - 1, || {
        login(&s, &ALICE_WRONG_PASSWORD)
    });
    // The 50th attempt is correct: it succeeds and clears the counter.
    s.clock().advance(BACKOFF_CAP_SECS);
    assert_eq!(login(&s, &ALICE), Outcome::Ok);
    assert_eq!(status(&s, &ALICE), Status::Active);
    assert_eq!(failures(&s, "alice"), 0);
}

#[test]
fn only_active_records_are_locked() {
    let s = account_server();
    s.register(IP, &ALICE.register_request()).unwrap();
    let now = s.clock().now().unwrap();
    s.users().lock(&ALICE.username, now).unwrap();
    assert_eq!(status(&s, &ALICE), Status::PendingVerification);
    // No record: nothing happens, no error.
    s.users()
        .lock(&normalize_username("nobody").unwrap(), now)
        .unwrap();
}

// ---- unknown usernames ----

/// SPEC §10.4: limits apply to unknown usernames too, so they do not reveal existence. A known
/// name with wrong passwords and an unknown name see the same 401/429 sequence, with the same
/// `Retry-After`, through the lock threshold and past it.
#[test]
fn unknown_usernames_get_exactly_the_same_limits() {
    let s = account_server();
    register_active(&s, &ALICE);
    for _ in 0..60 {
        let known = login(&s, &ALICE_WRONG_PASSWORD);
        let unknown = login_unknown(&s, "mallory");
        assert_eq!(known, unknown);
        assert_eq!(known, Outcome::Unauthorized);
        // The retry that follows is the same too (no backoff for the first four).
        let known = login(&s, &ALICE_WRONG_PASSWORD);
        let unknown = login_unknown(&s, "mallory");
        assert_eq!(known, unknown);
        if let Outcome::Limited(wait) = known {
            s.clock().advance(wait);
        }
    }
    assert_eq!(failures(&s, "alice"), failures(&s, "mallory"));
    assert!(failures(&s, "alice") > LOCK_AFTER_FAILURES);
    assert_eq!(status(&s, &ALICE), Status::Locked);
    // A correct proof for the locked account looks exactly like a guess at an unknown name.
    s.clock().advance(BACKOFF_CAP_SECS);
    assert_eq!(login(&s, &ALICE), login_unknown(&s, "mallory"));
}

// ---- registration resets the counter (M14) ----

#[test]
fn registering_a_new_record_resets_its_counter() {
    let s = account_server();
    // Someone tries to pre-lock "bob" before Bob signs up: 50 failures on an unknown name.
    fail_until(&s, "bob", LOCK_AFTER_FAILURES, || login(&s, &BOB));
    assert_eq!(login(&s, &BOB), Outcome::Limited(BACKOFF_CAP_SECS));
    // Bob registers: a new record, a clean counter, and no lock.
    register_active(&s, &BOB);
    assert_eq!(failures(&s, "bob"), 0);
    assert_eq!(login(&s, &BOB), Outcome::Ok);
    assert_eq!(status(&s, &BOB), Status::Active);
}

#[test]
fn registering_a_taken_name_resets_nothing() {
    let s = account_server();
    register_active(&s, &ALICE);
    fail_until(&s, "alice", 7, || login(&s, &ALICE_WRONG_PASSWORD));
    let reg = s.register(IP, &ALICE.register_request()).unwrap();
    assert_eq!(reg.created, None);
    assert_eq!(failures(&s, "alice"), 7);
    assert_eq!(login(&s, &ALICE), Outcome::Limited(4));
}

// ---- per-IP token bucket ----

fn start_from(s: &Limited, ip: &str, typed: &str) -> Outcome {
    let ip: IpAddr = ip.parse().unwrap();
    outcome(s.login_start(
        ip,
        &LoginStartRequest {
            username: typed.to_owned(),
        },
    ))
}

fn register_from(s: &Limited, ip: &str) -> Outcome {
    outcome(s.register(ip.parse().unwrap(), &ALICE.register_request()))
}

#[test]
fn ip_bucket_allows_30_per_minute_then_429() {
    let s = ip_server();
    register_active(&s, &ALICE); // takes one `register` token from IP
    let a = "198.51.100.7";
    // 30 starts, known and unknown names mixed.
    for i in 0..30 {
        let name = if i % 2 == 0 { "alice" } else { "mallory" };
        assert_eq!(start_from(&s, a, name), Outcome::Ok, "start {i}");
    }
    let stored = s.challenges().len().unwrap();
    // The 31st: 429 with the time to the next token (one per 2 s), the same for any name, and
    // without storing a challenge.
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(2));
    assert_eq!(start_from(&s, a, "mallory"), Outcome::Limited(2));
    assert_eq!(s.challenges().len().unwrap(), stored);
    // The bucket is checked before the username: a bad one is 429 too, not 400.
    assert_eq!(start_from(&s, a, ""), Outcome::Limited(2));
    // Refill: one token after 2 s, no more.
    s.clock().advance(1);
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(1));
    s.clock().advance(1);
    assert_eq!(start_from(&s, a, "alice"), Outcome::Ok);
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(2));
    // A long pause refills to the capacity, never above it.
    s.clock().advance(3_600);
    for _ in 0..30 {
        assert_eq!(start_from(&s, a, "alice"), Outcome::Ok);
    }
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(2));
}

#[test]
fn ip_buckets_are_per_endpoint_and_per_client() {
    let s = ip_server();
    let a = "198.51.100.7";
    for _ in 0..30 {
        assert_eq!(start_from(&s, a, "alice"), Outcome::Ok);
    }
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(2));
    // `register` has its own bucket.
    for _ in 0..30 {
        assert_eq!(register_from(&s, a), Outcome::Ok);
    }
    assert_eq!(register_from(&s, a), Outcome::Limited(2));
    // Another client is unaffected; IPv4-mapped IPv6 is the same client as IPv4.
    assert_eq!(start_from(&s, "198.51.100.8", "alice"), Outcome::Ok);
    assert_eq!(
        start_from(&s, "::ffff:198.51.100.7", "alice"),
        Outcome::Limited(2)
    );
    // `login/finish` has no per-IP bucket: a challenge fetched earlier still finishes.
}

#[test]
fn ipv6_clients_share_a_bucket_per_64() {
    let s = ip_server();
    for i in 0..30 {
        let ip = format!("2001:db8:aa:bb::{:x}", i + 1);
        assert_eq!(start_from(&s, &ip, "alice"), Outcome::Ok);
    }
    // Any other address in the same /64 is the same client.
    assert_eq!(
        start_from(&s, "2001:db8:aa:bb:ffff:ffff:ffff:ffff", "alice"),
        Outcome::Limited(2)
    );
    // The next /64 is not.
    assert_eq!(start_from(&s, "2001:db8:aa:bc::1", "alice"), Outcome::Ok);
}

#[test]
fn ip_rate_is_configurable() {
    let s = server_with(
        config(),
        InMemoryRateLimiter::new(IpRateConfig::new(3, 10).unwrap()),
    );
    let a = "203.0.113.9";
    for _ in 0..3 {
        assert_eq!(start_from(&s, a, "alice"), Outcome::Ok);
    }
    // One token per 10/3 s, so the next one is 4 s away (rounded up).
    assert_eq!(start_from(&s, a, "alice"), Outcome::Limited(4));
    s.clock().advance(4);
    assert_eq!(start_from(&s, a, "alice"), Outcome::Ok);
}

/// R3 I4, D-059: at most `REGISTRATION_MAILS_PER_WINDOW` registration mails per address per
/// hour, of every kind; the answer never changes; a new window mails again.
#[test]
fn registration_mail_is_capped_per_address_for_every_kind() {
    use unsaid_server::{REGISTRATION_MAIL_WINDOW_SECS, REGISTRATION_MAILS_PER_WINDOW};
    let server = account_server();
    register_active(&server, &ALICE);
    // `register_active` used one of Alice's slots (its verification mail).
    let mut taken = ALICE.register_request();
    taken.username = "someone-else".into();
    let mut sent = 1;
    for _ in 0..5 {
        // Alice's address: the "account exists" notice, until the cap.
        let r = server.register(IP, &taken).unwrap();
        assert_eq!(r.response(), unsaid_server::StatusBody::CHECK_EMAIL);
        assert_eq!(r.mail.is_some(), sent < REGISTRATION_MAILS_PER_WINDOW);
        sent += 1;
    }
    // Verification mails for a fresh address are capped the same way, while the pending record
    // is still replaced (D-050 rule 3).
    let mut fresh = ALICE.register_request();
    fresh.email = "fresh@example.com".into();
    for i in 0..5u32 {
        fresh.username = format!("fresh-{i}");
        let r = server.register(IP, &fresh).unwrap();
        assert!(r.created.is_some());
        assert_eq!(r.mail.is_some(), i < REGISTRATION_MAILS_PER_WINDOW);
    }
    // One second before the window ends, still capped; then mail flows again.
    server.clock().advance(REGISTRATION_MAIL_WINDOW_SECS - 1);
    assert!(server.register(IP, &taken).unwrap().mail.is_none());
    server.clock().advance(1);
    assert!(server.register(IP, &taken).unwrap().mail.is_some());
    // The fresh address's window has ended and can be dropped; Alice's new one stays.
    assert_eq!(
        server
            .limiter()
            .purge_ended_mail_windows(server.clock().now().unwrap())
            .unwrap(),
        1
    );
}
