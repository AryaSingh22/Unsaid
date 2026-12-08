//! Timing smoke test (S07 "Done when"; SPEC §10.2, §10.3): 1 000 runs each, medians within 10%.
//!
//! - `login/start` and `login/finish` for a real user (valid proof) vs an unknown user;
//! - `register` with a free username and email vs a taken email, and vs a taken username (D-050);
//! - `password/reset/request` for an account's address vs an unknown address (SPEC §10.3, D-052).
//!
//! Both run with the real [`InMemoryRateLimiter`] (S08): a per-IP rate too large to trip, and the
//! clock moved past the backoff cap every iteration. So the unknown user's counter keeps growing
//! past the lock threshold (a `UserStore::lock` call that finds no record) while the real user's
//! is cleared on each success, and registration resets or keeps the counter.
//!
//! A smoke test, not a side-channel proof: it catches a path that skips work (e.g. no dummy-key
//! verification for unknown users), not nanosecond leaks. Everything runs in one `#[test]`, so no
//! other test in this binary runs in parallel with the measurements. Runs alternate between the
//! two paths and the order flips every iteration, so drift affects both equally.

mod common;

use std::time::Instant;

use common::*;
use unsaid_server::{
    BACKOFF_CAP_SECS, Clock, InMemoryRateLimiter, IpRateConfig, LoginStartRequest,
    PasswordResetRequest, RESET_MAIL_WINDOW_SECS, RateLimiter, Status,
};

const RUNS: usize = 1_000;
const WARMUP: usize = 50;
const TOLERANCE_PERCENT: u128 = 10;

fn limited_server() -> TestServer<InMemoryRateLimiter> {
    let rate = IpRateConfig::new(u32::MAX, 1).unwrap();
    server_with(config(), InMemoryRateLimiter::new(rate))
}

fn median(mut v: Vec<u128>) -> u128 {
    v.sort_unstable();
    v[v.len() / 2]
}

fn check(what: &str, a_name: &str, a: Vec<u128>, b_name: &str, b: Vec<u128>) {
    let (ma, mb) = (median(a), median(b));
    let (lo, hi) = (ma.min(mb), ma.max(mb));
    let diff_percent = (hi - lo) * 100 / hi.max(1);
    eprintln!("{what}: median {a_name} {ma} ns, {b_name} {mb} ns, difference {diff_percent}%");
    assert!(
        (hi - lo) * 100 <= TOLERANCE_PERCENT * hi,
        "{what}: medians differ by {diff_percent}% (> {TOLERANCE_PERCENT}%): {a_name} {ma} ns, {b_name} {mb} ns"
    );
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, u128) {
    let t = Instant::now();
    let out = f();
    (out, t.elapsed().as_nanos())
}

#[test]
fn timing_smoke_test() {
    login_real_vs_unknown();
    register_free_vs_taken();
    reset_request_known_vs_unknown();
}

fn login_real_vs_unknown() {
    let server = limited_server();
    register_active(&server, &ALICE);
    // Same length and the same normalization work as "Alice" (one case mapping).
    let unknown = LoginStartRequest {
        username: "Carol".into(),
    };

    let mut start_real = Vec::with_capacity(RUNS);
    let mut start_unknown = Vec::with_capacity(RUNS);
    let mut finish_real = Vec::with_capacity(RUNS);
    let mut finish_unknown = Vec::with_capacity(RUNS);

    for i in 0..WARMUP + RUNS {
        server.clock().advance(BACKOFF_CAP_SECS);
        let real = || {
            let (start, t_start) =
                timed(|| server.login_start(IP, &ALICE.start_request()).unwrap());
            let req = ALICE.finish_request(&start, None);
            let (res, t_finish) = timed(|| server.login_finish(&req));
            assert!(res.is_ok());
            (t_start, t_finish)
        };
        let fake = || {
            let (start, t_start) = timed(|| server.login_start(IP, &unknown).unwrap());
            let req = unknown_finish_request("Carol", &start);
            let (res, t_finish) = timed(|| server.login_finish(&req));
            assert!(res.is_err());
            (t_start, t_finish)
        };
        let (r, u) = if i % 2 == 0 {
            let r = real();
            (r, fake())
        } else {
            let u = fake();
            (real(), u)
        };
        if i >= WARMUP {
            start_real.push(r.0);
            finish_real.push(r.1);
            start_unknown.push(u.0);
            finish_unknown.push(u.1);
        }
    }

    let carol = unsaid_core::normalize_username("Carol").unwrap();
    assert!(server.limiter().failures(&carol).unwrap() > 50);
    assert_eq!(server.limiter().failures(&ALICE.username).unwrap(), 0);
    check("login/start", "real", start_real, "unknown", start_unknown);
    check(
        "login/finish",
        "real",
        finish_real,
        "unknown",
        finish_unknown,
    );
}

fn register_free_vs_taken() {
    let server = limited_server();
    // The taken name has the same length and character mix as the free ones. It is active, so
    // the same name and email is "email taken" (D-050), and the same name with a fresh email is
    // "username taken".
    let mut taken = ALICE.register_request();
    taken.username = "user-taken-000000".into();
    taken.email = "someone-000000@example.com".into();
    assert!(server.register(IP, &taken).unwrap().created.is_some());
    let taken_norm = unsaid_core::normalize_username(&taken.username).unwrap();
    assert!(
        server
            .users()
            .set_status(&taken_norm, Status::Active)
            .unwrap()
    );
    let mut name_only = taken.clone();
    name_only.email = "someone-999999@example.com".into();
    // Counters exist for every kind of name, so the reset lookup hits on all paths.
    let now = server.clock().now().unwrap();
    server.limiter().begin_attempt(&taken_norm, now).unwrap();

    let mut free_t = Vec::with_capacity(RUNS);
    let mut email_t = Vec::with_capacity(RUNS);
    let mut name_t = Vec::with_capacity(RUNS);
    for i in 0..WARMUP + RUNS {
        let mut free = ALICE.register_request();
        free.username = format!("user-fresh-{i:06}");
        free.email = format!("someone-{:06}@example.com", i + 1);
        let free_norm = unsaid_core::normalize_username(&free.username).unwrap();
        server.limiter().begin_attempt(&free_norm, now).unwrap();
        let run = |req: &unsaid_server::RegisterRequest, created: bool| {
            let (r, t) = timed(|| server.register(IP, req).unwrap());
            assert_eq!(r.created.is_some(), created);
            t
        };
        // Rotate the order every iteration, so drift affects all three paths equally.
        let mut times = [0u128; 3];
        for k in 0..3 {
            let which = (i + k) % 3;
            times[which] = match which {
                0 => run(&free, true),
                1 => run(&taken, false),
                _ => run(&name_only, false),
            };
        }
        if i >= WARMUP {
            free_t.push(times[0]);
            email_t.push(times[1]);
            name_t.push(times[2]);
        }
    }
    assert_eq!(server.limiter().failures(&taken_norm).unwrap(), 1);
    check("register", "free", free_t.clone(), "email taken", email_t);
    check("register", "free", free_t, "username taken", name_t);
}

fn reset_request_known_vs_unknown() {
    let server = limited_server();
    register_active(&server, &ALICE);
    // Same length and the same normalization work as Alice's address.
    let known = PasswordResetRequest {
        email: "Alice@example.com".into(),
    };
    let unknown = PasswordResetRequest {
        email: "Carol@example.com".into(),
    };
    let mut known_t = Vec::with_capacity(RUNS);
    let mut unknown_t = Vec::with_capacity(RUNS);
    for i in 0..WARMUP + RUNS {
        // A fresh mail window every iteration, so the known address is never capped.
        server.clock().advance(RESET_MAIL_WINDOW_SECS);
        let run = |req: &PasswordResetRequest, mailed: bool| {
            let (r, t) = timed(|| server.reset_request(IP, req).unwrap());
            assert_eq!(r.mail.is_some(), mailed);
            t
        };
        let (k, u) = if i % 2 == 0 {
            let k = run(&known, true);
            (k, run(&unknown, false))
        } else {
            let u = run(&unknown, false);
            (run(&known, true), u)
        };
        if i >= WARMUP {
            known_t.push(k);
            unknown_t.push(u);
        }
    }
    check(
        "password/reset/request",
        "known",
        known_t,
        "unknown",
        unknown_t,
    );
}
