//! Timing smoke test (S07 "Done when"; SPEC §10.2, §10.3): 1 000 runs each, medians within 10%.
//!
//! - `login/start` and `login/finish` for a real user (valid proof) vs an unknown user;
//! - `register` with a free username vs a taken one.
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
    BACKOFF_CAP_SECS, Clock, InMemoryRateLimiter, IpRateConfig, LoginStartRequest, RateLimiter,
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
    // The taken name has the same length and character mix as the free ones.
    let mut taken = ALICE.register_request();
    taken.username = "user-taken-000000".into();
    taken.email = "someone-000000@example.com".into();
    assert!(server.register(IP, &taken).unwrap().created.is_some());
    // Counters exist for both kinds of name, so the reset lookup hits on both paths.
    let now = server.clock().now().unwrap();
    let taken_norm = unsaid_core::normalize_username(&taken.username).unwrap();
    server.limiter().begin_attempt(&taken_norm, now).unwrap();

    let mut free_t = Vec::with_capacity(RUNS);
    let mut taken_t = Vec::with_capacity(RUNS);
    for i in 0..WARMUP + RUNS {
        let mut free = ALICE.register_request();
        free.username = format!("user-fresh-{i:06}");
        free.email = format!("someone-{i:06}@example.com");
        let free_norm = unsaid_core::normalize_username(&free.username).unwrap();
        server.limiter().begin_attempt(&free_norm, now).unwrap();
        let run_free = || {
            let (r, t) = timed(|| server.register(IP, &free).unwrap());
            assert!(r.created.is_some());
            t
        };
        let run_taken = || {
            let (r, t) = timed(|| server.register(IP, &taken).unwrap());
            assert!(r.created.is_none());
            t
        };
        let (f, k) = if i % 2 == 0 {
            let f = run_free();
            (f, run_taken())
        } else {
            let k = run_taken();
            (run_free(), k)
        };
        if i >= WARMUP {
            free_t.push(f);
            taken_t.push(k);
        }
    }
    assert_eq!(server.limiter().failures(&taken_norm).unwrap(), 1);
    check("register", "free", free_t, "taken", taken_t);
}
