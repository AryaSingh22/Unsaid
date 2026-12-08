//! Criterion benchmarks of one login per mode, client and server (S21; SPEC §17). Mode 3
//! (OPAQUE) is in `crates/unsaid-opaque/benches/opaque.rs`; docs/benchmarks.md has both.
//!
//! - `mode1/client_login`: what the client does for a Schnorr login: normalize, `kdf_v1`
//!   Argon2id + key, prove.
//! - `mode1/server_verify`: the server's proof check (SPEC §17 target ≤ 1 ms).
//! - `wrap/client_login/cost-N`: a `schnorr-bcrypt-wrap-v1` login (SPEC §9.6): bcrypt at the
//!   imported hash's cost, then `kdf_v1` Argon2id, then prove. Its server side is `mode1/server_verify`.
//! - `bcrypt/server_verify/cost-N`: the baseline a classic password server pays per login, one
//!   bcrypt hash and a constant-time compare (what `legacy/login` does, SPEC §9.6).
//!
//! Run: `cargo bench -p unsaid-core --bench modes`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use unsaid_core::{
    ChallengeId, KdfWindow, Mode, Nonce, ProofContext, Purpose, Salt, WEB_UNBOUND, bcrypt_digest,
    derive_keypair, derive_wrapped_keypair, kdf_v1, normalize_password, normalize_username, prove,
    verify,
};

// Public benchmark inputs, not secrets.
const PASSWORD: &str = "correct horse battery staple";
const REALM: &[u8] = b"example.com";
const BCRYPT_SALT: [u8; 16] = [9; 16];
const BCRYPT_COSTS: [u32; 2] = [10, 12];

fn context<'a>(user: &'a unsaid_core::NormalizedUsername, mode: Mode) -> ProofContext<'a> {
    ProofContext::new(
        Purpose::Login,
        REALM,
        user,
        mode,
        WEB_UNBOUND,
        ChallengeId::from_bytes([1; 16]),
        Nonce::from_bytes([2; 32]),
    )
    .unwrap()
}

fn bench_mode1(c: &mut Criterion) {
    let user = normalize_username("alice").unwrap();
    let salt = Salt::from_bytes([7; 16]);
    let kdf = kdf_v1();
    let window = KdfWindow::DEFAULT;

    let mut group = c.benchmark_group("mode1");
    group.sample_size(10);
    group.bench_function("client_login", |b| {
        b.iter(|| {
            let pw = normalize_password(black_box(PASSWORD)).unwrap();
            let (sk, pk) = derive_keypair(&pw, REALM, &user, &salt, &kdf, &window).unwrap();
            prove(&context(&user, Mode::SchnorrV1), &sk, &pk)
        })
    });
    group.finish();

    let pw = normalize_password(PASSWORD).unwrap();
    let (sk, pk) = derive_keypair(&pw, REALM, &user, &salt, &kdf, &window).unwrap();
    let ctx = context(&user, Mode::SchnorrV1);
    let proof = prove(&ctx, &sk, &pk);
    c.bench_function("mode1/server_verify", |b| {
        b.iter(|| verify(black_box(&ctx), black_box(&pk), black_box(&proof)).unwrap())
    });
}

fn bench_wrap_and_bcrypt(c: &mut Criterion) {
    let user = normalize_username("alice").unwrap();
    let salt = Salt::from_bytes([7; 16]);
    let kdf = kdf_v1();
    let window = KdfWindow::DEFAULT;

    let mut group = c.benchmark_group("wrap");
    group.sample_size(10);
    for cost in BCRYPT_COSTS {
        group.bench_function(format!("client_login/cost-{cost}"), |b| {
            b.iter(|| {
                let h = bcrypt_digest(black_box(PASSWORD.as_bytes()), cost, &BCRYPT_SALT).unwrap();
                let (sk, pk) =
                    derive_wrapped_keypair(&h, REALM, &user, &salt, &kdf, &window).unwrap();
                prove(&context(&user, Mode::SchnorrBcryptWrapV1), &sk, &pk)
            })
        });
    }
    group.finish();

    let mut group = c.benchmark_group("bcrypt");
    group.sample_size(10);
    // The 23 digest bytes a server decodes from the stored modular-crypt string. Any value does:
    // the compare is constant-time, so its cost does not depend on a match.
    let stored = [0x5A; 23];
    for cost in BCRYPT_COSTS {
        group.bench_function(format!("server_verify/cost-{cost}"), |b| {
            b.iter(|| {
                let h = bcrypt_digest(black_box(PASSWORD.as_bytes()), cost, &BCRYPT_SALT).unwrap();
                bool::from(h.ct_eq_bytes(black_box(&stored)))
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_mode1, bench_wrap_and_bcrypt);
criterion_main!(benches);
