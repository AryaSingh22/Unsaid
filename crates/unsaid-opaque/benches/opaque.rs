//! Criterion benchmarks of OPAQUE (Mode 3, SPEC §11) per side (S21; SPEC §17 "OPAQUE login
//! server cost: measured and published"). Modes 1 / wrap / bcrypt are in
//! `crates/unsaid-core/benches/modes.rs`; docs/benchmarks.md has both.
//!
//! - `mode3/client_login`: `client_login_start` + `client_login_finish` (OPRF blind, the
//!   `kdf_v1` Argon2id KSF, envelope, server MAC check, KE3). The server's step is done untimed.
//! - `mode3/server_login_start/{known,unknown}`: `/opaque/login/start`'s OPAQUE step, with the
//!   record and with opaque-ke's dummy (SPEC §10.2): the two should cost the same.
//! - `mode3/server_login_finish`: `/opaque/login/finish`'s step: load the stored login state,
//!   check the client MAC. A server login is `server_login_start/known` + this.
//! - `mode3/client_register`, `mode3/server_register`: one registration per side.
//!
//! Run: `cargo bench -p unsaid-opaque --bench opaque`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use rand_core::OsRng;
use unsaid_opaque::{
    OpaqueRecord, OpaqueServer, OpaqueServerSetup, RegistrationKey, ServerLoginState,
    client_login_finish, client_login_start, client_register_finish, client_register_start,
};

// Public benchmark inputs, not secrets.
const REALM: &str = "example.com";
const USER: &str = "alice";
const PW: &[u8] = b"correct horse battery staple";

fn register(server: &OpaqueServer) -> OpaqueRecord {
    let start = client_register_start(&mut OsRng, PW).unwrap();
    let response = server
        .register_start(USER, RegistrationKey::Account, &start.message)
        .unwrap();
    let upload =
        client_register_finish(&mut OsRng, start.state, PW, REALM, USER, &response).unwrap();
    server.register_finish(&upload).unwrap()
}

fn bench_login(c: &mut Criterion) {
    let server = OpaqueServer::new(OpaqueServerSetup::generate(&mut OsRng), REALM).unwrap();
    let record = register(&server);

    let mut group = c.benchmark_group("mode3");
    group.sample_size(10);
    group.bench_function("client_login", |b| {
        b.iter_custom(|iters| {
            let mut total = std::time::Duration::ZERO;
            for _ in 0..iters {
                let t0 = std::time::Instant::now();
                let start = client_login_start(&mut OsRng, black_box(PW)).unwrap();
                total += t0.elapsed();
                let s = server
                    .login_start(&mut OsRng, USER, Some(&record), &start.message)
                    .unwrap();
                let t1 = std::time::Instant::now();
                let fin = client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message)
                    .unwrap();
                total += t1.elapsed();
                black_box(fin);
            }
            total
        })
    });
    group.bench_function("client_register", |b| {
        b.iter_custom(|iters| {
            let mut total = std::time::Duration::ZERO;
            for _ in 0..iters {
                let t0 = std::time::Instant::now();
                let start = client_register_start(&mut OsRng, black_box(PW)).unwrap();
                total += t0.elapsed();
                let response = server
                    .register_start(USER, RegistrationKey::Account, &start.message)
                    .unwrap();
                let t1 = std::time::Instant::now();
                let upload =
                    client_register_finish(&mut OsRng, start.state, PW, REALM, USER, &response)
                        .unwrap();
                total += t1.elapsed();
                black_box(upload);
            }
            total
        })
    });
    group.finish();

    // Server side. The client's steps run Argon2id, so they are done once, outside the timing:
    // both server steps are stateless in their inputs, and the login state round-trips through
    // bytes exactly as it does through the challenge store (D-063).
    let mut group = c.benchmark_group("mode3");
    let request = client_login_start(&mut OsRng, PW).unwrap().message;
    for (name, rec) in [("known", Some(&record)), ("unknown", None)] {
        group.bench_function(format!("server_login_start/{name}"), |b| {
            b.iter(|| {
                server
                    .login_start(&mut OsRng, USER, rec, black_box(&request))
                    .unwrap()
            })
        });
    }
    let start = client_login_start(&mut OsRng, PW).unwrap();
    let s = server
        .login_start(&mut OsRng, USER, Some(&record), &start.message)
        .unwrap();
    let fin = client_login_finish(&mut OsRng, start.state, PW, REALM, USER, &s.message).unwrap();
    let state = s.state.to_bytes();
    group.bench_function("server_login_finish", |b| {
        b.iter(|| {
            let st = ServerLoginState::from_bytes(black_box(&state)).unwrap();
            server
                .login_finish(st, USER, black_box(&fin.message))
                .unwrap()
        })
    });
    let reg = client_register_start(&mut OsRng, PW).unwrap();
    let response = server
        .register_start(USER, RegistrationKey::Account, &reg.message)
        .unwrap();
    let upload = client_register_finish(&mut OsRng, reg.state, PW, REALM, USER, &response).unwrap();
    group.bench_function("server_register", |b| {
        b.iter(|| {
            black_box(
                server
                    .register_start(USER, RegistrationKey::Account, black_box(&reg.message))
                    .unwrap(),
            );
            server.register_finish(black_box(&upload)).unwrap()
        })
    });
    group.finish();
}

criterion_group!(benches, bench_login);
criterion_main!(benches);
