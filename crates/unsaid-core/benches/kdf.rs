//! Criterion benchmark for `derive_keypair` with `kdf_v1` (card S04; SPEC §17 targets are
//! measured on devices in S12).
//!
//! Run: `cargo bench -p unsaid-core --bench kdf`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use unsaid_core::{
    KdfWindow, Salt, derive_keypair, kdf_v1, normalize_password, normalize_username,
};

fn bench_kdf_v1(c: &mut Criterion) {
    let pw = normalize_password("correct horse battery staple").unwrap();
    let salt = Salt::from_bytes([7; 16]);
    let kdf = kdf_v1();
    let window = KdfWindow::DEFAULT;
    let user = normalize_username("alice").unwrap();

    let mut group = c.benchmark_group("kdf");
    // One derivation takes tens of milliseconds; Criterion's minimum sample count keeps the run short.
    group.sample_size(10);
    group.bench_function("derive_keypair/kdf_v1", |b| {
        b.iter(|| {
            derive_keypair(
                black_box(&pw),
                black_box(b"example.com"),
                black_box(&user),
                black_box(&salt),
                black_box(&kdf),
                &window,
            )
        })
    });
    group.finish();
}

criterion_group!(benches, bench_kdf_v1);
criterion_main!(benches);
