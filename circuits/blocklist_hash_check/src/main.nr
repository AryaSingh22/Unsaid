//! Test-only program for the S29 cross-check (D-082): returns the `blocklist_hash` library's
//! values so `tools/blocklist/test/crosscheck.test.ts` can compare them, through NoirJS, with
//! the builder's bb.js hashing. Never proven or deployed.

use blocklist_hash::{MAX_PW_LEN, node_hash, password_hash};

/// Returns `[password_hash(pw, len), node_hash(left, right)]`.
fn main(pw: [u8; MAX_PW_LEN], len: u32, left: Field, right: Field) -> pub [Field; 2] {
    [password_hash(pw, len), node_hash(left, right)]
}
