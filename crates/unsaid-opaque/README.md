# unsaid-opaque

OPAQUE mode of [Unsaid](https://github.com/AryaSingh22/Unsaid): a thin wrapper around
[`opaque-ke`](https://crates.io/crates/opaque-ke) 4.0.1 with Unsaid's Ristretto255 + Argon2id
ciphersuite, client and server state machines, and dummy records for unknown users. It contains
no OPAQUE code of its own.

> **Pre-1.0.** Unsaid has had internal reviews but no third-party audit. Read
> [`docs/security.md`](https://github.com/AryaSingh22/Unsaid/blob/main/docs/security.md)
> (what it protects, what it does not, known limitations) before using it.

Licensed under either of MIT or Apache-2.0, at your option.
