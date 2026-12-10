# unsaid-server

Server state machine of [Unsaid](https://github.com/AryaSingh22/Unsaid), zero-knowledge password
authentication: registration, login challenges and equal-work verification of Schnorr proofs
from [`unsaid-core`](https://crates.io/crates/unsaid-core), with uniform failures for unknown
users, plus the storage, rate-limit and clock traits a deployment implements.

Most applications use the Express router `@unsaid/server` instead, which runs this crate through
WebAssembly.

> **Pre-1.0.** Unsaid has had internal reviews but no third-party audit. Read
> [`docs/security.md`](https://github.com/AryaSingh22/Unsaid/blob/main/docs/security.md)
> (what it protects, what it does not, known limitations) before using it.

Licensed under either of MIT or Apache-2.0, at your option.
