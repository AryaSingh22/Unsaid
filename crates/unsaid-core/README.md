# unsaid-core

Core of [Unsaid](https://github.com/AryaSingh22/Unsaid), zero-knowledge password authentication:
the client proves it knows the password instead of sending it.

This crate holds the protocol primitives shared by client and server: strict encodings, RFC 8265
password normalization, Argon2id key derivation, the frozen v1 transcript, and Schnorr proofs over
Ristretto255 (prove and verify). The protocol is specified in
[`docs/protocol.md`](https://github.com/AryaSingh22/Unsaid/blob/main/docs/protocol.md).

The `deterministic-rng` and `insecure-demo` features exist for test vectors and the attack lab
only. Both refuse to compile without debug assertions and an explicit `--cfg` opt-in; never
enable them.

> **Pre-1.0.** Unsaid has had internal reviews but no third-party audit. Read
> [`docs/security.md`](https://github.com/AryaSingh22/Unsaid/blob/main/docs/security.md)
> (what it protects, what it does not, known limitations) before using it.

Licensed under either of MIT or Apache-2.0, at your option.
