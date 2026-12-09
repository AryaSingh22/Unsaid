# Post-quantum roadmap

SPEC §18 · threat model row 11 · D-016. Written 2026-12-10 for v0.1. **Unsaid v1 has no post-quantum
protection.** This page says what a quantum attacker gets, what v1 already does to make a later move possible,
and the conditions for adding a hybrid mode. The external work it points to changes quickly: re-check it before
acting on anything below.

---

## 1. What a quantum attacker gets from v1

"Quantum attacker" means someone with a cryptographically relevant quantum computer, which can solve discrete
logarithms in Ristretto255 (Shor's algorithm). Argon2id, SHA-512, HMAC and XChaCha20-Poly1305 are not broken by
that; at most a generic search speed-up applies.

| What the attacker holds | Mode 1/2 (Schnorr) | Mode 3 (OPAQUE) |
|---|---|---|
| A stored record (database dump, backup) | Recovers `x` from `X = x·G` directly, with no password guessing. `x` logs in as the user until the password changes. The password itself stays as hard to find as Argon2id makes it. | The record holds the client's AKE public key. The attacker recovers the matching private key and completes the key exchange as that user, without the password. |
| The server's public AKE key | — | Recovers the server's private key and impersonates the server to clients. |
| Recorded login traffic, TLS intact | Nothing: TLS hides it. | Nothing. |
| Recorded traffic of a TLS session whose key exchange is broken later ("harvest now, decrypt later") | Everything in it, as for a log of request bodies today: each login is an offline guessing oracle, and a registration, password change, reset or upgrade carries `X`, from which `x` follows. | The OPAQUE messages. From a blinded element and its evaluation the attacker can solve for the account's OPRF key, which turns the record into an offline guessing target. |

The table in SPEC §2.2 gives both modes ❌ for this attacker. Mode 3's advantage over Mode 1/2 (no offline
guessing without `ServerSetup`) rests on the same group and does not survive.

## 2. What helps today, and what does not

- **Post-quantum TLS** at the edge (a hybrid key exchange such as X25519 + ML-KEM, where your TLS stack and
  clients support it) closes the "harvest now, decrypt later" row. It is a deployment choice, outside Unsaid,
  and the most useful step available now.
- **Keeping the database and backups safe** matters more than in a classical setting: a stored record is
  login-equivalent to a quantum attacker in every mode.
- **A password change** replaces `x` and the OPAQUE record, so a key recovered from an old dump stops working.
  It does not help against a dump taken after the change.
- **Mode 3 instead of Mode 1/2** does not help against this attacker (§1).
- **A second factor** helps only if it is itself quantum-safe; today's WebAuthn signatures mostly use elliptic
  curves too.

## 3. What v1 already does for a later move (crypto agility)

- **Record versions.** Every stored record names its mode (`schnorr-v1`, `schnorr-bcrypt-wrap-v1`, `opaque-v1`,
  `legacy-bcrypt`) and carries a `record_version`. The Schnorr transcript's domain separator names the protocol
  version (`unsaid/v1/schnorr`) and the transcript absorbs the record's mode ([`protocol.md` §2.2](protocol.md#22-field-order-exact)).
  A post-quantum kind is a new mode and a new protocol version, not a change to existing ones (CLAUDE.md rule 1).
- **Upgrade at login** (§9.5). The upgrade flow already moves records to a stronger `kdf` and out of wrap and
  legacy at the next login, with the old key's proof authorizing the new record. The same flow can move a record
  to a hybrid kind.
- **Forcing the rest.** `tools/force-reset` lists records still on an old kind and locks them so their owners
  reset (D-090). Once a hybrid mode exists, it is how a deployment retires classical records before a deadline.
- **Lifecycle tests and the ProVerif model** (`formal/`) give a base to extend: a new mode needs the same
  agreement and replay properties, plus new ones for the post-quantum component.

## 4. Candidates (as of 2026-12)

- **Hybrid augmented PAKE.** SPEC §18 tracks the IRTF CFRG work on post-quantum PAKEs, the individual draft
  `draft-vos-cfrg-pqpake` and the CPaceOQUAKE+ construction it describes: a classical PAKE combined with a
  KEM-based one, so the result stays secure if either part holds. It is the closest fit for a Unsaid "Mode 4",
  because it keeps the augmented property (the server stores no password-equivalent).
- **A post-quantum OPRF** would let OPAQUE itself move. SPEC §18 records that none is efficient enough yet.
- **What would not work:** replacing Schnorr with a post-quantum signature over a password-derived key. The
  public key would still be an offline guessing target, as `X` is today, and the browser bundle would grow a lot
  (§5).

## 5. Conditions before a hybrid mode is built

A hybrid mode needs a card, a DECISIONS entry for every new primitive and crate (CLAUDE.md "no new cryptographic
primitives without a DECISIONS entry"), and a protocol version bump. It should not start before:

1. the construction has a stable specification (a CFRG research-group document, not a moving individual draft),
   with test vectors;
2. a maintained Rust implementation exists, ideally reviewed, that builds for `wasm32-unknown-unknown` without
   custom cryptography in this repository (rule: no custom OPAQUE code, extended to any PAKE);
3. it fits the bundle budget: the gzipped `.wasm` is already at about 98.6% of SPEC §17's 300 KB target (D-093),
   so a hybrid mode either replaces code or comes with a SPEC change to the budget;
4. the ProVerif model (`formal/`) is extended to it, and the SPEC §2.2 table gains its column.

## 6. Order of work, when the conditions hold

1. SPEC: the new record kind, transcript labels and messages; a DECISIONS entry and the protocol version bump.
2. Rust core and WASM: the hybrid client and server behind a feature, with test vectors.
3. Router and client: new routes, upgrade from `schnorr-v1` and `opaque-v1` at login, `tools/force-reset`
   support for the new kind.
4. Attack lab: a panel that shows a stored classical record falling to a simulated discrete-log oracle while a
   hybrid record does not.
5. Review gate, as for every phase.

Related open roadmap items (SPEC §18), not post-quantum: origin binding for OPAQUE, linking policy proofs to `X`,
policy proofs beyond registration, threshold OPAQUE.
