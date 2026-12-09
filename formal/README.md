# formal/ — ProVerif model of Schnorr login (Modes 1 and 2)

A symbolic model of the `schnorr-v1` (Mode 1) and `schnorr-bcrypt-wrap-v1` (Mode 2) login,
E3 `login/start` → E4 `login/finish` in [docs/protocol.md](../docs/protocol.md), as SPEC §16 asks:
injective agreement on login, replay resistance, and `weaksecret` on the password with and
without a leaked public key `X`.

**Result in one line:** authentication holds in every setting, even on an open network and
with a leaked `X`. The password resists offline guessing only while nobody but the genuine
server sees `X` *or a login proof*. Either one lets an attacker test guesses offline. That is
the Mode 1/2 limit.

## Run

```bash
docker build -t unsaid-proverif formal/      # once: ProVerif 2.05 from opam, base image pinned
formal/run.sh                                # all models + negative controls, about 10 s
```

`run.sh` uses `proverif` from `PATH` when it finds one (`opam install proverif.2.05`), else the
image. It writes every log, attack traces included, to `formal/out/` and compares each `RESULT`
line with [expected.txt](expected.txt). It exits non-zero on any difference. ProVerif is not
packaged for Debian or Ubuntu, hence the image.

| File | What it is |
|---|---|
| `schnorr.pvl` | Shared library: primitives, transcript, client, server, events, records |
| `login-open.pv` | Model 1: no TLS, the attacker owns the network |
| `login-tls.pv` | Model 2: honest logins over TLS, `X` stays on the server |
| `login-tls-leak.pv` | Model 3: Model 2 plus a database leak of every `X` |
| `run.sh`, `expected.txt` | Runner and the 37 expected `RESULT` lines |
| `Dockerfile` | ProVerif 2.05 (opam) on a digest-pinned `ocaml/opam` image |

## Results (ProVerif 2.05)

| Query | Open network | TLS | TLS + `X` leaked |
|---|---|---|---|
| A login can be accepted (sanity, so nothing below is vacuous) | yes | yes | yes |
| Injective agreement | ✅ holds | ✅ holds | ✅ holds |
| Replay: one proof, at most one accepting session | ✅ holds | ✅ holds | ✅ holds |
| `x` (alice, bob) never reaches the attacker | ✅ holds | ✅ holds | ✅ holds |
| `weaksecret pw_alice` (Mode 1) | ❌ **fails** | ✅ holds | ❌ **fails** |
| `weaksecret pw_bob` (Mode 2) | ❌ **fails** | ✅ holds | ❌ **fails** |

Every result is the one expected before the first run.

### What the queries say

- **Injective agreement.** `inj-event(ServerAccepted(sid,u,m,X,cid,n,R)) ==>
  inj-event(ClientProved(login,u,m,X,origin:o_srv,cid,n,R))`. Every login the server accepts
  matches its own distinct client run. That run used the same username, mode, key, challenge and
  commitment, had purpose `login`, and was bound to the genuine server's origin. So the model rules out:
  - forging a proof without `x`;
  - replay to another session (injectivity);
  - a change-password proof used at `login/finish` (the attacker has those: Model 1's clients also run E5/E6);
  - Mode 1 ↔ Mode 2 confusion (the mode is in the event and in the transcript);
  - relaying a proof the client made for another origin.
- **Replay.** Two acceptances with the same commitment `R` are the same server session. A challenge
  is consumed once (one finish per server session), and `challenge_id` and `nonce` are in the transcript.
- **`weaksecret pw`.** The attacker interacts as much as it likes, then gets a candidate password and
  must tell whether it is the real one using only what it saw. "Fails" means it can. This is
  offline guessing, run at Argon2id cost per guess (bcrypt then Argon2id in Mode 2).

### Why `weaksecret` fails, from ProVerif's traces

- **`X` leaked (Model 3).** The attacker computes `g(kdf(guess, realm, alice, salt_alice))` and
  compares it with the leaked `X`. This is the expected Mode 1/2 limit: `X` is a password verifier,
  just like a password hash.
- **Open network (Model 1).** No `X` is published, yet one honest proof is enough. The transcript
  absorbs `X` (field 7 in docs/protocol.md §2.2), and the attacker holds every other transcript
  field plus `R` and `s`. So for a guess it rebuilds `X' = g(kdf(guess, …))` and
  `c' = chal(transcript(…, X', …), R)`, then checks `s·G == R + c'·X'`. **A login proof works as a
  password verifier too.** Removing `X` from the transcript would not change that: the attacker
  checks the equation against `X'` either way (and the Frozen Heart rule keeps `X` in it).
- **TLS (Model 2).** The attacker can run `login/start` for any name. It sees salts, modes, bcrypt
  salts and challenges, and it can post any `login/finish`. None of that depends on a password, and
  it never sees an honest proof, so `weaksecret` holds. A wrong `login/finish` costs the attacker an
  *online* guess, which the rate limits in SPEC §10.4 govern.

### What that means for deployments

Mode 1/2 resist offline guessing only against parties that see neither `X` nor a login proof.
Those that do see one:
- whoever holds the user database;
- whoever sees request bodies: a TLS-terminating proxy or CDN, or a request log. This is why `s`
  is on CLAUDE.md rule 3's never-log list, next to `x` and `r`;
- the server itself, and any server the client is made to prove to. The client binding stops
  such a proof from being *accepted* elsewhere (agreement holds), but it does not stop the receiver
  from guessing offline.

Mode 3 (`opaque-v1`, not modelled here) removes the observed-proof case: an OPAQUE transcript gives
no offline test. A leaked OPAQUE record still allows offline guessing, but without precomputation
(RFC 9807).

## Negative controls

`run.sh` also runs `login-open.pv` against two deliberately broken copies of the library (in
`out/controls/`), so the ✅ rows are shown to be able to fail:

| Control | Change | Expected and observed |
|---|---|---|
| `no-origin-check` | the server skips the `client_binding` check | injective agreement **fails**, and so does plain agreement: a proof made at another origin is accepted |
| `static-challenge` | `challenge_id` and `nonce` are constants | injective agreement **fails**, plain agreement holds, the replay query **fails**: one proof accepted twice |

The leak model plays the same role for `weaksecret`: it differs from Model 2 by one `out(c, X)`,
and the result flips.

## Model ↔ protocol

| Protocol (docs/protocol.md) | Model |
|---|---|
| `X = x·G`, discrete log hard | `g(x)`, a constructor with no inverse |
| `x = wide_reduce(Argon2id(pw or h, salt_in(realm, username, salt), kdf))` (§2.2, D-022) | `kdf(input, realm, username, salt)`, one-way |
| Mode 2 `h = bcrypt(raw pw, cost, bcrypt_salt)` (§8) | `bcrypt(pw, bsalt)`; record made from `h` as by `tools/migrate-bcrypt` |
| Transcript fields 0–11 (§2.2) | `transcript(purpose, realm, username, mode, X, binding, cid, nonce, action)`; constant fields (dom-sep, group, generator) left out |
| `c = challenge_scalar` after `R` | `chal(t, R)`, a random oracle |
| `s = r + c·x`; check `s·G == R + c·X` | `resp(r, c, x)`; destructor `check(g(x), t, g(r), resp(r, chal(t, g(r)), x)) = true` |
| What a response leaks | `open_resp` (knowing `r` gives `x`) and `extract` (two responses under one `r` give `x`) are given to the attacker |
| Hedged nonce (§2.3) | fresh `r` per proof |
| `client_binding = "origin:" ‖ origin` (§13.3), `require_origin_binding = true` | `bind_origin(o)`; the server accepts only `bind_origin(o_srv)` |
| Challenge store, atomic delete-on-read (§3) | one server session = one challenge = one finish read |
| Unknown user: fake salt, `schnorr-v1`, real challenge, always 401 (§7) | `fake_salt(server_secret, u)`; the branch never accepts |
| Uniform 401 (§10) | the constant `fail401` on every failure |
| NEW_RECORD action (change-password) | `new_record(salt, X)`; Model 1's clients also make change proofs |

Clients: alice has a Mode 1 record, bob a Mode 2 record. Model 1: unboundedly many logins and
changes by each, at any origin the attacker names, with the start response (salt, mode, bcrypt
salt, challenge) chosen by the attacker. Models 2 and 3: unboundedly many logins by each over
their own TLS sessions to the genuine server. In all three the attacker also runs unboundedly many
sessions with the genuine server.

## Not modelled

- **Time:** challenge expiry (60 s), session lifetime. A server session reads one finish and ends.
- **Counters:** rate limits, backoff, `locked` and `pending_verification` states, mail caps (SPEC §10.4).
  So online guessing is outside the model (`weaksecret` is about offline guessing).
- **Other flows:** registration, verification, reset, upgrade, legacy login (E10); password change
  appears only as proofs the attacker can collect, and the server side of E6 is not modelled.
- **Mode 3** (OPAQUE): opaque-ke's own analysis applies (RFC 9807).
- **`require_origin_binding = false`**, where the server also accepts `web-unbound`. Then nothing
  binds a proof to the genuine origin, and the `no-origin-check` control shows what that allows.
- **Computational properties:** group algebra beyond the `check` rule, nonce bias, KDF cost and the
  `kdf` window, timing equality between known and unknown users (S07's smoke tests),
  constant-time code. ProVerif's model is symbolic (Dolev–Yao, perfect primitives).
- **Sessions after login:** cookies and session-token secrecy.
