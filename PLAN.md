# Unsaid — Implementation Plan

> Session-by-session build plan for Claude Code. One session = one card below.
> SPEC.md = what to build · DECISIONS.md = why things changed · CLAUDE.md = standing rules.
> **MVP line:** finishing Phase 0–2 + Phase 5 (attack lab) gives a complete, demo-able portfolio project.
> Everything after that takes it toward production grade.

---

## How to run a session

### Rules
1. **Fresh context every session.** Start a new Claude Code session (or `/clear`). Never chain two cards in one context.
2. **One card per session.** If a card turns out too big, stop, split it into `SNNa` / `SNNb` in this file, and commit the split.
3. **Branch per session:** `git switch -c sNN-short-name`. Merge to `main` only after the card's *Done when* checks pass.
4. **Review gates:** after each phase there is a review session (`RN`) in a **new** session that did not write the code. Reviews write findings only; fixes happen in a separate `RNf` session.
5. **Tags:** after a review's fixes are merged, tag `review-RN`. The next review covers `git diff review-R(N-1)..HEAD`.
6. **Status:** update the status table at the end of every session (⬜ todo · 🟨 in progress · ✅ done · 🔁 needs fix · ⏭ skipped).

### Build session — starter prompt (copy, replace `SNN`)
```
Read CLAUDE.md. Then read only the PLAN.md card for SNN and the SPEC.md sections it lists.
Read only the files the card lists under "Read"; ask me before reading anything else.
Implement only SNN on branch sNN-<name>. Do not start the next card.
Before finishing: run every check under "Done when" and show me the output.
Then: tick SNN in PLAN.md's status table, add any decision you made to DECISIONS.md
(next D-number), commit with message "SNN: <summary>", and print the end-of-session log.
```

### Review session — starter prompt (copy, replace `RN`)
```
Read CLAUDE.md and the PLAN.md card for RN. You are a reviewer, not the author.
Do not modify source code. Review `git diff review-R<N-1>..HEAD` (or the whole repo for R0/R8)
against SPEC.md and the RN checklist. Write findings to docs/reviews/RN.md, ranked
critical / important / minor, each with file:line, the problem, and a suggested fix.
End with a fix list I can hand to an RNf session, then stop.
```

### Fix session — starter prompt
```
Read CLAUDE.md and docs/reviews/RN.md. Fix only the critical and important findings
(minor ones only if trivial). One commit per finding: "RNf: <finding id> <summary>".
Run all checks from the cards in this phase. Update the status table, then tell me
to tag review-RN after I merge.
```

### End-of-session log (Claude prints this; paste it into your claude.ai project-log chat)
```
Session: SNN — <title>          Branch: sNN-<name>   Commit: <hash>
Status: done | partial | blocked
Done: <3–5 bullets>
Checks: <commands run + pass/fail>
Decisions: <D-numbers or "none">
Open issues / follow-ups: <bullets>
Next: <next card id>
```

### Context-cost habits
- Cards list exactly what to read; don't let the session explore the whole repo.
- Keep CLAUDE.md short; detail lives in SPEC/PLAN.
- If a session gets long, `/compact` with "keep: card SNN goal, files touched, failing checks".

---

## Status

| ID | Title | Phase | Status |
|---|---|---|---|
| S00 | Repo scaffold + CI | 0 | ✅ |
| S00a | Project rename ZeroPass → Unsaid | 0 | ✅ |
| S01 | Protocol doc + threat model | 0 | ✅ |
| R0 | Spec review | 0 | ✅ (findings in docs/reviews/R0.md) |
| R0f | Spec review fixes (all R0 findings + OQ rulings) | 0 | ✅ |
| S02 | Core types + strict encoding | 1 | ✅ |
| S03 | Password normalization (RFC 8265) | 1 | ✅ |
| S04 | Argon2id KDF + key derivation | 1 | ✅ |
| S05 | Transcript + Schnorr prove/verify | 1 | ✅ |
| S06 | Test vectors, property tests, fuzzing | 1 | ✅ |
| R1 | Crypto core review | 1 | ✅ (findings in docs/reviews/R1.md) |
| R1f | Crypto core review fixes (I1, I2, M1, M2, M3, M7; M4/M5 → S07, M6 → S09) | 1 | ✅ (tag `review-R1` after merge) |
| S07 | Server state machine + traits (+ R1 M4, M5) | 2 | ✅ |
| S08 | Rate limiting + lockout | 2 | ✅ |
| S09 | WASM bindings (+ R1 M6) | 2 | ✅ |
| S10 | @unsaid/client | 2 | ✅ |
| S11 | @unsaid/server (Express + Mongo + sessions) | 2 | ✅ |
| S12 | Minimal demo + e2e + device benchmark | 2 | ✅ (real Android row in docs/benchmarks.md, D-045 (6), accepted-open for v0.1.0 by owner ruling (R8 M12, D-102): SPEC §17 "mid-range Android ≤ 1.5 s" stays an unmeasured target) |
| R2 | Integration + clarity review | 2 | ✅ (findings in docs/reviews/R2.md; base `7f13309`, tag `review-R1` was missing) |
| R2f | Integration review fixes (I1–I5; trivial M2–M5, M8; M1, M6) | 2 | ✅ (D-046…D-049; M7 → S13; tag `review-R1` on `7f13309` and `review-R2` after merge) |
| S13 | Enumeration-safe registration + email (+ R2 M7) | 3 | ✅ (D-050) |
| S14 | Password change | 3 | ✅ (D-051) |
| S15 | Password reset | 3 | ✅ (D-052) |
| S16 | Record versioning + upgrade flow | 3 | ✅ (D-053) |
| S17 | bcrypt lazy migration | 3 | ✅ (D-054) |
| S18 | bcrypt instant wrapping | 3 | ✅ (D-055) |
| R3 | Lifecycle security review | 3 | ✅ (findings in docs/reviews/R3.md; base `17c9ed9`, tags `review-R1`/`review-R2` were missing) |
| R3f | Lifecycle review fixes (I1–I6; trivial M2, M7, M8, M10; M9 fuzz lines; M3–M5 deferred to S33a) | 3 | ✅ (D-056…D-061; M1 and the rest of M9 open; tag `review-R1` on `7f13309`, `review-R2` on `17c9ed9` and `review-R3` after merge) |
| S19 | unsaid-opaque crate | 4 | ✅ (D-062; `cargo audit` not run locally, check CI) |
| S20a | OPAQUE through WASM + packages: register + login | 4 | ✅ (D-063; change/reset + Playwright e2e → S20b) |
| S20b | OPAQUE change + reset + Playwright e2e | 4 | ✅ (D-064) |
| S21 | Mutual auth check + benchmarks | 4 | ✅ (D-065; real Android row incl. `bcrypt-wrap-12` still open, Q2; accepted-open for v0.1.0, D-102) |
| R4 | OPAQUE review | 4 | ✅ (findings in docs/reviews/R4.md; base `6779f7f`, tags `review-R1`…`review-R3` were missing; C1 register/start OPRF oracle bypasses lockout) |
| R4f | OPAQUE review fixes (C1, I1, I2; trivial M1, M2; M7 audit; M4 → S27; M3, M5, M6 deferred) | 4 | ✅ (D-066…D-069; owner rulings: C1 (a)+(b), protocol bump waived, `chacha20poly1305` approved; `cargo audit` still reports RUSTSEC-2026-0387 (`crypto-bigint`) and RUSTSEC-2026-0620 (`curve25519-dalek`) for an owner ruling, D-069; tag `review-R1` on `7f13309`, `review-R2` on `17c9ed9`, `review-R3` on `6779f7f` and `review-R4` after merge) |
| S22 | Attack lab shell + network inspector | 5 | ✅ (D-070) |
| S23 | Replay + breach/dictionary demos | 5 | ✅ (D-071) |
| S24 | Nonce-reuse + phishing demos | 5 | ✅ (D-072; extension-mode half of the phishing panel → S27, owner ruling) |
| R5 | Attack lab review | 5 | ✅ (findings in docs/reviews/R5.md; base `6b8c28f`, tags `review-R1`…`review-R4` were missing; no critical; I1 inspector omits §2.2 ⚠️, I2 no throwaway-password warning, I3 no deploy docs + prod path breaks lab, I4 insecure pkg shares the release CI artifact) |
| R5f | Attack lab review fixes (I1–I4; trivial M1–M6; M7, M8 accepted for the MVP; M9 → S31; R4 M3 → S33a) | 5 | ✅ (D-073…D-075; owner rulings: 1 = (a) lab-only auto-activation, 2 = opt-in `UNSAID_LAB_INSECURE_DEMO=1`; fresh-clone run of docs/demo.md in WSL passed; tag `review-R1` on `7f13309`, `review-R2` on `17c9ed9`, `review-R3` on `6779f7f`, `review-R4` on `6b8c28f` and `review-R5` after merge. **← MVP complete**) |
| S25 | Reproducible builds + SRI | 6 | ✅ (D-076; local double build identical; *Done when* met in R8f: CI run 48514026328 on `fa4da7f`, builds a = b, 30 files, `SHA256SUMS` sha256 `7079ad93…059f`, identical to two local WSL builds (D-099)) |
| S26 | WEBCAT spike | 6 | ✅ (D-077; outcome: plan doc `docs/code-integrity.md`, no manifest; enrollment needs an owner domain + Sigsum keys, test network only, Firefox only) |
| S27 | Extension mode (origin binding) | 6 | ✅ (D-078; R4 M4 `opaqueOnly` + extension OPAQUE pins; OPAQUE logins are not origin-bound (no binding in OPAQUE, D-063), stated in extension/README.md and the lab; `docs/` not updated, for R6/S33) |
| R6 | Code-integrity review | 6 | ✅ (findings in docs/reviews/R6.md; base `5dc1b07`, tags `review-R1`…`review-R5` were missing; no critical: page JS cannot influence the binding; I1/I2 SPEC §2.2 + threat model rows 7 and 9 overclaim extension mode and OPAQUE binding, I3 S25 CI double build never run (nothing pushed since S00a), I4 extension bundle not reproducible/hashed; local double build identical, 19 files) |
| R6f | Code-integrity review fixes | 6 | ✅ (D-079, D-080; owner rulings: 1 = (a), 2 = accept, 3 = not yet pushed; I1/I2 SPEC §2.2 rows 7 and 9 corrected (extension mode as built ❌ against a server that changes the page, WEBCAT ⚠️ enrolled domains only, OPAQUE not origin-bound, §18 roadmap); I3 S25 back to 🟨 until CI runs; I4 extension in `release-build.sh` and the hashes (local double build identical, 23 files); M2–M8 done (M3 code + tests, rest text); M1 + `.wasm` fetch integrity → S33b; `cargo audit` / `pnpm audit` still fail on the D-069 / D-070 advisories; tags `review-R1`…`review-R5` and `review-R6` after merge) |
| S28 | Noir setup + length circuit | 7 | ✅ (D-081; Noir 1.0.0 + bb 6.0.0, bb.js now `@aztec-foundation/bb.js`; owner ruling: keep the extra "no zero byte inside `len`" constraint; 11 Noir tests, 12 Node tests, browser proof verified by Node; warm browser proof ≈ 1.1–1.5 s, cold 11–27 s (CRS fetch from Aztec CDN); open for S30: CRS self-hosting, `min_len` bytes vs characters; not in CI yet) |
| S29 | Blocklist builder | 7 | ✅ (D-082; owner rulings: TS/Node + bb.js builder, SecLists top-100k (MIT, public-domain data; file renamed to `xato-net-10-million-passwords-100000.txt`), commit list + root not leaves, local Poseidon2 sponge on the stdlib permutation (`circuits/blocklist_hash`, shared with S30); root `0x0ae78f30…25e7`, 100,001 leaves, two builds identical; Noir == TS on 12 samples + first 25 real entries + 5 node pairs; not in CI yet) |
| S30 | Non-membership circuit + integration | 7 | ✅ (D-083; owner rulings: `min_len` in code points, prover inside the worker (new WASM getter `policyProverBytes`), client downloads the whole `tree.bin` (6.4 MB), `requireProof` on `POST /register` only; 26 Noir tests (blocklisted password fails every witness, non-adjacent leaves rejected), e2e registration with a real proof through the router; 14,039 gates, warm browser proof 1.47 s (4 threads) / 3.65 s (1); open: requireProof on change/reset/upgrade/OPAQUE, CRS self-hosting, demo assets (S31), not in CI yet) |
| S31 | HIBP client fallback + policy UX | 7 | ✅ (D-084; `passwordCheck` option off by default: length in code points + opt-in HIBP range check screened in the worker, fail-open, `checkPassword()`, `password_breached`, `passwordGuidance()`; demo forms min 15 with blur/submit guidance and an opt-in HIBP box; R5 M9: lab clients skip the check on purpose, panel explains; extension refuses `screenPassword`, client falls back to a main-thread count; open: live blocklist check, demo policy assets / `requireProof` (D-083 (c)), manual demo check by owner) |
| R7 | Circuit review | 7 | ✅ (findings in docs/reviews/R7.md; base `review-R6` = `fec507b`, first review with the real tag; no critical: every witness constrained, `Field::lt` order = builder order, packing identical (Noir 20/20, blocklist 21/21, policy-circuit 26/26 re-run), public inputs rebuilt by the verifier with ZK on; I1 §12.4 missing from user-facing docs and contradicted by the lab note, I2 `requireProof` register-only vs SPEC §9.3/§9.4 + no §2.4 entry, I3 circuit checks not in CI and `pnpm -r test` red on next push (`tree.bin`), I4 CRS incl. the verifier's G2 point fetched unpinned from Aztec's CDN; M1 only 72 of 100k blocklist entries are ≥ 15 characters) |
| R7f | Circuit review fixes (I1–I4; trivial M2, M4–M8; M1 documented; M3 partly; M9 deferred) | 7 | ✅ (D-085…D-088; owner rulings: 1 = (b) `requireProof` register-only for v0.1, 2 = (a) vendor + pin the CRS, 3 = (a) document; I1 §12.4 in the lab note, client/server policy docs and threat model; I2 SPEC §9.3/§9.4 without `policy_proof` on `new`, §2.4 bullet, §18 line; I3 `circuits` CI job (pinned nargo/bb tarballs by SHA-256, `nargo test`, artifact checks, blocklist check, browser proof e2e, `tree.bin` for the node job), **not yet run in CI: nothing pushed** (R6 ruling 3); I4 `policy.crs` (1 MiB, SHA-256 `df8a55e0…1f2c7b`, G2 = Ignition `[x]₂` checked against bb's Solidity template, native `bb write_vk` reproduces `policy.vk` from it), `skipSrsInit` on explicit WASM backends, client `crsUrl`, suites pass with the CDN blocked, browser cold proof 11–27 s → 1.8–3.1 s; M2 leaf path checked before "blocklisted"; M4 `policy_verifier` startup log; carry-forward → new card S33c; `cargo audit` / `pnpm audit` not re-run (D-069 / D-070 still open); tag `review-R7` after merge)
| S32 | ProVerif model | 8 | ✅ (D-089; ProVerif 2.05 via a digest-pinned opam image (`formal/Dockerfile`, not packaged for Debian/Ubuntu); 3 models (open network, TLS, TLS + leaked `X`) + 2 negative controls, 37 results = `formal/expected.txt`; agreement, replay and `x` secrecy hold everywhere; `weaksecret` fails once `X` leaks **and** on an open network (one observed proof is an offline guessing oracle), holds under TLS; open: check SPEC §2.4 / threat model state the observed-proof case (S33), not in CI yet) |
| S33a | Operator tooling + OPAQUE timing smoke tests (R3 M3, R4 M3; M5 → S33d) | 8 | ✅ (D-090; owner rulings: split the unlock mail off to S33d, force-reset = lock + end sessions, age from `updated_at` / `bcrypt.wrapped_at`, unlock mail Schnorr only; `tools/force-reset` (dry run lists, `--apply` locks with one compare-and-swap per record and deletes the sessions; 4 tests on a router-written MongoDB); OPAQUE timing smoke tests: `/opaque/login/start` active vs unknown, active vs locked, `/opaque/register/start` free vs taken, all within 10%) |
| S33b | Client integrity hardening (R6 M1, `.wasm` fetch integrity) | 8 | ✅ (D-091; owner rulings: extra files allowed, SRI via a `wasm: { url, integrity }` client option; page ↔ extension traffic on a transferred `MessagePort` after the `window` handshake, channel `unsaid-extension/v2`; client unit test: no `window` event carries a request or the password; demo entry script carries the `.wasm` sha384 (Vite `virtual:unsaid-wasm-pin`), SRI e2e refuses a changed but valid `.wasm` (negative control without the pin: it loads); extension e2e 3/3; local double build identical (30 files), CI not yet run; open: worker scripts and prover WASM still unpinned (documented), `pnpm -r test` teardown flake in `@unsaid/server` also on `main`) |
| S33c | Demo policy proof end-to-end (R7 carry-forward) | 8 | ✅ (D-092; owner rulings: lab on its own router `/unsaid-lab`, server `policy` option read, refuse to start without a matching `tree.bin`; `/unsaid` requires the proof (`minLength` 15, committed root), the demo serves `/policy/{policy.json,tree.bin,policy.crs}` from memory after checking root + `treeSha256`; Vite pre-bundles bb.js/NoirJS (cold-cache reload mid-proof otherwise); Playwright: real proof registers (14,656-byte `policy_proof`, no request off-origin, no Aztec CRS host), `1qaz2wsx3edc4rfv` refused in the browser, stripped proof → 400; full demo e2e 26 passed / 1 opt-in skipped, SRI e2e 7/7; bundle report: main 6.7 KiB, worker 8.6 KiB, prover 7,971 KiB (lazy), `.wasm` 299.1 KiB gz; open: `docs/demo.md` needs the `build-list` step (S33)) |
| S33d | Unlock mail on a correct proof for a locked account (R3 M5) | 8 | ✅ (D-093; owner rulings: new mail kind `unlock_account`, forwarding-only test edits; constant-time `unlock = equation_ok & use_stored & locked` from the verifier (`verify_login_attempt` / WASM `verifyLoginAttempt`), one reset-entry write (`issueUnlock`) on every counted `login/finish` 401, issuing only on the bit and under the shared reset cap of 3/address/hour; a locked wrap record past its period counts as correct; Schnorr modes only; timing locked + correct vs locked + wrong vs active + wrong within 10%; `.wasm` +527 B gzipped (98.6% of budget)) |
| S33 | Security docs + PQ roadmap + README | 8 | ✅ (D-094; owner rulings: extra reads = SPEC §7.2, §9.6, §10–§13, §15.2 only, NIST table in `docs/security.md`; `docs/security.md` (§2.3 statements + 12 §2.4 bullets verbatim, script check 15/15; further v0.1 limits apart; deployment checklist; rotation of `server_secret` and `ServerSetup`; NIST SP 800-63B-4 mapping), `docs/pq-roadmap.md`, README rewrite (what's new, quick start run from a fresh WSL clone: wasm ×2, install, `build-list`, demo pages and `/policy/*` 200); threat model row 1b cites ProVerif (D-089), `docs/demo.md` `build-list` step (D-092); 44 relative links resolve; open: rotation facts from SPEC, R8 to check against code; verbatim check not in CI) |
| S34 | Passport strategy + React hook | 8 | ✅ |
| S35a | Release v0.1.0: crates, release workflow, docs (S35 split, D-096) | 8 | ✅ (D-096; owner rulings: split S35a/S35b, crates core/server/opaque only, GitHub private reporting, signed tag after R8f; names free on crates.io and npm (org `@unsaid` absent) on 2026-12-10; 0.1.0, `cargo publish --dry-run` passes from a clean clone and runs in CI; serde 1.0.229 (yanked) → 1.0.230; `release.yml` (signed-tag check, reproducible build, draft release with hashes + SRI + deterministic tarballs, crates + npm `--provenance` behind the `release` environment), `tools/release-notes.mjs`, CHANGELOG, SECURITY.md, `docs/release.md`, candidate notes for `6efaefd` (30 files, `.wasm` 303,183 B gz); workflow not yet run: nothing pushed) |
| S35b | Release v0.1.0: npm packages | 8 | ✅ (D-097; seven packages at 0.1.0: new `@unsaid/wasm` (web + node builds, links in the workspace, copied by `prepack` after `check-release-wasm`), `@unsaid/blocklist` (with `tree.bin`), `@unsaid/policy-circuit` (with `policy.json`/`.vk`/`.crs`), `@unsaid/client`, `@unsaid/server`, `@unsaid/react`, `passport-unsaid`; `exports` → src in the workspace, `publishConfig.exports` → dist; `prepack` = `tools/npm-build.mjs` (tsc + checks); `@types/passport-strategy` a dependency, `@types/express`/`@types/react` optional peers; `pnpm -r publish --dry-run` lists exactly the seven; `tools/npm-smoke/run.mjs` (clean install outside the workspace, consumer typecheck, register with a policy proof + login + Passport + React) passes and runs in CI and in the release npm job; demo bundle byte-identical; workflows not yet run: nothing pushed) |
| R8 | Final full-repo review | 8 | ✅ (findings in docs/reviews/R8.md; whole repo at `457c31d`, depth on the never-reviewed `4420093..457c31d` (S32–S35b); no critical: transcript, hedged nonce, rule 7 guards unchanged, S33d unlock bit constant-time with equal store work and never logged, extension binding from the browser; fresh WSL clone: fmt, clippy, `cargo test`, both wasm-pack builds, install, `build-list`, typecheck, `pnpm -r test` pass; I1 `cargo audit` red (RUSTSEC-2026-0387, -0620) with no owner ruling since D-069 and `pnpm audit` red (`mongodb` 7.5.0 via `mongodb-memory-server` only, critical + high; published packages resolve 7.10.0), I2 no CI or release workflow has ever run (S25 🟨), I3 CHANGELOG `[0.1.0]` contradicts D-097 (npm packages "in a later release"), I4 SPEC §15.2/§15.4 stale (`policy` "throws", 3 of 5 mail kinds, no `resetUrl`, no `verifyLoginAttempt`); M1–M12; tag `review-R7` missing) |
| R8f | Final review fixes (I1–I4; trivial M1, M2, M5, M7, M9, M10; M3 tag by owner; M4, M6, M8, M11, M12 open) | 8 | ✅ (D-098, D-099; owner rulings: I1 documented ignore, I2 push now; I1 `.cargo/audit.toml` ignores RUSTSEC-2026-0387/-0620 with end conditions, `pnpm.overrides` `mongodb-memory-server-core>mongodb` ^7.10.0, `cargo audit` (both lockfiles) and `pnpm audit` clean; I2 first full CI run green: run 48514026328 on `fa4da7f`, all 11 jobs (Rust, fuzz, WASM, circuits, TypeScript, E2E, reproducible a/b + compare, log-field, audit) after three CI fixes (setup-node v5 auto-cache, client size script on POSIX + `gzip -9` measurement, e2e job without `tree.bin`); I3 CHANGELOG lists the seven npm packages, R0–R8; I4 SPEC §15.2 options/five mail kinds/accepted keys, §15.4 `verifyLoginAttempt`; local: fmt, clippy, `cargo test`, publish dry-run, wasm-pack test, both builds + `check-release-wasm`, `pnpm -r test`, size, npm smoke, publish dry-run, demo Playwright 26 + 1 skipped (bench), SRI 7, policy-circuit 4, double build identical; ProVerif not re-run (Docker down, `formal/` unchanged); tag `review-R7` on `5ed3e90` and `review-R8` after merge) |
| REL | Release v0.1.0 (signed tag, crates + npm publish) | 8 | ✅ (D-100; one-time setup done (repo public, SSH signing key on GitHub, npm org `unsaid` + 2FA, tokens in the `release` environment, private vulnerability reporting); CHANGELOG dated 2026-12-11 (`c889977`); CI run 48623073634 all 11 green (E2E Chromium install re-run); signed tag `v0.1.0` on `c889977`; release run 48626073347: draft `SHA256SUMS` = D-099 (`7079ad93…059f`, 30 files, `.wasm` `ae3b48cf…75bcf0`); npm seven packages 0.1.0 with provenance; crates `unsaid-core`, `unsaid-opaque`, `unsaid-server` 0.1.0 on the re-run after a new token (`unsaid-*`); post-release scratch `cargo build` and `npm audit signatures` pass; open: independent rebuild; trusted publishing → REL2) |
| REL2 | Post-release follow-ups: trusted publishing, R8 leftovers | 8 | ✅ (D-101; `release.yml`: `crates` job OIDC via `rust-lang/crates-io-auth-action@v1`, `npm` job without token or `registry-url`, npm `11.21.3` installed just before `pnpm -r publish`; docs/release.md "Trusted publishing" section (owner: trusted publisher on 3 crates + 7 packages with `AryaSingh22/Unsaid`, `release.yml`, env `release`; npm "disallow tokens"; revoke both tokens, delete both secrets), token steps now for bootstrapping new names only (`unsaid-*` pattern, D-100); untested until the next tag; YAML parse ok, actionlint not run; tags `review-R7`/`review-R8` present; open: R8 M4 (SHA-pin actions, `--ignore-scripts`; more urgent now that OIDC is the credential), M6, M8, M12 (owner rulings), M11 (delete candidate notes), independent rebuild, owner registry settings) |
| R8g | R8 leftovers: M4 SHA-pin + `--ignore-scripts`, M6 ambiguous mount throws, M8 wording, M11 delete candidate notes, M12 ruling | 8 | ✅ (D-102; 48 `uses:` pinned (13 release, 35 CI) with `# vX.Y.Z`; npm job `pnpm install --frozen-lockfile --ignore-scripts` + `stage.mjs link`; `readSession`/`requireSession`/`UnsaidStrategy` without a router throw when 2+ routers share an app, new test fails on old code; docs/security.md §5 "one router per store"; one lab wording in 5 docs + release-notes title; `docs/releases/` removed; S12 Android row accepted-open; checks: server 135+10, passport 12, typechecks, YAML parse, local install dry run; actionlint not run; open: independent rebuild, owner registry settings) |
| REB | Independent rebuild of v0.1.0 from the tag, compared with the released `SHA256SUMS` | 8 | ✅ (D-103; tag `v0.1.0` (object `43112067…`, `git tag -v` good, key `mDMTjLb9…hkf8`) → `c889977`; fresh `git clone --branch v0.1.0` from GitHub in WSL2 Ubuntu, fresh `CARGO_HOME` and pnpm store; `pnpm install --frozen-lockfile` then `tools/release-build.sh all` (first run without the install failed at `vite: not found`); rebuilt `SHA256SUMS` = released = D-099 (`7079ad93…059f`, 30 files, `.wasm` `ae3b48cf…75bcf0`, 684,302 B), `integrity.json` identical (`59677d58…4c24`); the four released tarballs hold exactly the 30 files and pass `sha256sum -c`; same machine and distro as the owner's builds, not a third party; open: a rebuild on another person's machine (optional), owner registry settings) |
| PROMO | v0.1.0 launch video at the top of the README | 8 | ✅ (no D-number: docs only, no code, transcript, wire, stored-format, crate, dependency or primitive change; `docs/assets/promo.mp4` 22 s 1920×1080 30 fps (660 frames, H.264 + AAC, 1.3 MB) made with the `/brag-slim` skill from the attack lab's own markup and `style.css`, soundtrack synthesized; placeholder `alice`/`hunter2`, commitment/response from docs/protocol.md E4; figures 37 ms / 0.33 ms from docs/benchmarks.md; `docs/assets/promo.jpg` poster links to the video; README status line "v0.1.0, pre-1.0, not externally audited" (was "v0.1 in progress"); `.gitattributes` `*.jpg`/`*.mp4` binary; `brag-output/` workspace gitignored; open: GitHub shows a linked `.mp4` in its file viewer, not inline in the README (an inline player needs the file uploaded through GitHub's editor)) |

---

## Phase 0 — Foundation

### S00 — Repo scaffold + CI
- **Spec:** §15 (layout), §16 (CI checks)
- **Read:** CLAUDE.md, SPEC.md §15–16 only
- **Do:**
  - Cargo workspace with empty crates `unsaid-core`, `unsaid-server`, `unsaid-opaque`, `unsaid-wasm`; `rust-toolchain.toml` (pin stable).
  - pnpm workspace with empty `packages/client`, `packages/server`; TypeScript strict config; vitest.
  - Folders from §15 with `.gitkeep`; `.gitignore`; `LICENSE-MIT`, `LICENSE-APACHE`; `SECURITY.md` stub; `README.md` stub.
  - GitHub Actions: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `pnpm -r test`, `cargo audit`.
  - `docs/reviews/` folder.
- **Done when:** `cargo test` and `pnpm -r test` pass locally on WSL; CI workflow file is valid (`act` optional).
- **Out of scope:** any crypto code.

### S00a — Project rename ZeroPass → Unsaid
- **Why:** `zeropass` is taken on crates.io and `@zeropass` on npm (checked 2026-12-07); `unsaid` was free on both. See D-018.
- **Do:**
  - Rename crates `zeropass-*` → `unsaid-*` (dirs + package names), npm scope `@zeropass/*` → `@unsaid/*`, root package name.
  - Rename in CLAUDE.md, SPEC.md, PLAN.md, README.md, SECURITY.md, LICENSE-MIT, `.gitignore`, the DECISIONS.md title.
  - Protocol constants (still v1): transcript label `b"unsaid/v1/schnorr"`, HMAC labels `"unsaid/fake-salt/"` and `"unsaid/fake-key/"`.
  - API/config names: base path `/unsaid`, cookie `unsaid_session`, env `UNSAID_*`, `createUnsaidClient()`, `unsaidRouter()`, `useUnsaid()`, `passport-unsaid`.
  - Leave accepted DECISIONS entries unchanged (D-018 maps the old name).
- **Done when:** S00 checks still pass; `grep -ri zeropass` hits only DECISIONS entries D-001…D-018 and this card.
- **Out of scope:** reserving the npm org / GitHub repo (owner does this by hand); renaming the local folder.

### S01 — Protocol doc + threat model
- **Spec:** §2, §7, §8, §9, §10
- **Read:** SPEC.md §2, §7–10
- **Do:**
  - `docs/protocol.md`: byte-level description of every message and the transcript (§8.1), with an example JSON for each endpoint, every error case, and state diagrams (Mermaid) for login, change, reset, upgrade.
  - `docs/threat-model.md`: assets, attackers, trust boundaries diagram, the full §2.2 table with reasoning per row, and the §2.3 statements.
- **Done when:** both docs exist; every endpoint in SPEC §8.4/§9 appears in protocol.md; every row of §2.2 is explained.
- **Out of scope:** code.

### R0 — Spec review (new session)
- **Scope:** SPEC.md, docs/protocol.md, docs/threat-model.md (whole files)
- **Checklist:**
  - Transcript includes every public value and every prover message (Frozen Heart rule).
  - Every flow has replay protection and a uniform failure response.
  - Nothing in the protocol leaks user existence (login, register, reset, timing).
  - Records never hold anything login-equivalent (except the documented wrap-mode caveat).
  - Every limitation in §2 is stated plainly somewhere a user will read it.
  - Contradictions between SPEC, protocol.md and threat-model.md.
- **Output:** docs/reviews/R0.md → R0f fixes → tag `review-R0`.

---

## Phase 1 — Crypto core (`crates/unsaid-core`)

### S02 — Core types + strict encoding
- **Spec:** §4, §7 (encoding), §8.3 (decode rules)
- **Read:** crates/unsaid-core/
- **Do:**
  - Newtypes `PublicKey`, `SecretKey` (zeroize-on-drop, no `Debug` that prints bytes), `Commitment`, `Response`, `Salt`, `ChallengeId`, `Nonce`.
  - Strict decoding: canonical Ristretto only, reject identity; `Scalar::from_canonical_bytes` only.
  - base64url (no padding) helpers; `serde` support.
  - `Error` enum with no secret data in messages.
- **Done when:** tests cover non-canonical point, identity point, non-canonical scalar, wrong lengths, bad base64; `cargo clippy -D warnings` clean.
- **Out of scope:** KDF, proofs.

### S03 — Password normalization (RFC 8265 OpaqueString)
- **Spec:** §5, §7.1
- **Read:** crates/unsaid-core/src/lib.rs, error module
- **Do:**
  - `normalize_password()` per §5 (try `precis-profiles`; fall back to `unicode-normalization` subset and record D-entry).
  - `normalize_username()` (UsernameCaseMapped).
  - Max 256 bytes after normalization.
- **Done when:** tests: NFC vs NFD inputs give identical bytes; U+00A0/U+3000 map to U+0020; control chars rejected; empty rejected; 64 Devanagari chars accepted; 257-byte input rejected.
- **Out of scope:** KDF.

### S04 — Argon2id KDF + key derivation
- **Spec:** §6
- **Read:** core types + normalization modules
- **Do:**
  - `KdfParams` (versioned, serde), `kdf_v1()` default.
  - `derive_keypair()` → 64-byte Argon2id → `from_bytes_mod_order_wide` → reject zero → `X = x·G`; zeroize intermediates.
  - Criterion bench for `kdf_v1`.
- **Done when:** same inputs → same `X`; different salt/params/password → different `X`; bench runs; no `unsafe`.
- **Out of scope:** proofs.

### S05 — Transcript + Schnorr prove/verify
- **Spec:** §8.1–8.3, §15.3
- **Read:** core types, kdf module
- **Do:**
  - `ProofContext {purpose, realm, username, mode, client_binding, challenge_id, nonce}`.
  - Transcript builder with the **exact** labels of §8.1 (one function, used by both prover and verifier).
  - `prove()` with the hedged nonce (§8.2); `verify()` per §8.3.
- **Done when:**
  - happy path verifies;
  - **one tamper test per transcript field** (11 fields) + tampered `R` + tampered `s` all fail;
  - wrong public key fails; identity `R` rejected;
  - all tests pass, clippy clean.
- **Out of scope:** server state, storage.

### S06 — Test vectors, property tests, fuzzing
- **Spec:** §16
- **Read:** crates/unsaid-core/src/
- **Do:**
  - Test-only feature `deterministic-rng`; generator writes `test-vectors/v1.json` (≥ 5 vectors incl. Unicode passwords); a test reads it back and checks every step.
  - `proptest` round-trips; random bytes → decoders never panic.
  - `fuzz/` with cargo-fuzz targets for point, scalar, proof and record decoding.
  - CI job: each fuzz target runs 60 s (nightly toolchain job).
- **Done when:** vectors committed and verified by tests; `cargo +nightly fuzz run <target> -- -max_total_time=60` clean for each target.

### R1 — Crypto core review (new session)
- **Scope:** `git diff review-R0..HEAD` (crates/unsaid-core, fuzz, test-vectors)
- **Checklist:**
  - Transcript labels match SPEC §8.1 exactly and in order; prover and verifier share one builder.
  - Hedged nonce implemented as specified; no way to pass a caller-chosen `r` outside `insecure-demo`.
  - Secrets: zeroize on drop, no `Debug`/`Display` leaks, no logging, no secret-dependent branches.
  - Decoding strictness everywhere; no `unwrap()` on untrusted input.
  - `deterministic-rng` cannot be enabled in release builds.
  - Code clarity: module boundaries, naming, doc comments on public API.
- **Output:** docs/reviews/R1.md → R1f → tag `review-R1`.

---

## Phase 2 — Server, bindings, packages

### S07 — Server state machine + traits (`crates/unsaid-server`)
- **Spec:** §8.3, §8.4, §10.1–10.3, §10.7
- **Read:** unsaid-core public API (lib.rs + docs), SPEC sections, docs/reviews/R1.md (*Hand-offs to S07*, M4, M5)
- **Do:**
  - R1 carry-over, first: M4 (`KdfWindow::check` requires `m_kib ≥ 8·p`; `with_ceiling` rejects `p > 2²⁴ − 1`) and M5 (`normalize` and `fixed` fuzz targets). Then follow R1's *Hand-offs to S07*. Usernames enter the core only as `NormalizedUsername` (D-039).
  - Traits: `UserStore`, `ChallengeStore` (atomic `consume`), `Clock`, `RateLimiter` (stub until S08).
  - In-memory implementations.
  - `register()`, `login_start()`, `login_finish()` with uniform errors, fake salt + dummy key for unknown users.
- **Done when:** tests: real login works; replayed finish fails; expired challenge fails; challenge for user A used for user B fails; unknown-user start response has the same shape and stable salt; timing smoke test (1 000 runs real vs unknown, medians within 10%).
- **Out of scope:** HTTP, Mongo.

### S08 — Rate limiting + lockout
- **Spec:** §10.4
- **Read:** unsaid-server traits + login functions
- **Do:** account backoff (5 fails → 1 s doubling, cap 15 min), lock at 50, per-IP token bucket, reset on success, applies to unknown usernames.
- **Done when:** tests with a fake clock cover every threshold; locked account rejects even a correct proof.

### S09 — WASM bindings (`crates/unsaid-wasm`)
- **Spec:** §15.3, D-entries on single WASM build
- **Read:** core + server public APIs
- **Do:** wasm-bindgen exports for client functions (normalize, derive, prove) and server functions (verify helpers); build for `web` and `nodejs` targets; `getrandom` js feature.
  - R1 carry-over M6: add `cargo check -p unsaid-core --target wasm32-unknown-unknown --locked` to the CI rust job; pin `cargo-fuzz` (`--version`) and a dated nightly in the fuzz job.
- **Done when:** `wasm-pack test --node` passes; a Node script verifies a proof created by the web build (same bytes as test vectors).

### S10 — `@unsaid/client`
- **Spec:** §6 (Web Worker), §15.1
- **Read:** packages/client, wasm bindings `.d.ts`
- **Do:** `createUnsaidClient()`, `register()`, `login()`; Argon2 + proof run inside a Web Worker; typed errors; password string dropped from memory as soon as possible.
- **Done when:** vitest tests (node build of wasm, mocked fetch) pass for register + login; bundle size reported.

### S11 — `@unsaid/server` (Express + Mongo + sessions)
- **Spec:** §8.4, §10.5–10.7, §15.2
- **Read:** packages/server, wasm bindings, unsaid-server API
- **Do:** `unsaidRouter()`, Mongo adapters (TTL index + `findOneAndDelete` for challenges), session cookie + hashed token store, `requireSession()`, logging per §10.6; CI grep check for forbidden log fields.
- **Done when:** supertest integration tests for register/login/replay/unknown user against a test Mongo (docker or `mongodb-memory-server`); log check passes.

### S12 — Minimal demo + e2e + device benchmark
- **Spec:** §17
- **Read:** packages/*, apps/demo (new)
- **Do:** minimal React + Express app (register, login, `/me`); Playwright e2e for register → login → me → logout; `/bench` page timing KDF + proof; record desktop + at least one Android phone result in `docs/benchmarks.md`.
- **Done when:** Playwright passes; benchmark numbers recorded; if Android > 1.5 s, add a D-entry with the decision (keep params / lower / accept).

### R2 — Integration + clarity review (new session)
- **Scope:** `git diff review-R1..HEAD`
- **Checklist:** enumeration on every endpoint; uniform 401s; cookie flags; secrets never logged; challenge consumption really atomic in Mongo; error handling across the WASM boundary; API ergonomics vs SPEC §15; `cargo audit` / `npm audit`; folder and naming clarity; dead code.
- **Output:** docs/reviews/R2.md → R2f → tag `review-R2`. **← MVP core complete (jump to Phase 5 if you want the demo first).**

---

## Phase 3 — Account lifecycle

### S13 — Enumeration-safe registration + email
- **Spec:** §9.1, §10.3
- **Read:** server register path, packages/server router
- **Do:** pending records, verification tokens (hashed, TTL), "someone tried to register" mail, identical responses; Mailpit in docker-compose for dev.
- **Done when:** tests prove responses are byte-identical for free vs taken usernames; verification activates the record.

### S14 — Password change
- **Spec:** §9.3
- **Read:** server login path, client package
- **Do:** `/password/change/start` + `/password/change`, purpose `change-password`, atomic compare-and-swap, revoke other sessions; client `changePassword()`.
- **Done when:** tests: success; wrong old password; a login-purpose proof rejected for change; concurrent changes → one wins; other sessions revoked.

### S15 — Password reset
- **Spec:** §9.4
- **Read:** server email + record update code
- **Do:** request/complete endpoints, hashed single-use 15-min tokens, revoke all sessions; client `completeReset()`.
- **Done when:** tests: success; reused token; expired token; unknown email gives the same response.

### S16 — Record versioning + upgrade flow
- **Spec:** §9.5
- **Read:** record types, login finish, client login
- **Do:** server compares record with current defaults; upgrade challenge in finish response; `/upgrade` endpoint with purpose `upgrade`; client handles it transparently.
- **Done when:** test: a record with older KDF params is upgraded on login and the next login uses new params.

### S17 — bcrypt lazy migration
- **Spec:** §9.6 (lazy)
- **Read:** upgrade flow code
- **Do:** legacy login endpoint (bcrypt verify), upgrade-to-Schnorr on success, delete bcrypt hash.
- **Done when:** test: legacy user logs in once via legacy path, then only via Unsaid; no bcrypt hash remains.

### S18 — bcrypt instant wrapping
- **Spec:** §9.6 (instant), §5 exception
- **Read:** tools/, core KDF, client login
- **Do:** `tools/migrate-bcrypt` CLI (dry-run + apply, deletes `h`), `schnorr-bcrypt-wrap-v1` login path with bcrypt in WASM, auto-upgrade to `schnorr-v1` on next login.
- **Done when:** test DB of bcrypt users migrated; each logs in with their old password; hashes gone; records become `schnorr-v1` after one login.

### R3 — Lifecycle security review (new session)
- **Scope:** `git diff review-R2..HEAD`
- **Checklist:** token storage (hashed, single-use, TTL); race conditions in record swaps; session revocation completeness; enumeration in reset/registration; migration really deletes login-equivalent data; purpose labels enforced; email content does not leak account state to the requester.
- **Output:** docs/reviews/R3.md → R3f → tag `review-R3`.

---

## Phase 4 — OPAQUE mode

### S19 — `unsaid-opaque` crate
- **Spec:** §11
- **Read:** opaque-ke 4.x docs (docs.rs) — record exact ciphersuite types in DECISIONS
- **Do:** ciphersuite definition; `ServerSetup` generation + load from secret; registration + login state machines; dummy-record handling for unknown users.
- **Done when:** Rust tests: register/login; wrong password; unknown user indistinguishable in message shape; serialized messages round-trip.

### S20 — OPAQUE through WASM + packages (split into S20a / S20b in S20a: too big for one session)

### S20a — OPAQUE through WASM + packages: register + login
- **Spec:** §11 (messages), §3 (mixed modes), §7, §8.4–8.5, §9.1, §10
- **Read:** unsaid-opaque API, wasm crate, both packages, unsaid-server record/messages
- **Do:** `opaque-v1` records in `unsaid-server` (`opaque_record`); WASM client + server OPAQUE exports;
  `/opaque/register/start|finish`, `/opaque/login/start|finish` routes (router option `opaqueServerSetup`);
  `/login/start` answers `mode: "opaque-v1"` and the client then runs the OPAQUE flow; client option
  `mode` for new records; Mongo storage (record + login state in the challenge doc); per-account
  counting at `/opaque/login/start` (D-063).
- **Done when:** Rust + WASM tests for the exports; server tests (register, verify, login, wrong
  password, unknown user same shape, counting/lockout, Schnorr and OPAQUE users coexist); client
  tests (register + login against the nodejs build, flow chosen from `mode`).

### S20b — OPAQUE change + reset + Playwright e2e
- **Spec:** §11, §9.3, §9.4
- **Read:** S20a's files (router, client, WASM opaque module), apps/demo + Playwright config
- **Do:** OPAQUE password change = OPAQUE login + registration under the session
  (`/opaque/password/change/start` → `/opaque/password/change`, counted, compare-and-swap, sessions
  revoked, D-063); reset re-runs OPAQUE registration (`/opaque/register/start` +
  `/opaque/password/reset/complete`); client `changePassword`/`completeReset` for OPAQUE accounts.
- **Done when:** Playwright e2e for an OPAQUE user (register, login, change); a Schnorr user and an OPAQUE user coexist.

### S21 — Mutual auth check + benchmarks
- **Spec:** §11 (mutual auth), §17
- **Read:** client OPAQUE flow, docs/benchmarks.md
- **Do:** client aborts on server-auth failure (test with a wrong `ServerSetup`); criterion + browser benchmarks: Mode 1 vs Mode 3 vs bcrypt; update docs/benchmarks.md.
- **Done when:** mutual-auth failure test passes; benchmark table published.

### R4 — OPAQUE review (new session)
- **Scope:** `git diff review-R3..HEAD`
- **Checklist:** no custom OPAQUE crypto; `ServerSetup` never touches the user DB or logs; version pins; uniform errors; KSF params match `kdf_v1`; message decoding failures handled without panics (fuzz target added?).
- **Output:** docs/reviews/R4.md → R4f → tag `review-R4`.

---

## Phase 5 — Attack lab (`apps/demo`)

### S22 — Lab shell + network inspector
- **Spec:** §14 (panel 1)
- **Read:** apps/demo
- **Do:** side-by-side Legacy (bcrypt, password sent) vs Unsaid UI; inspector panel showing exact request bodies of both.
- **Done when:** Playwright snapshot shows the plaintext password in the legacy body and only `commitment`/`response` in Unsaid.

### S23 — Replay + breach/dictionary demos
- **Spec:** §14 (panels 2–3)
- **Read:** apps/demo, test helpers
- **Do:** replay button (capture + resend → 401); "dump DB" + Web Worker cracker with a small wordlist against bcrypt, schnorr-v1, opaque-v1 records; results table with explanations.
- **Done when:** demo shows weak passwords cracked for bcrypt and Schnorr, OPAQUE uncrackable without `ServerSetup`; explanation text matches SPEC §2.2.

### S24 — Nonce-reuse + phishing demos
- **Spec:** §14 (panels 4–5, `insecure-demo` rules)
- **Read:** core prove(), apps/demo
- **Do:** `insecure-demo` Cargo feature (fixed `r`), red banner, key-recovery panel; phishing page capturing the password with explanation; CI check that release WASM lacks the feature (e.g. exported symbol / build flag check).
- **Done when:** recovery panel logs in as the victim; CI check fails if the feature leaks into a release build.

### R5 — Attack lab review (new session)
- **Scope:** `git diff review-R4..HEAD`
- **Checklist:** every claim in the lab text is accurate per SPEC §2.2; `insecure-demo` containment; UX clarity for a non-expert viewer; demo deploy instructions work from a clean clone.
- **Output:** docs/reviews/R5.md → R5f → tag `review-R5`. **← MVP complete.**

---

## Phase 6 — Code integrity

### S25 — Reproducible builds + SRI
- **Spec:** §13.1
- **Read:** CI workflows, build scripts
- **Do:** pin wasm-pack/wasm-bindgen, `SOURCE_DATE_EPOCH`, CI double-build hash comparison, script to output SHA-256 + SRI; demo uses SRI attributes.
- **Done when:** two clean CI builds produce identical hashes; SRI in demo HTML verified in the browser.

### S26 — WEBCAT spike
- **Spec:** §13.2
- **Read:** current WEBCAT docs/repo (fetch at session time — it is evolving)
- **Do:** evaluate tooling; if usable, produce a manifest + enrollment notes for the demo; otherwise write `docs/code-integrity.md` with the integration plan and blockers.
- **Done when:** either a working manifest verified by the WEBCAT extension, or the doc with a clear plan; D-entry recording the outcome.

### S27 — Extension mode (origin binding)
- **Spec:** §13.3, §8.1 (`client-binding`)
- **Read:** packages/client, core ProofContext, extension/ (new)
- **Do:** MV3 extension bundling the WASM SDK; origin taken from `sender.origin`/tab URL; page ↔ content script ↔ service worker messaging with origin checks; server `requireOriginBinding`. **R4 M4 (D-069):** a client option for OPAQUE-only deployments that refuses a `schnorr-v1` (or any non-OPAQUE) mode answer with `unsupported_mode` before sending anything, so a rewritten `login/start`/`password/change/start` answer cannot downgrade an OPAQUE account to a Schnorr proof (an offline guessing oracle, SPEC §2.4); the extension pins it for OPAQUE accounts.
  **From S24 (D-072):** the second half of the attack lab's phishing panel (SPEC §14 panel 5): the same fake page with extension mode, showing the binding mismatch; replace the placeholder in `apps/demo/src/web/LabPhishing.tsx`.
- **Done when:** e2e: extension login works on the real origin; proof generated for a phishing origin is rejected by the real server; `web-unbound` rejected when binding is required; an OPAQUE-only client refuses a Schnorr mode answer and sends no proof; the lab's phishing panel shows the extension-mode binding mismatch.

### R6 — Code-integrity review (new session)
- **Scope:** `git diff review-R5..HEAD`
- **Checklist:** page JavaScript cannot influence the origin used in the transcript; extension permissions minimal; reproducibility really holds; docs honest about what WEBCAT/extension do and don't solve.
- **Output:** docs/reviews/R6.md → R6f → tag `review-R6`.

---

## Phase 7 — Policy proofs (stretch / research)

### S28 — Noir setup + length circuit
- **Spec:** §12.3 (constraint 1, 4), §12.4
- **Read:** circuits/ (new); pin Noir + Barretenberg versions in DECISIONS
- **Do:** `circuits/policy` with padded password input, `len >= min_len`, zero padding, `reg_binding` constrained; Noir tests; NoirJS/bb.js proof in browser + verification in Node.
- **Done when:** circuit tests (valid, short, padding cheat, len > 256) pass; browser proof verified by Node; proving time recorded.

### S29 — Blocklist builder
- **Spec:** §12.3 (blocklist)
- **Read:** core normalization, tools/
- **Do:** `tools/blocklist`: download/import a permissively licensed common-password list (verify + record license), OpaqueString-normalize, Poseidon2 pack + hash (must match the circuit), sort, sentinels, Merkle tree, export root + leaves file.
- **Done when:** builder output is deterministic (same input → same root); a cross-check test proves Rust/TS hashing equals the Noir hashing for sample passwords.

### S30 — Non-membership circuit + integration
- **Spec:** §12.3 (constraints 2–3), §9.1
- **Read:** circuits/policy, tools/blocklist output, register path
- **Do:** add Poseidon2 hash + adjacency + Merkle path checks; client builds witness (fetches leaves/paths); server verifies when `policy.requireProof`.
- **Done when:** circuit tests: blocklisted password cannot produce a proof; non-adjacent leaves rejected; valid password passes; e2e registration with proof required.

### S31 — HIBP fallback + policy UX
- **Spec:** §12.1–12.2
- **Read:** packages/client, demo registration page
- **Do:** client-side HIBP range check with `Add-Padding: true`, opt-in config; NIST-style guidance messages (length, blocklisted, breached); `autocomplete` attributes; paste allowed.
  **From R5 M9 (D-075):** keep the attack lab working once §12.1 is enforced in the client: the breach panel's victims use `sunshine` and `trustno1` (`apps/demo/src/web/wordlist.ts`, `LabAttacks.tsx` "Add victim accounts"). Either register them through a lab-only policy bypass, or let the panel show the policy refusing them on the Unsaid side while the legacy site accepts them (a lesson in itself).
- **Done when:** tests with a mocked HIBP response; manual check in the demo.

### R7 — Circuit review (new session)
- **Scope:** `git diff review-R6..HEAD`
- **Checklist:** under-constrained signals (every witness value constrained?); field comparison correctness; packing identical in builder, client and circuit; public-input binding cannot be stripped; §12.4 limitation documented in user-facing docs.
- **Output:** docs/reviews/R7.md → R7f → tag `review-R7`.

---

## Phase 8 — Assurance and release

### S32 — ProVerif model
- **Spec:** §16 (formal)
- **Read:** docs/protocol.md, formal/ (new)
- **Do:** model of Mode 1/2 login; queries: injective agreement, replay, `weaksecret` on the password with and without leaked `X`; README explaining results.
- **Done when:** ProVerif runs; results match expectations (agreement holds; weaksecret fails once `X` leaks — documented as the Mode 1/2 limit).

### S33a — Operator tooling + OPAQUE timing smoke tests (R3 M3; D-061, D-090)
- **Spec:** §10.2, §9.6, §10.4
- **Read:** tools/, packages/server router login path + stores, D-052, D-054, D-055, D-059, D-061
- **Do:** `tools/force-reset` (list, and with `--apply` force-reset, records by mode, `kdf` and age, including wrapped records past `wrap.maxAgeDays`; counts and ids only). *The unlock mail (R3 M5) was split off to S33d (owner ruling, D-090): it needs a Rust/WASM verifier change outside this card's Read list.*
- **Also (R4 M3, carried by R5, D-075):** timing smoke tests in `packages/server/test/timing.test.ts` for `/opaque/login/start` (active / unknown / locked) and `/opaque/register/start` (free / taken).
- **Done when:** tests: the tool lists and resets the right records (dry run writes nothing); the OPAQUE timing smoke tests pass.

### S33d — Unlock mail on a correct proof for a locked account (R3 M5; D-061, D-090)
- **Spec:** §10.2, §10.3, §10.4, §9.4
- **Read:** crates/unsaid-server (proof verification, `Server::login_finish`, `UserStore`/`RateLimiter` reset parts), crates/unsaid-wasm (`ServerContext.verifyLoginProof`), packages/server (router `login/finish`, stores, mongo.ts, test/harness.ts, test/timing.test.ts), apps/demo's store wrapper (it forwards `UserStore` methods), D-023, D-052, D-055, D-063, D-090
- **Do:** the verifier also yields a constant-time "correct proof, but the record is `locked`" bit (`subtle`, no early return; the answer stays the uniform 401, so no wire or transcript change); on it, `login/finish` issues a reset token to the record's address and queues the unlock (reset) mail, under the reset cap of 3 per address per hour (§10.4); every counted 401 of `login/finish` does the same store work (a dead-token write as D-052 (3)), so a guesser cannot tell from timing; the Rust reference `Server` follows the same order. **Schnorr modes only** (owner ruling, D-090): an OPAQUE locked account keeps opaque-ke's dummy record (D-063) and unlocks by reset. Decide whether a wrapped record past `wrap.maxAgeDays` that `tools/force-reset` locked counts as "correct" (its proof still verifies against the wrap key).
- **Done when:** a correct proof for a locked account queues exactly one unlock mail (and none past the cap); a wrong proof for a locked account, a wrong proof for an active account and an unknown user queue none; status, body, headers and log line are identical in all four cases; timing smoke test `login/finish` locked + correct vs locked + wrong vs active + wrong within 10%; Rust tests for the bit.

### S33b — Client integrity hardening (R6 M1 + carry-forward, D-080)
- **Spec:** §13.1, §13.3
- **Read:** packages/client (`extension.ts`, engine loading), extension/src/content-script.ts, docs/reproducible-builds.md, D-076, D-078, D-080
- **Do:** (1) R6 M1: after the extension handshake, page ↔ content-script traffic moves onto a `MessageChannel` (the page sends `open` with a transferred port; the content script uses `event.ports[0]`), so password-carrying requests are no longer broadcast `window` `message` events. (2) R6 carry-forward (D-076): `@unsaid/client` fetches the `.wasm` with `fetch(url, { integrity })`, the SRI string compiled into the pinned entry script; document what that closes in `docs/reproducible-builds.md`.
- **Done when:** client unit test: no `window` message event carries a `request` after `open`; the extension e2e still passes; the SRI e2e shows a changed `.wasm` is refused; the release double build stays identical.

### S33c — Demo policy proof end-to-end (R7 carry-forward, D-083 (c)/(d), D-088)
- **Spec:** §12.2–12.3, §9.1, §17
- **Read:** apps/demo (server config, register page, e2e/policy.spec.ts), packages/client (`policy` option, `scripts/bundle-size.mjs`), circuits/policy-js/artifacts, tools/blocklist/README.md, D-083, D-084, D-086
- **Do:** the demo serves `policy.json`, `tools/blocklist/out/tree.bin` and `policy.crs` from its own origin (no third-party request), its server turns on `policy.requireProof`, and the register page's client gets the matching `policy` (`minLength` 15, the committed root, the three URLs). The bundle report shows the lazily imported prover (NoirJS + bb.js) as its own chunk (esbuild `splitting`) instead of inlining it into the worker row.
- **Done when:** Playwright: a compliant password registers with a real proof (the request carries `policy_proof`; no request reaches Aztec's CRS hosts); a short or blocklisted password is refused before anything is posted; the existing policy and lab e2e still pass; the bundle report lists main thread, worker, prover chunk and `.wasm` separately.

### S33 — Security docs + PQ roadmap + README
- **Spec:** §2.3, §18, §19
- **Read:** docs/*, reviews/*
- **Do:** `docs/security.md` (protects / doesn't protect, with SPEC §2.3 statements and the §2.4 known-limitations list reproduced verbatim; deployment checklist, secret rotation), `docs/pq-roadmap.md`, README leading with what's new (attack lab, migration, ZK blocklist proof, code integrity), NIST compliance table.
- **Done when:** every statement in SPEC §2.3 appears verbatim or stronger; README quick start works from a clean clone.

### S34 — Passport strategy + React hook
- **Spec:** §15, §18
- **Read:** packages/server, packages/client
- **Do:** `passport-unsaid` strategy; `@unsaid/react` `useUnsaid()` hook; examples.
- **Done when:** example apps run; tests pass.

### S35 — Release v0.1.0 (split into S35a / S35b in S35a: too big for one session, D-096)
Every npm package was `private`, exported raw `.ts` source and linked the gitignored wasm-pack output, so npm provenance first needs a JS build for about seven packages.

### S35a — Release v0.1.0: crates, release workflow, docs
- **Spec:** §13.1, §16
- **Read:** CI, package manifests
- **Do:** name-clash check on npm/crates.io; `unsaid-core`, `unsaid-server`, `unsaid-opaque` publishable at 0.1.0 and `cargo publish --dry-run` (also in CI); tag-triggered release workflow (signed annotated tag on `main`, reproducible build, draft GitHub release with bundle hashes + SRI, `cargo publish`, `pnpm -r publish --provenance` behind a `release` environment); CHANGELOG; SECURITY.md disclosure policy; release notes with bundle hashes + SRI; `docs/release.md` checklist. Owner rulings: crates core/server/opaque only, GitHub private reporting, signed tag `v0.1.0` after R8f (R8 card).
- **Done when:** dry runs pass; release checklist in docs complete.

### S35b — Release v0.1.0: npm packages
- **Spec:** §13.1, §15
- **Read:** packages/*, circuits/policy-js, tools/blocklist (manifests + build config), `.github/workflows/release.yml`, `docs/release.md`
- **Do:** a WASM npm package (web + node builds) replacing the `link:` dependencies for consumers; JS + `.d.ts` builds and `exports` for `@unsaid/client`, `@unsaid/server`, `@unsaid/react`, `passport-unsaid`, `@unsaid/policy-circuit`, `@unsaid/blocklist` (how the policy assets ship); drop `private`, set 0.1.0, `files`, `repository`, `publishConfig.provenance`; `@types/passport-strategy` placement (D-095); the build step in the release workflow's npm job.
- **Done when:** `pnpm -r publish --dry-run` lists exactly the intended packages and files; the packed tarballs install into a clean directory outside the workspace and a smoke script registers + logs in with them; release checklist updated.

### R8 — Final full-repo review (new session)
- **Scope:** whole repository
- **Checklist:** everything from R0–R7 checklists; docs match code; no TODOs in security paths; dependency audit; fresh-clone setup works.
- **Output:** docs/reviews/R8.md → R8f → tag `v0.1.0`.
