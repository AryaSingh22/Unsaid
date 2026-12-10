# Releasing Unsaid

How a version goes out, and the checklist for each release. Written in S35a (D-096) for v0.1.0.
SPEC §13.1 asks that every release publish SHA-256 hashes and SRI strings for its bundles; the
release workflow (`.github/workflows/release.yml`) does that from a signed tag.

## What a release publishes

| Channel | What | How |
|---|---|---|
| GitHub release | Release notes; `SHA256SUMS` and `integrity.json` for every bundle file; deterministic tarballs of the WASM (web, node), demo and extension bundles | `release` job, as a **draft** the maintainer publishes by hand |
| crates.io | `unsaid-core`, `unsaid-opaque`, `unsaid-server` | `crates` job, `cargo publish` (environment `release`) |
| npm | every workspace package without `"private": true`, with provenance | `npm` job, `pnpm -r publish --provenance` (environment `release`). **v0.1.0 after S35a: none yet**; S35b makes the packages publishable |

`docs/releases/v0.1.0-candidate.md` shows the notes `tools/release-notes.mjs` generates, from a
clean build of the S35a commit. Those are not the release's hashes: the workflow regenerates them
from the tag.

Not published: `unsaid-wasm` on crates.io (its artifact is the wasm-pack output, owner ruling,
D-096), `unsaid-blocklist-normalize` and `unsaid-fuzz` (dev tools), the attack lab (never deploy it).

## Name check (2026-12-10)

Queried the registries' public APIs (crates.io `GET /api/v1/crates/<name>`, npm registry
`GET /<name>` and `GET /-/org/<scope>/package`). 404 = free.

| Registry | Name | Result |
|---|---|---|
| crates.io | `unsaid`, `unsaid-core`, `unsaid-server`, `unsaid-opaque`, `unsaid-wasm` | all free |
| npm | `unsaid`, `unsaid-wasm`, `passport-unsaid` | all free |
| npm | `@unsaid/client`, `@unsaid/server`, `@unsaid/react`, `@unsaid/wasm`, `@unsaid/policy-circuit`, `@unsaid/blocklist` | all free |
| npm | org `@unsaid` | does not exist (control: org `types` → 200); no package uses the scope |

A name is only held once it is published (crates) or the org is created (npm). Re-run the check
right before the first publish; if the npm org `unsaid` is gone, S35b must pick another scope.

## One-time setup (before the first release)

- [ ] **npm org.** Create the free npm org `unsaid` (npmjs.com → Add Organization) to hold the
      `@unsaid` scope, and reserve `passport-unsaid` with the first publish.
- [ ] **crates.io token.** crates.io → Account Settings → API Tokens: scopes `publish-new` and
      `publish-update`, crates `unsaid-core`, `unsaid-opaque`, `unsaid-server`, with an expiry.
      Store it as the repository secret `CARGO_REGISTRY_TOKEN`. After the first publish, the token
      can be replaced by crates.io trusted publishing for this workflow.
- [ ] **npm token** (S35b). A granular access token with publish rights on `@unsaid/*` and
      `passport-unsaid`, as the secret `NPM_TOKEN`. After the first publish, switch each package
      to npm trusted publishing for `release.yml` and delete the token.
- [ ] **Environment.** Settings → Environments → `release`: required reviewer = the maintainer,
      deployment tags `v*` only. Put both secrets in this environment, not the repository.
- [ ] **Private vulnerability reporting.** Settings → Code security → enable it (SECURITY.md
      points reporters to it).
- [ ] **Tag signing.** Git signs with SSH (`gpg.format = ssh`, `user.signingkey` = the public key).
      Add the same key on GitHub as a *Signing key* so tags show *Verified*, and give git a list of
      trusted signers so `git tag -v` works locally:
      ```bash
      echo "$(git config user.email) namespaces=\"git\" $(cat ~/.ssh/id_ed25519.pub)" >> ~/.config/git/allowed_signers
      git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
      ```
- [ ] **First CI run.** Nothing has been pushed since S00a (R6 ruling 3), so no CI job has ever
      run on GitHub, including the reproducible double build (S25 still 🟨) and the circuits job.
      Push `main` and get every job green before the first tag.

## Release checklist

Copy this list into the release's tracking issue and tick it there.

### Before the tag
- [ ] The final review is done and its fixes are merged (v0.1.0: R8 → R8f, PLAN.md).
- [ ] `main` is pushed and **every** CI job is green on the commit to be tagged: Rust (incl.
      `cargo publish --dry-run`), fuzz, WASM, circuits, TypeScript, E2E, reproducible build
      (a = b), log-field check, dependency audit. An audit finding is fixed or has a DECISIONS
      entry (D-069 and D-070 cover the open ones).
- [ ] Versions: `[workspace.package] version` in `Cargo.toml` is the release version; both
      lockfiles are current (`cargo metadata --locked`, also with `--manifest-path fuzz/Cargo.toml`).
      From S35b on, the npm packages carry the same version.
- [ ] `cargo publish --dry-run --locked -p unsaid-core -p unsaid-opaque -p unsaid-server` passes
      locally, without yanked-crate warnings.
- [ ] `CHANGELOG.md`: the version's section is complete and dated (`## [0.1.0] - YYYY-MM-DD`);
      the workflow refuses an undated one. Credit reporters of fixed vulnerabilities.
- [ ] `docs/security.md` still matches the code (protects / does not protect, known limitations);
      `SECURITY.md` lists the version as supported.
- [ ] Local release build from a **clean clone** of the commit (not a working tree; `node_modules`
      from another OS breaks the build) and a notes preview:
      ```bash
      git clone --branch main <repo> /tmp/unsaid-rel && cd /tmp/unsaid-rel
      pnpm install --frozen-lockfile && bash tools/release-build.sh all
      node tools/release-notes.mjs --version 0.1.0 --commit "$(git rev-parse HEAD)" \
        --hashes target/release-hashes --changelog CHANGELOG.md > /tmp/notes.md
      ```
      Its `SHA256SUMS` equals the CI reproducible job's for the same commit.

### Tag
- [ ] Create a **signed, annotated** tag on that `main` commit and verify it:
      ```bash
      git switch main && git pull --ff-only
      git tag -s v0.1.0 -m "Unsaid v0.1.0"
      git tag -v v0.1.0          # "Good \"git\" signature for <email> with ED25519 key ..."
      git push origin v0.1.0
      ```
      Never move or re-create a tag once pushed. A mistake gets a new patch version.

### Release workflow
- [ ] `check` passes (annotated, signed, on `main`, version = Cargo = CHANGELOG).
- [ ] `build` passes and its notes list the same `SHA256SUMS` as the local build and as CI's
      reproducible job for this commit.
- [ ] Review the **draft** release: notes, `SHA256SUMS`, `integrity.json`, four tarballs.
- [ ] Approve the `release` environment: `crates` publishes the three crates; `npm` publishes the
      non-private packages with provenance (none for v0.1.0 before S35b).
- [ ] Publish the draft release.

### After
- [ ] crates.io shows `unsaid-core`, `unsaid-opaque` and `unsaid-server` at the version; a scratch
      project with `cargo add unsaid-core@0.1.0` builds.
- [ ] npm (S35b on): each package shows the provenance badge; `npm audit signatures` in a scratch
      install reports verified signatures and attestations.
- [ ] Someone other than the maintainer rebuilds from the tag and gets the published `SHA256SUMS`
      (docs/reproducible-builds.md).
- [ ] `CHANGELOG.md`: a new empty `## [Unreleased]` stays on top; the compare links are current.
- [ ] Bump `[workspace.package] version` to the next development version only when the next
      change needs it (crates.io and npm refuse a republished version anyway).

## If something goes wrong

- **Before any registry publish** (the `release` environment is not yet approved): delete the
  draft release, fix on `main`, and release the next patch version. Do not reuse the tag.
- **A published crate is broken:** `cargo yank --version X -p <crate>` stops new lockfiles from
  picking it (it is never deleted), then release a fixed patch version.
- **A published npm version is broken:** `npm deprecate <pkg>@X "<reason>"`; `npm unpublish` only
  within 72 hours and only if nothing depends on it. Then a fixed patch version.
- **A security fix:** follow `SECURITY.md` (private advisory first, coordinated disclosure), then
  this checklist for the patch release, and publish the advisory with it.
- **Hashes differ** between CI's two builds, or between the release and an independent rebuild:
  stop. Do not publish the draft. Diff the uploaded bundles (CI keeps them 7 days) and treat an
  unexplained difference as a security issue.
