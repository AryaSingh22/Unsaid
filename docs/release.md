# Releasing Unsaid

How a version goes out, and the checklist for each release. Written in S35a (D-096) for v0.1.0;
the npm packages were added in S35b (D-097); v0.1.0 went out in REL (D-100), and REL2 (D-101)
moved both registries to trusted publishing.
SPEC §13.1 asks that every release publish SHA-256 hashes and SRI strings for its bundles; the
release workflow (`.github/workflows/release.yml`) does that from a signed tag.

## What a release publishes

| Channel | What | How |
|---|---|---|
| GitHub release | Release notes; `SHA256SUMS` and `integrity.json` for every bundle file; deterministic tarballs of the WASM (web, node), demo and extension bundles | `release` job, as a **draft** the maintainer publishes by hand |
| crates.io | `unsaid-core`, `unsaid-opaque`, `unsaid-server` | `crates` job: `rust-lang/crates-io-auth-action` (trusted publishing), then `cargo publish` (environment `release`) |
| npm | the seven packages below, with provenance | `npm` job: `tree.bin`, `tools/npm-smoke/run.mjs`, then `pnpm -r publish --provenance` through npm 11 (trusted publishing; environment `release`) |

Neither job reads a stored registry token (D-101). Each authenticates with the job's GitHub OIDC
token, which crates.io and npm accept only from `AryaSingh22/Unsaid`, workflow `release.yml`,
environment `release` (see [Trusted publishing](#trusted-publishing-rel2-d-101)).

`docs/releases/v0.1.0-candidate.md` shows the notes `tools/release-notes.mjs` generates, from a
clean build of the S35a commit. Those are not the release's hashes: the workflow regenerates them
from the tag.

## npm packages (S35b, D-097)

`pnpm -r publish` publishes every workspace package without `"private": true`. These seven, in
dependency order; everything else (`demo`, `@unsaid/extension`, `@unsaid/force-reset`,
`@unsaid/migrate-bcrypt`, the root) stays private:

| Package | Directory | Ships |
|---|---|---|
| `@unsaid/wasm` | `packages/wasm` | the wasm-pack release builds: `web/` (`@unsaid/wasm/web`, plus its `.wasm` as an export) and `node/` (`@unsaid/wasm/node`) |
| `@unsaid/blocklist` | `tools/blocklist` | `dist/` (library, no CLI), `root.json`, `out/tree.bin` (6.4 MB, export `./tree.bin`) |
| `@unsaid/policy-circuit` | `circuits/policy-js` | `dist/`, `artifacts/policy.json`, `policy.vk`, `policy.crs` (exports `./artifacts/*`) |
| `@unsaid/client` | `packages/client` | `dist/` (with `worker.js` and the lazy `policy-prover.js`) |
| `@unsaid/server` | `packages/server` | `dist/` |
| `@unsaid/react` | `packages/react` | `dist/` |
| `passport-unsaid` | `packages/passport` | `dist/` |

How they are built:

- In the workspace, `exports` point at `src/*.ts` (tests, the demo and the examples use the
  source); `publishConfig.exports` points at `dist/`, and pnpm swaps it in when packing.
- Each package's `prepack` is `tools/npm-build.mjs`: a clean `tsc -p tsconfig.build.json` (JS +
  `.d.ts`, no source maps), the client's worker URL rewritten from `./worker.ts` to `./worker.js`,
  and checks (every relative import ends in `.js` and exists, no bare import outside
  `dependencies`/`peerDependencies`, every `publishConfig.exports` target exists, `tree.bin`
  matches `root.json`), then the two license files. So a pack or publish always ships a fresh build.
- `@unsaid/wasm`: `packages/wasm/web` and `node` are links to `crates/unsaid-wasm/pkg/{web,node}`
  (created by the root `postinstall`). Its `prepack` runs `tools/check-release-wasm.mjs` on that
  output and replaces the links with copies of exactly the five files per target; `postpack`
  restores the links. Build the WASM with `tools/release-build.sh wasm` before packing.
- `@unsaid/blocklist` needs `out/tree.bin`: `pnpm --filter @unsaid/blocklist build-list` (cargo).
- Dependencies between them: `workspace:*` (published as the exact version) where the protocol
  or the circuit must match (`@unsaid/wasm`, `@unsaid/policy-circuit`, `@unsaid/blocklist`);
  `workspace:^` for `@unsaid/react` → `@unsaid/client` and the `passport-unsaid` peer on
  `@unsaid/server`. Type packages a public `.d.ts` needs: `@types/passport-strategy` is a
  dependency of `passport-unsaid` (its strategy class extends `passport-strategy`'s);
  `@types/express` and `@types/react` are optional peers, as Express and React are the app's.
- Policy assets for apps: serve `@unsaid/policy-circuit/artifacts/policy.json`, `policy.crs` and
  `@unsaid/blocklist/tree.bin` as static files (`packages/client/README.md`).

Check locally (needs the WASM builds, `tree.bin`, and network access for the smoke's
third-party packages and MongoDB binary):

```bash
pnpm -r publish --dry-run --no-git-checks --access public   # exactly the seven packages, their files
node tools/npm-smoke/run.mjs     # pack → clean install outside the workspace → typecheck → register + log in
```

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
right before the first publish; if the npm org `unsaid` is taken by then, the six scoped packages
need another scope.

## One-time setup (before the first release)

- [ ] **npm org.** Create the free npm org `unsaid` (npmjs.com → Add Organization) to hold the
      `@unsaid` scope, and reserve `passport-unsaid` with the first publish.
Done for v0.1.0 (D-100). The two token steps only applied to the first publish: neither registry
lets you set up trusted publishing for a name that does not exist yet. Since REL2 the workflow
uses no tokens (see [Trusted publishing](#trusted-publishing-rel2-d-101)). Follow these steps
again only to bootstrap a new crate or package.

- [x] **crates.io token** (first publish of a crate only). crates.io → Account Settings → API
      Tokens: **one** crate pattern `unsaid-*` (not one pattern per crate: v0.1.0's first attempt
      with three patterns failed, and the `unsaid-*` token worked, D-100), scopes `publish-new`
      and `publish-update`, a short expiry. Store it as the secret `CARGO_REGISTRY_TOKEN` of the
      `release` environment, and point the `crates` job's `CARGO_REGISTRY_TOKEN` at
      `secrets.CARGO_REGISTRY_TOKEN` for that one release. After it publishes, add the crate's
      trusted publisher, revoke the token, delete the secret and restore the job.
- [x] **npm token** (first publish of a package only). A granular access token with publish
      rights on the new package, as the `release` environment secret `NPM_TOKEN`, passed as
      `NODE_AUTH_TOKEN` to the publish step, with `registry-url: https://registry.npmjs.org` on
      `setup-node`, for that one release. Then add the package's trusted publisher, delete the
      token and the secret, and restore the job.
- [x] **Environment.** Settings → Environments → `release`: required reviewer = the maintainer,
      deployment tags `v*` only. Trusted publishers name this environment, so the approval gates
      every registry publish. It holds no registry secrets after REL2.
- [ ] **Private vulnerability reporting.** Settings → Code security → enable it (SECURITY.md
      points reporters to it).
- [ ] **Tag signing.** Git signs with SSH (`gpg.format = ssh`, `user.signingkey` = the public key).
      Add the same key on GitHub as a *Signing key* so tags show *Verified*, and give git a list of
      trusted signers so `git tag -v` works locally:
      ```bash
      echo "$(git config user.email) namespaces=\"git\" $(cat ~/.ssh/id_ed25519.pub)" >> ~/.config/git/allowed_signers
      git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers
      ```
- [x] **First CI run.** Done in R8f: every job green on `fa4da7f` (run 48514026328, D-099),
      including the reproducible double build (S25 ✅) and the circuits job. `release.yml` first
      ran for `v0.1.0` (run 48626073347, D-100).

## Trusted publishing (REL2, D-101)

v0.1.0 was published with tokens. From the next release on, `release.yml` authenticates by
trusted publishing (OpenID Connect): GitHub gives the job a signed token naming the repository,
workflow, environment and ref, and the registry exchanges it for a short-lived publish credential.
Nothing long-lived is stored, so there is nothing in the repository or the environment to leak.

- **crates.io:** the `crates` job has `id-token: write` and runs `rust-lang/crates-io-auth-action@v1`,
  which returns a token valid for 30 minutes and revokes it when the job ends. `cargo publish`
  reads it as `CARGO_REGISTRY_TOKEN`.
- **npm:** trusted publishing needs npm ≥ 11.5.1, and Node 22 ships npm 10. The `npm` job installs
  `npm@11.21.3`. `pnpm publish` (pnpm 10) packs each package and hands the tarball to that npm
  for the upload, and npm does the OIDC exchange. `setup-node` has no `registry-url`, so no
  `.npmrc` with a placeholder token gets in the way. Provenance is still published (npm makes it
  automatically for trusted publishing; `--provenance` stays explicit).

### Registry settings (owner, once per crate and package)

Use the same values everywhere. The environment field is optional on both registries, but set it:
it ties publishing to the approval gate.

| Field | Value |
|---|---|
| Owner / organization or user | `AryaSingh22` |
| Repository | `Unsaid` |
| Workflow filename | `release.yml` (the file name only, not the path) |
| Environment | `release` |

- [ ] **crates.io**, for `unsaid-core`, `unsaid-opaque` and `unsaid-server`: crate page →
      Settings → Trusted Publishing → Add → GitHub, with the values above.
- [ ] **npm**, for `@unsaid/wasm`, `@unsaid/blocklist`, `@unsaid/policy-circuit`, `@unsaid/client`,
      `@unsaid/server`, `@unsaid/react` and `passport-unsaid`: package page → Settings → Trusted
      Publisher → GitHub Actions, with the values above.
- [ ] **npm**, each of the seven packages: Settings → Publishing access → "Require two-factor
      authentication and disallow tokens". Trusted publishing still works with this set, and a
      leaked token can no longer publish.
- [ ] **Delete the tokens:** revoke the crates.io API token (Account Settings → API Tokens) and
      delete the npm granular token (Access Tokens). Then delete the `CARGO_REGISTRY_TOKEN` and
      `NPM_TOKEN` secrets from the `release` environment (Settings → Environments → `release`).

The new jobs first run at the next tag; nothing can test them sooner. If one fails to
authenticate, nothing has been published by that job: `cargo publish` and npm both refuse before
uploading. Check the trusted-publisher fields against the table (a wrong repository, workflow or
environment name is the usual cause), fix them, and re-run only the failed job, as in D-100. For
npm, check which packages the publish summary lists: a re-run publishes only what is still
missing, because npm refuses a version that already exists.

## Release checklist

Copy this list into the release's tracking issue and tick it there.

### Before the tag
- [ ] The final review is done and its fixes are merged (v0.1.0: R8 → R8f, PLAN.md).
- [ ] `main` is pushed and **every** CI job is green on the commit to be tagged: Rust (incl.
      `cargo publish --dry-run`), fuzz, WASM, circuits, TypeScript, E2E, reproducible build
      (a = b), log-field check, dependency audit. An audit finding is fixed or has a DECISIONS
      entry (D-098 rules on the two Rust advisories in `.cargo/audit.toml`).
- [ ] Versions: `[workspace.package] version` in `Cargo.toml` is the release version; both
      lockfiles are current (`cargo metadata --locked`, also with `--manifest-path fuzz/Cargo.toml`).
      The seven npm packages carry the same version in their `package.json`:
      `node -e 'for (const d of ["packages/wasm","tools/blocklist","circuits/policy-js","packages/client","packages/server","packages/react","packages/passport"]) console.log(require("./"+d+"/package.json").version, d)'`.
- [ ] `cargo publish --dry-run --locked -p unsaid-core -p unsaid-opaque -p unsaid-server` passes
      locally, without yanked-crate warnings.
- [ ] `pnpm -r publish --dry-run --no-git-checks --access public` lists exactly the seven npm
      packages with the files in the table above, and `node tools/npm-smoke/run.mjs` passes (CI's
      TypeScript job runs the smoke too).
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
- [ ] Approve the `release` environment: `crates` gets a trusted-publishing token and publishes
      the three crates; `npm` builds `tree.bin` (root.json unchanged), runs the npm smoke test and
      publishes the seven packages by trusted publishing, with provenance.
- [ ] Publish the draft release.

### After
- [ ] crates.io shows `unsaid-core`, `unsaid-opaque` and `unsaid-server` at the version; a scratch
      project with `cargo add unsaid-core@0.1.0` builds.
- [ ] npm: each of the seven packages shows the version and the provenance badge; in a scratch
      directory `npm install @unsaid/client@X @unsaid/server@X @unsaid/react@X passport-unsaid@X`
      succeeds and `npm audit signatures` reports verified signatures and attestations.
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
