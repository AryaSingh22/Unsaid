# Releasing Unsaid

How a version goes out, and the checklist for each release. Written in S35a (D-096) for v0.1.0;
the npm packages were added in S35b (D-097).
SPEC §13.1 asks that every release publish SHA-256 hashes and SRI strings for its bundles; the
release workflow (`.github/workflows/release.yml`) does that from a signed tag.

## What a release publishes

| Channel | What | How |
|---|---|---|
| GitHub release | Release notes; `SHA256SUMS` and `integrity.json` for every bundle file; deterministic tarballs of the WASM (web, node), demo and extension bundles | `release` job, as a **draft** the maintainer publishes by hand |
| crates.io | `unsaid-core`, `unsaid-opaque`, `unsaid-server` | `crates` job, `cargo publish` (environment `release`) |
| npm | the seven packages below, with provenance | `npm` job: `tree.bin`, `tools/npm-smoke/run.mjs`, then `pnpm -r publish --provenance` (environment `release`) |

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
- [ ] **crates.io token.** crates.io → Account Settings → API Tokens: scopes `publish-new` and
      `publish-update`, crates `unsaid-core`, `unsaid-opaque`, `unsaid-server`, with an expiry.
      Store it as the repository secret `CARGO_REGISTRY_TOKEN`. After the first publish, the token
      can be replaced by crates.io trusted publishing for this workflow.
- [ ] **npm token.** A granular access token with publish rights on `@unsaid/*` and
      `passport-unsaid` (the seven packages above), as the secret `NPM_TOKEN`. After the first publish, switch each package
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
- [x] **First CI run.** Done in R8f: every job green on `fa4da7f` (run 48514026328, D-099),
      including the reproducible double build (S25 ✅) and the circuits job. `release.yml` has not
      run yet: its first run is the first tag.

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
- [ ] Approve the `release` environment: `crates` publishes the three crates; `npm` builds
      `tree.bin` (root.json unchanged), runs the npm smoke test and publishes the seven packages
      with provenance.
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
