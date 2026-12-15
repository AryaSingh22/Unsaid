# Running the demo and attack lab

The demo (`apps/demo`) is one Express server on one origin: the Unsaid endpoints under `/unsaid`, the
register/login/`/me` pages, `/bench`, and the attack lab at `/lab` (SPEC §14). This page takes you from
a clean clone to a running demo, the e2e tests, and a public deployment. Deploy it only as a lab with
throwaway passwords, never as a real login.

> ⚠️ **Lab passwords are public.** Anyone who can open the demo can download every attack-lab account
> (the *Breach + dictionary attack* panel) and test guesses against it, and the legacy side shows the
> password on screen (D-071). Tell visitors to use made-up passwords; the lab page says so too.

## 1. Prerequisites

The WebAssembly build needs Linux or macOS (on Windows, use WSL2 Ubuntu); the rest also runs on
Windows.

- Rust, the version pinned in `rust-toolchain.toml` (`rustup` installs it on first use).
- `wasm-pack` 0.15.1: `cargo install wasm-pack --version 0.15.1 --locked`.
- Node ≥ 22 and pnpm 10 (`corepack enable` picks up the version pinned in `package.json`).

## 2. Build from a clean clone

`@unsaid/client`, `@unsaid/server` and the demo link to the WASM builds in
`crates/unsaid-wasm/pkg/{web,node}`. Those folders are gitignored, so build them before
`pnpm install`:

```bash
git clone <repo-url> unsaid && cd unsaid
wasm-pack build crates/unsaid-wasm --target web    --out-dir pkg/web  -- --locked
wasm-pack build crates/unsaid-wasm --target nodejs --out-dir pkg/node -- --locked
pnpm install --frozen-lockfile
pnpm --filter @unsaid/blocklist build-list
```

The last step builds `tools/blocklist/out/tree.bin` (gitignored, needs `cargo`), the blocklist tree behind the
register page's policy proof. The demo serves it at `/policy/tree.bin` and refuses to start without a `tree.bin`
that matches the committed blocklist root; it then prints this command (D-092).

Optional for ordinary development and required for the full browser suite: the deliberately broken build that reuses one
Schnorr nonce (D-072). It is never a release artifact, and the demo leaves it out unless you opt in
with `UNSAID_LAB_INSECURE_DEMO=1` (§6).

```bash
bash crates/unsaid-wasm/scripts/build-insecure-demo.sh --locked
```

## 3. Development

```bash
pnpm --filter demo dev        # http://localhost:5173
```

This starts an in-memory MongoDB (data is lost on exit), a fresh `server_secret` and OPAQUE
server setup per run, and Vite's dev middleware. Every new registration is activated at once,
without email verification. For the *Nonce reuse* panel, build the insecure-demo WASM (§2) and start
with `UNSAID_LAB_INSECURE_DEMO=1 pnpm --filter demo dev`.

### Verification and recovery

The banner reports whether data survives a restart and whether mail is configured. To try
the full email flow locally, run these commands from the repository root in a POSIX shell.

```bash
docker compose up -d mailpit
MAILPIT_URL=http://localhost:8025 UNSAID_DEMO_AUTO_ACTIVATE=lab pnpm --filter demo dev
```

Open [Mailpit](http://localhost:8025) locally for verification and reset links. Keep this test
inbox private. The demo hides the reset request form without mail and disables ordinary signup
if verification is required but mail is unavailable. Automatic activation suppresses obsolete
verification links. Delivery can still fail if the configured Mailpit service is down.

The lab uses its own `unsaid_lab_` collections, `__Host-unsaid_lab` cookie and `/lab/api/me`
and `/lab/api/logout` endpoints. Regular demo accounts use `unsaid_` collections and the
standard session cookie. Existing mixed databases are left untouched. Use a new `MONGO_DB`
for a fresh evaluation and recreate disposable lab accounts. Never copy old mixed records
into the lab collections, which supply the public exercise data.

## 4. Tests

```bash
pnpm -r test                                          # unit tests, every package
bash crates/unsaid-wasm/scripts/build-insecure-demo.sh --locked
pnpm --filter @unsaid/extension build
pnpm --filter demo exec playwright install chromium   # once
pnpm --filter demo exec playwright test               # e2e, on port 5199
```

The e2e suite starts `pnpm dev` itself, with `UNSAID_LAB_INSECURE_DEMO=1`
(`playwright.config.ts`). `e2e/lab-nonce-phishing.spec.ts` needs the insecure-demo build from §2 and
fails without it on purpose.

If the parallel server tests time out on a small machine, run this sequence instead
of `pnpm -r test`. Run the browser suite separately after both passes finish.

```bash
pnpm --filter '!@unsaid/server' -r --workspace-concurrency=1 test
pnpm --filter @unsaid/server exec vitest run --maxWorkers=1
pnpm --filter @unsaid/server exec vitest run --config vitest.timing.config.ts
```

## 5. Public deployment (`build` + `start`)

Only as a lab with throwaway passwords, never as a real login (see the warning above).

```bash
pnpm --filter demo build      # vite build → apps/demo/dist
pnpm --filter demo start      # NODE_ENV=production, serves dist/
```

`start` runs the server with `tsx` and `cross-env`, which are devDependencies: install with
`pnpm install`, not `pnpm install --prod`.

Environment for a public deployment (all read by `apps/demo/src/server/main.ts`):

| Variable | Value |
|---|---|
| `HOST` | `0.0.0.0` (the default `localhost` is not reachable from outside) |
| `PORT` | the port to listen on (default 5173) |
| `UNSAID_ORIGIN` | the HTTPS origin browsers use, e.g. `https://demo.example`. The session cookie is `__Host-` and `Secure`, so any host other than `localhost` needs HTTPS (terminate TLS in a proxy in front of the server). Requests whose `Origin` differs are refused. |
| `MONGO_URL` | a MongoDB to keep data across restarts. Without it an in-memory MongoDB starts and everything is lost on restart. |
| `UNSAID_SERVER_SECRET` | base64url of 32 random bytes. Required with `MONGO_URL`. |
| `UNSAID_OPAQUE_SERVER_SETUP` | base64url of a 128-byte OPAQUE server setup (`generateOpaqueServerSetup()` from `@unsaid/server`). Required with `MONGO_URL`. Keep it secret and never change it: every OPAQUE record depends on it. |
| `UNSAID_DEMO_AUTO_ACTIVATE` | Leave unset. In production (or with `MONGO_URL`) the default is `lab`: accounts created in the dedicated lab store are activated at once, so the lab works, and accounts made on `/register` verify by mail (D-073). `1` activates every registration; `0` none (the lab's Unsaid side then cannot log in). |
| `MAILPIT_URL` | optional: a Mailpit address to deliver verification and reset mail to. Without it, email recovery is disabled and ordinary registration requires auto-activation. |

Behind a reverse proxy, every visitor shares the proxy's address for the per-IP rate limits: the
demo server does not set Express's `trust proxy`.

## 6. The insecure-demo build in a deployment

The nonce-reuse build enters the demo only when Vite runs with `UNSAID_LAB_INSECURE_DEMO=1` (D-074).
Without it, `vite.config.ts` replaces the module that looks for `crates/unsaid-wasm/pkg/insecure-demo`
with an empty stand-in, so a plain `pnpm --filter demo build` never carries it, even on a machine
where that folder exists. Check a build with:

```bash
node tools/check-release-wasm.mjs --dist apps/demo/dist/assets
```

CI runs that check on a build without the opt-in, and requires it to fail on one with it.

To deploy the full lab on purpose, build it (§2) and run
`UNSAID_LAB_INSECURE_DEMO=1 pnpm --filter demo build`. Every page then shows a red banner, and the
*Nonce reuse* panel gives keys away by design: only its own victim accounts are affected, but do this
only for a lab deployment.
