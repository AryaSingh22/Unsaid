# Running the demo and attack lab

The demo (`apps/demo`) is one Express server on one origin: the Unsaid endpoints under `/unsaid`, the
register/login/`/me` pages, `/bench`, and the attack lab at `/lab` (SPEC §14). This page takes you from
a clean clone to a running demo, the e2e tests, and a public deployment.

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
```

Optional, for the lab's *Nonce reuse* panel only: the deliberately broken build that reuses one
Schnorr nonce (D-072). It is never a release artifact; see §6 before deploying with it.

```bash
bash crates/unsaid-wasm/scripts/build-insecure-demo.sh --locked
```

## 3. Development

```bash
pnpm --filter demo dev        # http://localhost:5173
```

This starts an in-memory MongoDB (data is lost on exit), a fresh `server_secret` and OPAQUE
server setup per run, and Vite's dev middleware. Every new registration is activated at once,
without email verification.

## 4. Tests

```bash
pnpm -r test                                          # unit tests, every package
pnpm --filter demo exec playwright install chromium   # once
pnpm --filter demo exec playwright test               # e2e, on port 5199
```

The e2e suite starts `pnpm dev` itself. `e2e/lab-nonce-phishing.spec.ts` needs the insecure-demo
build from §2 and fails without it on purpose.

## 5. Public deployment (`build` + `start`)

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
| `UNSAID_DEMO_AUTO_ACTIVATE` | Leave unset. In production (or with `MONGO_URL`) the default is `lab`: the attack lab's own accounts (`lab-<12 hex>@example.com`, public anyway) are activated at once, so the lab works, and accounts made on `/register` verify by mail (D-073). `1` activates every registration; `0` none (the lab's Unsaid side then cannot log in). |
| `MAILPIT_URL` | optional: a Mailpit address to deliver verification and reset mail to. Without it, mail is dropped, so ordinary registrations on `/register` can never be verified. |

Behind a reverse proxy, every visitor shares the proxy's address for the per-IP rate limits: the
demo server does not set Express's `trust proxy`.

## 6. The insecure-demo build in a deployment

The demo includes the nonce-reuse build whenever `crates/unsaid-wasm/pkg/insecure-demo` exists at
`vite build` time, and every page then shows a red banner. A deployment that should not carry it
must be built on a machine where that folder does not exist (check that `apps/demo/dist/assets`
holds a single `.wasm` file).
