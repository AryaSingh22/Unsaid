# Code integrity: WEBCAT evaluation and integration plan

> Card S26 (SPEC §13.2), decision D-077. Written 2026-12-09 from the WEBCAT documentation and repositories as they
> stood that day. WEBCAT is alpha software and changes quickly: re-read the sources below before doing any step here.

## 1. Outcome in one paragraph

WEBCAT can, in principle, protect the Unsaid demo's front end: it is a static Vite build that loads its JavaScript,
Web Workers and WebAssembly from its own origin, which is the shape WEBCAT supports. **No manifest ships in S26.**
A manifest "verified by the WEBCAT extension" only exists once a domain is enrolled. Enrollment needs four things this
repository does not have: a public deployment whose headers we control, a domain, Sigsum signing keys held by the
owner, and a one-day wait on WEBCAT's **test network**. The rest of this document says what WEBCAT does and does not
do for Unsaid, what has to change in the demo, and the steps for an integration session once the owner has a domain.

## 2. What WEBCAT is (as of 2026-12-09)

- **Model.** A site publishes a signed **bundle** at `/.well-known/webcat/bundle.json`, made of its *enrollment*
  (who may sign, which transparency logs, a threshold), its *manifest* (every file path → SHA-256, the CSP per path,
  the hashes of the WebAssembly modules) and the signatures. A Firefox extension holds a **preload list** of enrolled
  domains. For an enrolled domain, it fetches the bundle, checks the signatures and the log inclusion, and then refuses
  to run any HTML, JS or CSS whose hash or CSP header differs from the manifest.
- **Enrollment list.** It is neither DNS nor a browser preload list. Enrollment changes go on a permissioned CometBFT
  chain (no token). Observation oracles fetch `/.well-known/webcat/enrollment.json` from the public internet and vote on
  it, then a **cooldown** runs: 1 day during the alpha, 7 days after that. The extension accepts a list snapshot only if
  at least 2/3 of the validators signed it. You submit through `https://enroll.webcat.tech/`, which calls itself
  "the WEBCAT **test network**", or with `webcat enrollment submit`. No approval step or waitlist is documented, and no
  page says that production enrollment is open.
- **Signing.** You pick Sigsum or Sigstore. Sigsum uses offline Ed25519 keys and transparency logs. Its
  `production` policy (`sigsum-generic-2025-1`) needs a `_sigsum_v1.<domain>` DNS TXT record for rate limiting; its
  `test` policy uses test logs with no rate limit. The CLI README calls Sigstore support (CI identity) "still a work in
  progress".
- **Tooling.** `webcat-cli` is a Node 22+ TypeScript package (`npm install -g @freedomofpress/webcat-cli`, MIT). It
  provides `init`, `manifest generate/verify`, `bundle create`, `enrollment submit`, `site check`, `csp check/hint`.
  It needs the Go tools `sigsum-key` / `sigsum-submit`. Neither `webcat` nor `webcat-cli` has a tagged GitHub release.
- **Browser support.** Firefox desktop only, through addons.mozilla.org. It is untested on Firefox for Android and
  does not work in Tor Browser. Chromium is not supported; the FAQ says the design needs APIs that Manifest V3 removed.
- **Maturity.** The README says it is "experimental software … released as an alpha. It … might not yet provide the
  intended security guarantees." The manifest format is still changing: PR #288, merged 2026-10-27, replaced
  `default_index`/`default_fallback` with `fallback_hashes`, and the CLI README and docs site still show the old fields.
  The extension has no developer or localhost mode, so you cannot test it before enrolling.

## 3. What WEBCAT would add to Unsaid, and what it would not

The S25 SRI work (D-076) left two gaps. WEBCAT addresses both, for users who run it:

| Gap after S25 | WEBCAT |
|---|---|
| SRI covers only what `index.html` loads directly. The three Web Workers and the `.wasm` are fetched by URL from inside the entry script. | Every same-origin HTML/JS/CSS response, worker scripts included, is checked against the manifest. WebAssembly modules must match the manifest's `wasm` hashes. |
| Whoever serves `index.html` can rewrite the SRI hashes too. A compromised server or CDN can serve a password-stealing page. | `index.html` is itself in the signed manifest. A changed page is blocked unless someone with the signing keys signed it, and the signature is in a public transparency log, so the change is tamper-evident. |

The table holds only for users who run the extension. WEBCAT does **not**:

- protect users without Firefox and the extension. They get exactly the S25 guarantees;
- protect against the developer or a stolen signing key. A malicious build that is signed and logged runs. Logging
  only makes it *visible* after the fact, and that needs someone to monitor the log (WEBCAT issue #222);
- protect against phishing on a different origin. A look-alike domain is not enrolled and runs whatever it wants.
  Extension mode and the `origin:` client binding (S27, SPEC §13.3) make a relayed Schnorr *proof* useless there,
  but not a password typed into the phishing page, and OPAQUE logins carry no binding at all. See
  `extension/README.md` ("What extension mode does and does not solve") and SPEC §2.2 rows 7 and 9;
- cover the API. JSON responses are data, not code, and are left out of the manifest by design;
- stop a page that WEBCAT verified from sending data wherever its CSP allows. WEBCAT does not restrict `connect-src`,
  so the manifest CSP itself must set `connect-src 'self'`.

The password still never leaves the browser in any case: that is the protocol's guarantee, not WEBCAT's. What
WEBCAT protects is the *code* that handles the password before the proof is made.

## 4. Compatibility of the demo with WEBCAT's rules

Every rule below comes from the WEBCAT CSP spec (`webcat-spec/csp.md`) and the docs site. The "Demo" column is what
earlier decisions record (D-072, D-074, D-076). S26 did not open the demo's source files, so each row marked
**check** is the first task of the integration session.

| WEBCAT rule | Demo | Action |
|---|---|---|
| Static app. Every asset known at signing time; no server-generated HTML/JS/CSS. | `apps/demo/dist` is a static Vite build. The Express server adds the API. | **check** that the server serves `dist` unchanged, with no HTML templating or injected config. |
| `script-src` only `'self'`, `'wasm-unsafe-eval'` and hashes. No nonces, `'unsafe-inline'` or `'unsafe-eval'`. | Vite's production build emits external module scripts. | **check** for inline scripts in `dist/index.html`; if there are any, add their hash to the manifest CSP. |
| `worker-src` `'self'` or `'none'`. No `blob:`/`data:` workers. | Three Web Workers. | **check** that they are emitted as separate same-origin files (`new Worker(new URL(…, import.meta.url))`), not `?worker&inline` blobs. |
| WASM allowed through `'wasm-unsafe-eval'`. Each module listed by base64url SHA-256. | One release `.wasm`, plus the insecure-demo `.wasm` only when built with `UNSAID_LAB_INSECURE_DEMO=1` (D-074). | Sign only release builds made by `tools/release-build.sh` (no insecure WASM, rule 7). A signed lab build would make the insecure module part of the signed site, so it is never enrolled. |
| `object-src 'none'`; `script-src-attr` `'none'` if present. | — | Set them in the policy. |
| One `Content-Security-Policy` header on **every** response of the origin (errors, assets, API), identical character for character to the manifest policy for that path. No commas. | **check** what CSP, if any, the server sends today. | Add a single fixed CSP header middleware to the demo server, generated from the same string the manifest uses. |
| `Origin-Agent-Cluster` must not be anything other than `?1`; no `Refresh` or `Link` headers; only relative `Location` redirects. | **check** the Express/Helmet defaults. | Fix in the same middleware. |
| Exact path match for subresources; navigations may use `fallback_hashes` (PR #288). | SPA routes such as `/lab`. | Serve the SPA fallback as one fixed file and list its hash in `fallback_hashes` (and, until the new extension is everywhere, the legacy fields too). |
| Updates mid-session: the manifest is cached per browser session. | Every deploy changes hashes. | Send `x-webcat-version` on responses so the extension refetches (issue #232; refetch on failure was added in PR #308). Its value format is not documented yet. |

Proposed manifest CSP (the docs example, tightened for the demo; to be confirmed with `webcat csp check`):

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; object-src 'none'; worker-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

`connect-src 'self'` matters most here. Inside a verified page it is what stops verified code from sending the
password to another origin, and WEBCAT itself does not enforce it.

## 5. Blockers

1. **No public deployment with our own headers.** Oracles fetch the enrollment from the public internet, so localhost
   cannot be used and there is no test mode. GitHub Pages cannot send headers either. The demo needs a host where
   `docs/demo.md`'s production setup runs behind a domain we control (for example a small VPS, or a CDN that can set
   headers).
2. **A domain and keys belong to the owner.** Enrolling publishes the domain on a public list and in transparency logs.
   That is an outward-facing act the owner must do or approve. The Sigsum signing keys must be created and kept offline
   by the owner, never in the repository or in CI secrets in clear text.
3. **WEBCAT is alpha, on a test network, with no releases.** No tagged CLI release exists to pin. The S25 rule is
   pinned tools, so installing `@latest` from npm would break it. The manifest format changed six weeks ago. A
   "verified" result today proves only that the demo works with today's alpha.
4. **Firefox only.** Most demo visitors will not have the extension. WEBCAT is an extra layer, not a replacement for
   S25's SRI or S27's extension mode.
5. **Unknowns that need the real extension:** whether worker scripts and `fetch()`-loaded `.wasm` are checked exactly
   as the docs suggest, service-worker handling (not documented), and the `x-webcat-version` value format.

## 6. Integration plan (for a later session once blockers 1–2 are cleared)

1. **Pin the tools.** Pick a `webcat-cli` commit or npm version and record it with its integrity hash in DECISIONS.
   Install it in a throwaway environment rather than globally, and pin `sigsum-key`/`sigsum-submit` to versions, not
   `@latest`.
2. **Make the demo WEBCAT-shaped** (the **check** rows of §4): one CSP middleware on every response, no forbidden
   headers, same-origin workers, no inline scripts, a fixed SPA fallback file. Add a Playwright test that every
   response carries exactly that header.
3. **Generate offline.** Run `webcat init` with the Sigsum `test` policy first, then `webcat csp check` on the policy,
   `webcat manifest generate` over the output of `tools/release-build.sh demo`, `webcat bundle create -o
   dist/.well-known/webcat/bundle.json` and `webcat manifest verify`. Add the bundle step to the release build after
   the reproducibility hashes, so the manifest's file hashes and `target/release-hashes/SHA256SUMS` agree. Add a CI
   check that compares them.
4. **Deploy and check.** Deploy to the owner's domain, run `webcat site check <domain>`, and fix every reported header.
5. **Enroll (owner).** Serve `enrollment.json`, submit through `enroll.webcat.tech`, and wait out the cooldown.
6. **Verify in Firefox.** With the extension from AMO, load the demo and expect no WEBCAT error. Then tamper on the
   server: change one byte of the entry script, a worker and the `.wasm`, and drop the CSP header. Expect
   `ERR_WEBCAT_FILE_MISMATCH` or a header error each time. Record the result in DECISIONS.
7. **Update the docs.** Rewrite this document's §5 and §6 with what actually happened, and say in the threat model
   what WEBCAT covers (§3 above).
8. **Before switching to Sigsum `production`:** add the `_sigsum_v1` TXT record and a monitoring step that watches the
   log for manifests the release process did not make.

## 7. Sources (read 2026-12-09)

- https://github.com/freedomofpress/webcat: README, PR #288 (manifest `fallback_hashes`), issue #232
  (`x-webcat-version`), issue #222 (monitoring)
- https://github.com/freedomofpress/webcat-cli: README
- https://github.com/freedomofpress/webcat-spec/blob/main/csp.md
- https://docs.webcat.tech/: site operators, web-app developers (requirements, CSP), FAQ, for users, concepts
- https://enroll.webcat.tech/
- https://freedom.press/tech/news/webcat-a-tamper-evident-seal-for-the-open-web/ (2026-08-06)
