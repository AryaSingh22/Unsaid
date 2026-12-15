# Unsaid browser extension (extension mode, SPEC §13.3)

A Manifest V3 extension that runs the Unsaid engine (normalization, Argon2id, the Schnorr proof,
OPAQUE) for a web page and puts **the page's origin, as the browser reports it**, into every
Schnorr proof: the transcript's `client-binding` becomes `origin:<origin>` (SPEC §8.1) instead of
`web-unbound`. A server with `requireOriginBinding: true` then accepts only proofs made by the
extension on its own origin (`expectedOrigin`). Decisions: D-078.

## Build and load

```bash
bash tools/release-build.sh wasm          # crates/unsaid-wasm/pkg/web (release build)
pnpm --filter @unsaid/extension build     # → extension/dist
```

Chrome: `chrome://extensions` → Developer mode → Load unpacked → `extension/dist`.

The content script runs only on the origins in `UNSAID_EXTENSION_MATCHES` (comma-separated match
patterns) at build time. The default is the demo's own `http://localhost/*` and
`http://127.0.0.1/*` (any port; the attack lab's phishing frame is on 127.0.0.1). A deployment
builds its own copy for its own origins, for example
`UNSAID_EXTENSION_MATCHES=https://example.com/* pnpm --filter @unsaid/extension build`.
Patterns must be `https://`; `http://` is accepted only for `localhost` and `127.0.0.1`,
because over plain HTTP a network attacker rewrites the page and an origin binding means nothing.
The build warns when it falls back to the demo default. `bash tools/release-build.sh extension`
builds it with the published match list and the release pins (`docs/reproducible-builds.md`).

The build refuses a WASM that fails `tools/check-release-wasm.mjs`, so an `insecure-demo` build
never reaches the extension (CLAUDE.md rule 7).

## Using it from a page

```ts
import { createUnsaidClient, detectUnsaidExtension, extensionWorker } from "@unsaid/client";

const binding = await detectUnsaidExtension(); // "origin:https://example.com", or null
const unsaid = createUnsaidClient({ realm, ...(binding === null ? {} : { worker: extensionWorker }) });
```

The page still makes the HTTP requests (same origin, same cookies, same CSRF `Origin` check). The
extension only runs the engine. The client sends the extension's binding as `client_binding`.

## How the origin is obtained

```
page ── "open" + MessagePort (window) ──▶ content script ── chrome.runtime port ──▶ service worker
page ◀═════ requests / answers (MessagePort) ═════▶          (one port per session)    engine per port
```

- **Page → content script.** The page opens a session by posting `open` on `window` with one
  transferred `MessagePort`. The content script accepts it only from its own window
  (`event.source === window`) and its own origin, on the `unsaid-extension/v2` channel, with
  exactly one port. Every request and answer after that goes over the port, never as a `window`
  `message` event (R6 M1, D-091), so passwords are not broadcast to every listener in the page.
  Each frame has its own content script and talks only to its own window. This keeps passwords
  out of reach of scripts and other extensions that merely listen to `window` messages. It does
  not stop code that runs in the page and targets Unsaid: such code can take the port from the
  `open` event or call the client directly (XSS on the real origin is out of scope).
- **Content script → service worker.** One port per page session. The service worker takes the
  origin from `port.sender.origin`, which the browser fills in. It requires a sender from this
  extension's own content script in a tab and frame, a serialized `http(s)` origin
  (`scheme://host[:port]`, lowercase, default port omitted, no trailing slash), and agreement with
  `port.sender.url`. Otherwise it drops the port. The engine for that port is built with
  `clientBinding: "origin:" + origin`, and **no message can name, change or remove the binding**:
  requests are decoded strictly (exact keys and types per operation, 64 KiB per string) and none
  of them has a binding field.
- **Service-worker restarts.** Chrome may stop an idle extension service worker, and an open
  port does not keep it alive on every version. A flow interrupted that way (between `login` with
  `hold` and `upgrade`, or between `deriveNew` and `change`) loses its held tickets and fails with
  `worker_error`. Nothing leaks; retry the flow (R6 M6).
- **Nobody else can connect.** `externally_connectable` admits no page and no other extension.
- **Isolation.** Each port has its own engine and tickets, so another tab or frame cannot use a
  session's held password or OPAQUE state. Closing the port (page `close()`, navigation, worker
  restart) frees every WASM handle the session held (zeroized). JS string copies of the password,
  in the page, in the content script's message and in the service worker's decoded request,
  cannot be zeroized and are left to the garbage collector (the in-page client has the same limit
  for its own copy). A session holds at most 8 tickets.
- **Permissions.** `storage` (for the OPAQUE pins) and content scripts on the configured origins
  only. No host permissions, no network access of its own.

## OPAQUE pins (R4 M4, D-069)

When an account logs in with OPAQUE through the extension (or changes its password with OPAQUE),
the extension records `(origin, username)` in `chrome.storage.local`. OPAQUE's mutual
authentication means only a server holding the account's OPAQUE record can complete that login.
From then on the extension refuses to make a Schnorr proof for that account on that origin. A
rewritten `login/start` or `password/change/start` answer that downgrades the account to
`schnorr-v1` (an offline guessing oracle, SPEC §2.4) gets `unsupported_mode`, and no proof leaves
the extension. If storage fails, the extension refuses the proof. Pages that know they are
OPAQUE-only can also pass `opaqueOnly: true` to `createUnsaidClient`, which applies the same rule
to every account before the engine is asked for anything.

What the pins assume (R6 M4): they help only where the page code is trustworthy but the API
answers are not, for example a WEBCAT-verified page, whose JSON responses WEBCAT does not cover
(D-077). Someone who can rewrite `login/start` on the same origin (a compromised server, a
TLS-terminating proxy) can usually also rewrite the page so that it does not use the extension at
all. And the pins cover proofs only: a page client created with `legacyLogin: true` sends the
typed password to `/legacy/login` when `login/start` answers `legacy-bcrypt`, and the extension is
never asked. No proof leaves the extension, but the password leaves the page. This is why
`opaqueOnly` refuses `legacyLogin`.

The current client and router preserve OPAQUE on reset. A pinned account converted to Schnorr
by an older deployment can no longer log in through the
extension on that origin. Remove the extension's data (or reinstall it) to clear the pins. There
is no UI for that yet.

## What extension mode does and does not solve

| | Extension mode |
|---|---|
| A proof made on a phishing page and relayed to the real site | ✅ refused: it is bound to the phishing origin, and the server rebuilds the transcript with its own `expectedOrigin` (the attack lab's phishing panel shows this) |
| A password typed into a phishing page | ❌ still exposed (SPEC §2.2). The page passes the password to the extension (over a `MessagePort` since S33b), so any page the user types it into has it. With the password, an attacker can compute a proof with **any** binding in their own code: the binding is not a secret |
| `requireOriginBinding: true` | Refuses `web-unbound` proofs from a page's own client copy. It does not stop someone who has the password (see above) |
| OPAQUE logins | ❌ **not origin-bound.** OPAQUE messages carry no client binding (D-063), so a relayed OPAQUE login succeeds and `requireOriginBinding` does not apply to it. The extension adds only the downgrade pins for OPAQUE accounts. Binding OPAQUE to the origin needs a protocol change (a new version, not done here) |
| A malicious page script on the real origin (XSS) | ❌ It runs on the right origin, so its proofs carry the right binding |
| Code integrity of the page | Not addressed. See `docs/code-integrity.md` (WEBCAT, S26) |

**Password-policy proofs (R7 M7, D-083 (4)).** The extension has no prover: it refuses
`policyProve`, `screenPassword` and a held `register`. A page client with `policy` set therefore
cannot register through the extension (`internal_error`), and a server with
`policy.requireProof` cannot enroll extension users. The client's `passwordCheck` length check
falls back to the main thread; its breach check reports `unavailable` (D-084 (5)).

The protection is real only if the password is not typed into the page. Password entry in UI the
extension owns (a popup, or an extension-origin iframe the page cannot read) is a follow-up.

Browser support: Chrome/Chromium 116+ (MV3 module service worker, `sender.origin`), and that is
all the e2e suite runs. Firefox is untested: its MV3 background pages and sender fields differ,
and the extension refuses any port whose sender has no `origin`.
