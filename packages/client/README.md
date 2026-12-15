# @unsaid/client

Browser client for [Unsaid](https://github.com/AryaSingh22/Unsaid). Schnorr and OPAQUE
keep passwords in the browser. Only enable `legacyLogin` during a bcrypt migration. That
option transmits the typed password over TLS for each legacy login until upgrade succeeds.

## Registration, confirmation and login

The following browser example assumes the router is mounted at `/unsaid` and its verification
URL points to `/verify` on this origin. Call each function from its own form or button.

```ts
import { createUnsaidClient } from "@unsaid/client";

const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });

export async function register(username: string, email: string, password: string) {
  await unsaid.register({ username, email, password });
  return "Check your email for next steps.";
}

// On the email landing page, remove the fragment before rendering the confirmation button.
const token = location.pathname === "/verify" ? new URLSearchParams(location.hash.slice(1)).get("t") : null;
if (token) history.replaceState(null, "", location.pathname);

export async function confirmEmail() {
  if (!token) throw new Error("Open the link from your email.");
  const response = await fetch("/unsaid/verify", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }), redirect: "error", cache: "no-store",
  });
  if (response.status !== 200) throw new Error("Verification did not complete.");
}

// After confirmation, ask the user to sign in.
export function login(username: string, password: string) {
  return unsaid.login({ username, password });
}
```

`check_email` acknowledges the request. It does not confirm availability or delivery.
Confirmation activates the account. A successful login creates the session.
See the [working React example](https://github.com/AryaSingh22/Unsaid/tree/main/packages/react/example).

## Integration notes

- The default reset discovers the existing account mode with `login/start`. OPAQUE stays
  OPAQUE. An explicitly OPAQUE client also upgrades a Schnorr account on reset.
- Requests use a 30-second deadline for authentication and 8 seconds for breach lookups.
  Pass `passwordCheck.onBreachCheck` to report an unavailable optional check to users.
- Ships ES modules with `.d.ts`. Use a bundler that understands
  `new Worker(new URL("./worker.js", import.meta.url))` (Vite, webpack 5, Parcel, esbuild with a
  worker plugin): it emits the worker and the `.wasm` as files of your app.
- Pin the `.wasm` with the `wasm` option (`{ url, integrity }`); the URL of the packaged file is
  `@unsaid/wasm/web/unsaid_wasm_bg.wasm`.
- ZK policy proof at registration (`policy` option): serve these three files as static assets
  and pass their URLs:

  | Option | File |
  |---|---|
  | `circuitUrl` | `@unsaid/policy-circuit/artifacts/policy.json` |
  | `crsUrl` | `@unsaid/policy-circuit/artifacts/policy.crs` |
  | `treeUrl` | `@unsaid/blocklist/tree.bin` (6.4 MB, fetched whole on the first proof) |

  `blocklistRoot` is the `root` of `@unsaid/blocklist/root.json`. The prover (NoirJS, bb.js) is
  loaded only on the first proof.
- `@unsaid/client/host` is for other engine hosts (the Unsaid browser extension);
  `@unsaid/client/extension` connects a page to it.

Full API: SPEC §15.1 and the doc comments. Pre-1.0 and not independently audited: read
`docs/security.md` in the repository first. Dual-licensed under MIT or Apache-2.0.
