# @unsaid/client

Browser client for [Unsaid](https://github.com/AryaSingh22/Unsaid): password login in which the
password never leaves the page. Argon2id and the Schnorr proof (or OPAQUE) run in a Web Worker on
`@unsaid/wasm`; the server (`@unsaid/server`) only ever sees a public key and proofs.

```ts
import { createUnsaidClient } from "@unsaid/client";

const unsaid = createUnsaidClient({ baseUrl: "/unsaid", realm: "example.com" });
await unsaid.register({ username, email, password });
await unsaid.login({ username, password });
```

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
