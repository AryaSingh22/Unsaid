# @unsaid/policy-circuit

The [Unsaid](https://github.com/AryaSingh22/Unsaid) password-policy circuit (`circuits/policy`,
Noir) for JavaScript: at registration the browser proves that the new password is at least
`min_len` characters and not on the common-password blocklist, without revealing it. The witness
builder and the NoirJS + bb.js prover run in `@unsaid/client`'s worker; the verifier runs in
`@unsaid/server`.

What the package ships:

| Path | What |
|---|---|
| `artifacts/policy.json` | the compiled circuit (the client's `circuitUrl`) |
| `artifacts/policy.crs` | the pinned CRS, checked against its SHA-256 before bb.js sees it (the client's `crsUrl`) |
| `artifacts/policy.vk` | the verification key the server verifies with |
| `@unsaid/policy-circuit/blocklist` | `BLOCKLIST_ROOT`, the root of the tree in `@unsaid/blocklist/tree.bin` |
| `@unsaid/policy-circuit/verifier` | `PolicyVerifier` (Node; reads the artifacts above) |

Serve `policy.json`, `policy.crs` and `@unsaid/blocklist/tree.bin` as static files for the client.
A wrong or changed file can only make proving fail: the tree is checked against the root, the CRS
against its hash, and the server verifies with its own key.

Pre-1.0 and not independently audited: read `docs/security.md` in the repository first.
Dual-licensed under MIT or Apache-2.0.
