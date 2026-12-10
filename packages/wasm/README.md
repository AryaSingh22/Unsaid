# @unsaid/wasm

The [Unsaid](https://github.com/AryaSingh22/Unsaid) protocol core (`crates/unsaid-wasm`, Rust)
compiled to WebAssembly with `wasm-bindgen`. One build of the bindings, two targets:

| Import | Target | Used by |
|---|---|---|
| `@unsaid/wasm/web` | `wasm-pack --target web` (ES module, `init()` loads the `.wasm`) | `@unsaid/client`'s Web Worker |
| `@unsaid/wasm/node` | `wasm-pack --target nodejs` (CommonJS, loads the `.wasm` on import) | `@unsaid/server` |
| `@unsaid/wasm/web/unsaid_wasm_bg.wasm` | the web build's `.wasm` | the client's `wasm` option (an SRI-pinned URL) |

Apps normally use these through `@unsaid/client` and `@unsaid/server` and do not import this
package themselves. Its API is SPEC §15.4; secrets stay inside handles that the caller `free()`s.

These are the release builds (the release profile, from `tools/release-build.sh`); the attack
lab's `insecure-demo` build is never packaged, and `prepack` refuses a build that contains it.
Every GitHub release lists the SHA-256 and SRI hashes of both builds.

Pre-1.0 and not independently audited: read `docs/security.md` in the repository before you use
it. Dual-licensed under MIT or Apache-2.0.
