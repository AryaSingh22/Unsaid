/** Provided by the `unsaid:wasm-pin` plugin in `vite.config.ts` (S33b, D-091). */
declare module "virtual:unsaid-wasm-pin" {
  /**
   * `@unsaid/client`'s `wasm` option: where the `unsaid-wasm` `.wasm` is served, and the sha384
   * SRI hash of the file this build ships.
   */
  export const unsaidWasm: { readonly url: string; readonly integrity: string };
}
