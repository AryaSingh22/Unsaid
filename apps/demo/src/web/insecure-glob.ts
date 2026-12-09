/**
 * Where the demo finds the attack lab's `insecure-demo` build (D-072, D-074). This module is part
 * of a build only when `UNSAID_LAB_INSECURE_DEMO=1` is set for Vite: otherwise `vite.config.ts`
 * replaces it with `insecure-glob.off.ts`, so the glob below is never even evaluated and no build
 * made without the opt-in can carry the insecure WASM, whatever folders exist (R5 I4).
 */

/** Whether this build opted in to the insecure-demo WASM. */
export const INSECURE_DEMO_OPTED_IN: boolean = true;

/** The insecure build's glue, if `build-insecure-demo.sh` made it (keyed by path; at most one). */
export const insecureDemoModules: Record<string, () => Promise<unknown>> = import.meta.glob(
  "../../../../crates/unsaid-wasm/pkg/insecure-demo/unsaid_wasm.js",
);
