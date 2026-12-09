/**
 * Stands in for `insecure-glob.ts` in every build without `UNSAID_LAB_INSECURE_DEMO=1`
 * (`vite.config.ts`, D-074): no glob, so the insecure-demo WASM cannot enter the bundle (R5 I4).
 */

/** Whether this build opted in to the insecure-demo WASM. */
export const INSECURE_DEMO_OPTED_IN: boolean = false;

/** Never any module: the build did not opt in. */
export const insecureDemoModules: Record<string, () => Promise<unknown>> = {};
