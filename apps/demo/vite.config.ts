import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

/**
 * The attack lab's insecure-demo WASM (nonce reuse, D-072) enters a build or the dev server only
 * with `UNSAID_LAB_INSECURE_DEMO=1` (owner ruling on R5 I4, D-074). Without it, the module that
 * finds it is replaced by an empty stand-in, so it cannot ship by accident.
 */
const insecureDemo = process.env["UNSAID_LAB_INSECURE_DEMO"] === "1";
if (!["1", "0", undefined].includes(process.env["UNSAID_LAB_INSECURE_DEMO"])) {
  throw new Error("UNSAID_LAB_INSECURE_DEMO must be 1 or 0");
}
const insecureGlobOff = fileURLToPath(new URL("./src/web/insecure-glob.off.ts", import.meta.url));

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: insecureDemo ? [] : [{ find: /^\.\/insecure-glob$/, replacement: insecureGlobOff }],
  },
  // `@unsaid/client` and the WASM build are linked from outside this folder.
  server: { fs: { allow: [repoRoot] } },
  // Pre-bundling would break `new URL("./worker.ts", import.meta.url)` in `@unsaid/client` and
  // the `.wasm` URL in the wasm-bindgen glue, so both are served as they are.
  // `bcryptjs` is imported only by the lab's cracker worker (S23), which the dependency scan does
  // not reach: found at run time, it would make Vite reload the page mid-attack.
  optimizeDeps: { exclude: ["unsaid-wasm", "@unsaid/client"], include: ["bcryptjs"] },
  worker: { format: "es" },
  build: { target: "es2022" },
});
