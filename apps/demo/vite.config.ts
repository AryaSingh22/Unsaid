import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

export default defineConfig({
  plugins: [react()],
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
