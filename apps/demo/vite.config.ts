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
  optimizeDeps: { exclude: ["unsaid-wasm", "@unsaid/client"] },
  worker: { format: "es" },
  build: { target: "es2022" },
});
