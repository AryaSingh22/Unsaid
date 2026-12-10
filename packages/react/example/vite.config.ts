// The React example (S34). `pnpm --filter @unsaid/react example` serves it on :5173 and proxies
// the API to the passport-unsaid example server (`pnpm --filter passport-unsaid example`, :3034).
// The proxy keeps the browser's Origin, which the server checks (SPEC §10.5).
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

const api = process.env["EXAMPLE_API"] ?? "http://127.0.0.1:3034";

export default defineConfig({
  oxc: { jsx: { runtime: "automatic" } },
  // The example imports this package by name, as an app would.
  resolve: { alias: { "@unsaid/react": fileURLToPath(new URL("../src/index.ts", import.meta.url)) } },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/unsaid": api, "/api": api, "/dev": api },
  },
  preview: {
    port: 5173,
    strictPort: true,
    proxy: { "/unsaid": api, "/api": api, "/dev": api },
  },
  // The client's worker loads the `.wasm` by URL; pre-bundling would move it.
  optimizeDeps: { exclude: ["@unsaid/client", "@unsaid/wasm"] },
  worker: { format: "es" },
});
