import { defineConfig, devices } from "@playwright/test";

/** A port of its own, so a running `pnpm dev` (5173) does not collide. */
const PORT = 5199;

export default defineConfig({
  testDir: "e2e",
  // Argon2id runs on every register and login; Vite compiles on first load.
  timeout: 120_000,
  expect: { timeout: 30_000 },
  workers: 1,
  reporter: [["list"]],
  use: {
    // `localhost` (not 127.0.0.1): the secure-context host where the `__Host-` cookie is kept.
    baseURL: `http://localhost:${PORT}`,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm dev",
    url: `http://localhost:${PORT}/`,
    // The nonce-reuse spec needs the insecure-demo WASM, which enters the page only on opt-in (D-074).
    env: { PORT: String(PORT), UNSAID_LAB_INSECURE_DEMO: "1" },
    reuseExistingServer: false,
    timeout: 180_000,
    stdout: "ignore",
    stderr: "pipe",
  },
});
