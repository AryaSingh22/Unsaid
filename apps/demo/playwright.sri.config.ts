import { defineConfig, devices } from "@playwright/test";

/**
 * Subresource Integrity in the browser (SPEC §13.1, S25, D-076). Unlike playwright.config.ts
 * (Vite dev server, no SRI), this builds the demo and serves `dist/` in production mode, the only
 * place the `integrity` attributes exist. Never with the insecure-demo opt-in (D-074).
 * Run: `pnpm --filter demo e2e:sri`.
 */
const PORT = 5198;

export default defineConfig({
  testDir: "e2e-prod",
  timeout: 120_000,
  expect: { timeout: 30_000 },
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: `http://localhost:${PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "pnpm build && pnpm start",
    url: `http://localhost:${PORT}/`,
    env: { PORT: String(PORT), UNSAID_LAB_INSECURE_DEMO: "0" },
    reuseExistingServer: false,
    timeout: 180_000,
    stdout: "ignore",
    stderr: "pipe",
  },
});
