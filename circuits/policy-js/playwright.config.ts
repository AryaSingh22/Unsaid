import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  timeout: 180_000,
  workers: 1,
  reporter: 'list',
  use: { baseURL: 'http://localhost:5181', ...devices['Desktop Chrome'] },
  webServer: { command: 'pnpm exec vite', url: 'http://localhost:5181', reuseExistingServer: false, timeout: 60_000 },
});
