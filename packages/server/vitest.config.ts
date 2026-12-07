import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globalSetup: ["./test/global-setup.ts"],
    // The timing smoke test runs alone, in its own pass (vitest.timing.config.ts).
    exclude: ["**/node_modules/**", "test/timing.test.ts"],
    // The first run downloads a MongoDB binary (mongodb-memory-server); Argon2id runs in WASM.
    hookTimeout: 300_000,
    testTimeout: 60_000,
  },
});
