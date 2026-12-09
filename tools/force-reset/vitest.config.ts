import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globalSetup: ["./test/global-setup.ts"],
    // The first run downloads a MongoDB binary (mongodb-memory-server); Argon2id runs in WASM.
    hookTimeout: 300_000,
    testTimeout: 120_000,
  },
});
