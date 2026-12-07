import { defineConfig } from "vitest/config";

// The equal-work timing smoke test (R2 I1), alone: no other test file runs beside it.
export default defineConfig({
  test: {
    globalSetup: ["./test/global-setup.ts"],
    include: ["test/timing.test.ts"],
    fileParallelism: false,
    hookTimeout: 300_000,
    testTimeout: 300_000,
  },
});
