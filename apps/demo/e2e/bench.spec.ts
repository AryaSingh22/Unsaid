import { writeFileSync } from "node:fs";

import { expect, test, type Page } from "@playwright/test";

interface BenchJson {
  thread: string;
  summary: { kdf: { median: number }; proof: { median: number }; total: { median: number; min: number; max: number } };
}

async function runBench(page: Page, runs: number, thread: "worker" | "main"): Promise<BenchJson> {
  await page.goto("/bench");
  await page.getByLabel("Runs").fill(String(runs));
  await page.getByLabel("Thread").selectOption(thread);
  await page.getByRole("button", { name: "Run" }).click();
  const json = page.getByTestId("bench-json");
  await expect(json).toBeVisible({ timeout: 600_000 });
  return JSON.parse(await json.innerText()) as BenchJson;
}

test("/bench measures KDF + proof in a Web Worker", async ({ page }) => {
  const r = await runBench(page, 1, "worker");
  expect(r.thread).toBe("worker");
  expect(r.summary.kdf.median).toBeGreaterThan(0);
  expect(r.summary.proof.median).toBeGreaterThan(0);
  await expect(page.getByTestId("bench-row")).toContainText("| worker | 1 |");
});

/**
 * Records the desktop numbers for docs/benchmarks.md: `UNSAID_BENCH=1 pnpm --filter demo e2e
 * bench`. Writes `bench-results.json` (git-ignored via test-results/). The throttled run is a
 * rough stand-in for a slower CPU, not a phone measurement.
 */
test("record benchmark numbers", async ({ page, browserName }, testInfo) => {
  test.skip(process.env["UNSAID_BENCH"] !== "1", "set UNSAID_BENCH=1 to record numbers");
  test.setTimeout(1_800_000);
  const runs = Number(process.env["UNSAID_BENCH_RUNS"] ?? "15");
  const results: Record<string, BenchJson> = {};
  results["worker"] = await runBench(page, runs, "worker");
  results["main"] = await runBench(page, runs, "main");
  if (browserName === "chromium") {
    const cdp = await page.context().newCDPSession(page);
    for (const rate of [4, 6]) {
      await cdp.send("Emulation.setCPUThrottlingRate", { rate });
      results[`worker-throttle-${rate}x`] = await runBench(page, runs, "worker");
      results[`main-throttle-${rate}x`] = await runBench(page, runs, "main");
    }
    await cdp.send("Emulation.setCPUThrottlingRate", { rate: 1 });
  }
  const out = testInfo.outputPath("bench-results.json");
  writeFileSync(out, JSON.stringify({ userAgent: await page.evaluate(() => navigator.userAgent), results }, null, 2));
  for (const [name, r] of Object.entries(results)) {
    const s = r.summary;
    process.stdout.write(
      `${name.padEnd(20)} total median ${s.total.median.toFixed(1)} ms (min ${s.total.min.toFixed(1)}, max ${s.total.max.toFixed(1)}) · kdf ${s.kdf.median.toFixed(1)} · proof ${s.proof.median.toFixed(2)}\n`,
    );
  }
});
