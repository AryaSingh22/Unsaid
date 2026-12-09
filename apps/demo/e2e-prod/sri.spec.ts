import { createHash } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

/**
 * SPEC §13.1 (S25, D-076): the production `index.html` pins its script and stylesheet with SRI,
 * and Chromium enforces it: the real files load, a changed byte is refused.
 */

interface Subresource {
  url: string;
  integrity: string | undefined;
}

/** The `<script src>` and `<link rel=stylesheet|modulepreload>` tags of the served HTML. */
function subresources(html: string): Subresource[] {
  const out: Subresource[] = [];
  for (const [tag, kind] of html.matchAll(/<(script|link)\b[^>]*>/g)) {
    if (kind === "link" && !/\srel="(stylesheet|modulepreload)"/.test(tag)) continue;
    const url = /\s(?:src|href)="([^"]*)"/.exec(tag)?.[1];
    if (url === undefined) continue;
    out.push({ url, integrity: /\sintegrity="([^"]*)"/.exec(tag)?.[1] });
  }
  return out;
}

const sri = (body: Buffer): string => `sha384-${createHash("sha384").update(body).digest("base64")}`;

/** Collects console errors about integrity while `page` is open. */
function integrityErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error" && /integrity/i.test(msg.text())) errors.push(msg.text());
  });
  return errors;
}

test("every script and stylesheet in index.html carries the SRI hash of the served file", async ({ request }) => {
  const html = await (await request.get("/")).text();
  const subs = subresources(html);
  expect(subs.map((s) => s.url)).toEqual(expect.arrayContaining([expect.stringMatching(/\.js$/), expect.stringMatching(/\.css$/)]));
  for (const { url, integrity } of subs) {
    const res = await request.get(url);
    expect(res.status(), url).toBe(200);
    expect(integrity, url).toBe(sri(await res.body()));
  }
});

test("the pinned page loads and runs with no integrity error", async ({ page }) => {
  const errors = integrityErrors(page);
  await page.goto("/");
  await expect(page.locator("#root *").first()).toBeVisible();
  expect(errors).toEqual([]);
});

test("Chromium refuses a changed entry script, so the app never starts", async ({ page }) => {
  const errors = integrityErrors(page);
  await page.route(/\/assets\/index-[^/]+\.js$/, async (route) => {
    const original = await route.fetch();
    await route.fulfill({ response: original, body: `${await original.text()}\n;console.log("tampered");` });
  });
  const tamperedLogs: string[] = [];
  page.on("console", (msg) => {
    if (msg.text() === "tampered") tamperedLogs.push(msg.text());
  });
  await page.goto("/");
  await expect.poll(() => errors.length).toBeGreaterThan(0);
  expect(errors.join("\n")).toMatch(/index-[^/]+\.js/);
  await expect(page.locator("#root *")).toHaveCount(0);
  expect(tamperedLogs).toEqual([]);
});

test("Chromium refuses a changed stylesheet", async ({ page }) => {
  const errors = integrityErrors(page);
  await page.route(/\/assets\/index-[^/]+\.css$/, async (route) => {
    const original = await route.fetch();
    await route.fulfill({ response: original, body: `${await original.text()}\nbody{background:red}` });
  });
  await page.goto("/");
  await expect(page.locator("#root *").first()).toBeVisible();
  await expect.poll(() => errors.length).toBeGreaterThan(0);
  expect(errors.join("\n")).toMatch(/index-[^/]+\.css/);
  expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).not.toBe("rgb(255, 0, 0)");
});
