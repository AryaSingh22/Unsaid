import { createHash } from "node:crypto";

import { expect, test, type APIRequestContext, type Page } from "@playwright/test";

/**
 * SPEC §13.1 (S25, D-076): the production `index.html` pins its script and stylesheet with SRI,
 * and Chromium enforces it: the real files load, a changed byte is refused. S33b (D-091): the
 * entry script carries the `.wasm`'s hash, and the client's `fetch(url, { integrity })` refuses
 * a changed `.wasm`.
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

/** The served entry script (`/assets/index-*.js`) and its text. */
async function entryScript(request: APIRequestContext): Promise<string> {
  const html = await (await request.get("/")).text();
  const entry = subresources(html).find((s) => /\/assets\/index-[^/]+\.js$/.test(s.url));
  expect(entry, "entry script").toBeDefined();
  return (await request.get(entry?.url ?? "")).text();
}

const WASM_ROUTE = /\/assets\/unsaid_wasm_bg-[^/]+\.wasm$/;

/**
 * A custom section (id 0, name "test", empty payload) appended to a module: the result is still
 * a valid `.wasm` that would instantiate without the pin, so a refusal is SRI's doing.
 */
const EXTRA_SECTION = Buffer.from([0x00, 0x05, 0x04, 0x74, 0x65, 0x73, 0x74]);

/** Logs in through the demo's form and returns the status line once it shows an outcome. */
async function tryLogin(page: Page): Promise<string> {
  await page.goto("/login");
  await page.getByLabel("Username").fill("nobody");
  await page.getByLabel("Password").fill("correct horse battery staple");
  await page.getByRole("button", { name: "Log in" }).click();
  const status = page.getByTestId("status");
  await expect(status).not.toHaveText(/Proving/);
  return (await status.textContent()) ?? "";
}

test("the pinned entry script carries the SRI hash of the served .wasm (D-091)", async ({ request }) => {
  const js = await entryScript(request);
  const url = /["'`](\/assets\/unsaid_wasm_bg-[^"'`/]+\.wasm)["'`]/.exec(js)?.[1];
  expect(url, ".wasm URL in the entry script").toBeDefined();
  const res = await request.get(url ?? "");
  expect(res.status()).toBe(200);
  expect(js).toContain(sri(await res.body()));
});

test("the client loads the pinned .wasm and reaches the server", async ({ page }) => {
  let served = 0;
  await page.context().route(WASM_ROUTE, async (route) => {
    served++;
    await route.continue();
  });
  const starts: string[] = [];
  page.on("request", (r) => {
    if (r.url().endsWith("/unsaid/login/start")) starts.push(r.url());
  });
  const text = await tryLogin(page);
  expect(served).toBeGreaterThan(0);
  expect(starts).toHaveLength(1);
  expect(text).not.toMatch(/crypto worker/);
});

test("Chromium refuses a changed .wasm: the engine never loads, nothing is sent (D-091)", async ({ page }) => {
  let tampered = 0;
  await page.context().route(WASM_ROUTE, async (route) => {
    const original = await route.fetch();
    tampered++;
    await route.fulfill({ response: original, body: Buffer.concat([await original.body(), EXTRA_SECTION]) });
  });
  const sent: string[] = [];
  page.on("request", (r) => {
    if (new URL(r.url()).pathname.startsWith("/unsaid/")) sent.push(r.url());
  });
  expect(await tryLogin(page)).toBe("Could not start the crypto worker.");
  expect(tampered).toBeGreaterThan(0);
  expect(sent).toEqual([]);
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
