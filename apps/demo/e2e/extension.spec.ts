import { existsSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { chromium, expect, test, type BrowserContext, type Locator, type Page } from "@playwright/test";

/**
 * Extension mode (SPEC §13.3, S27, D-078), with the real MV3 extension loaded into Chromium:
 * - a login through the extension on the real origin works at `/unsaid-strict`
 *   (`requireOriginBinding: true`), and its proof carries `origin:<real origin>`;
 * - the page's own client (`web-unbound`) is refused there;
 * - a proof the extension made in a fake page on another origin (a real cross-origin iframe),
 *   relayed to the real site with its binding rewritten, is refused (the lab panel shows the
 *   binding mismatch);
 * - once an account has logged in with OPAQUE, the extension refuses to make a Schnorr proof for
 *   it: a rewritten `login/start` answer gets `unsupported_mode` and no `login/finish` is sent
 *   (R4 M4, D-069).
 *
 * Needs `extension/dist` (`pnpm --filter @unsaid/extension build`); the test fails without it.
 */

const EXTENSION = fileURLToPath(new URL("../../../extension/dist", import.meta.url));

function account(): { username: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `lab-${id}`, password: `correct horse ${id} staple` };
}

let context: BrowserContext;
let page: Page;
let baseURL: string;

test.beforeEach(async ({}, info) => {
  if (!existsSync(join(EXTENSION, "manifest.json"))) {
    throw new Error("extension/dist is missing: run `pnpm --filter @unsaid/extension build` first");
  }
  baseURL = String(info.project.use.baseURL);
  // Extensions load only in a persistent context; `channel: "chromium"` is the new headless mode,
  // which runs them (the headless shell does not).
  context = await chromium.launchPersistentContext("", {
    channel: "chromium",
    baseURL,
    args: [`--disable-extensions-except=${EXTENSION}`, `--load-extension=${EXTENSION}`],
  });
  page = await context.newPage();
});

test.afterEach(async () => {
  await context.close();
});

async function register(a: { username: string; password: string }, mode: "schnorr-v1" | "opaque-v1"): Promise<void> {
  const form = page.getByRole("form", { name: "Unsaid login" });
  await form.getByLabel("Username").fill(a.username);
  await form.getByLabel("Password").fill(a.password);
  await form.getByLabel("Mode (for Register)").selectOption(mode);
  await form.getByRole("button", { name: "Register", exact: true }).click();
  await expect(form.getByTestId("status")).toContainText("Registration request accepted");
}

async function extensionLogin(panel: Locator, a: { username: string; password: string }): Promise<void> {
  const form = panel.getByRole("form", { name: "Extension login" });
  await form.getByLabel("Username").fill(a.username);
  await form.getByLabel("Password").fill(a.password);
  await form.getByRole("button", { name: "Log in with the extension, then without it" }).click();
}

/** The JSON bodies of the requests to `path` made from now on. */
function bodiesOf(path: string): Record<string, unknown>[] {
  const seen: Record<string, unknown>[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && new URL(r.url()).pathname === path) seen.push(r.postDataJSON() as Record<string, unknown>);
  });
  return seen;
}

test("extension login works on the real origin; web-unbound is refused when binding is required", async () => {
  const a = account();
  const finishes = bodiesOf("/unsaid-strict/login/finish");
  await page.goto("/lab");
  await register(a, "schnorr-v1");
  const panel = page.getByRole("region", { name: "Phishing" });
  const realBinding = `origin:${new URL(baseURL).origin}`;
  await expect(panel.getByTestId("ext-binding")).toContainText(realBinding);

  await extensionLogin(panel, a);
  await expect(panel.getByTestId("ext-real").getByTestId("status")).toHaveText("Logged in.");
  await expect(panel.getByTestId("ext-plain").getByTestId("status")).toContainText(
    "A web-unbound proof is refused: this deployment requires origin binding.",
  );
  // Two proofs reached the strict server: the extension's, bound to this origin, then the page's own.
  expect(finishes.map((b) => b["client_binding"])).toEqual([realBinding, undefined]);

  // The extension's login created a session (the plain one, refused, did not replace it).
  const me = await page.evaluate(async () => (await fetch("/lab/api/me")).status);
  expect(me).toBe(200);
});

test("a proof made on a phishing origin is refused by the real server; the lab shows the mismatch", async () => {
  const a = account();
  await page.goto("/lab");
  await register(a, "schnorr-v1");
  // `register` logs nobody in; make sure no earlier session hides the outcome.
  await page.evaluate(async () => void (await fetch("/lab/api/logout", { method: "POST" })));

  const panel = page.getByRole("region", { name: "Phishing" });
  const phishOrigin = (await panel.getByTestId("ext-phish-origin").innerText()).replace(/\/lab\/phish-frame$/, "");
  expect(phishOrigin).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
  const frame = page.frameLocator('iframe[title="Fake login on another origin"]');
  await expect(frame.getByTestId("frame-origin")).toContainText(phishOrigin);
  const fake = frame.getByRole("form", { name: "Fake login (extension mode)" });
  await fake.getByLabel("Username").fill(a.username);
  await fake.getByLabel("Password").fill(a.password);
  await fake.getByRole("button", { name: "Log in" }).click();

  await expect(panel.getByTestId("ext-relay").getByTestId("status")).toContainText("401: refused", { timeout: 60_000 });
  const log = panel.getByTestId("ext-relay-log");
  await expect(log).toContainText(`proof bound to: origin:${phishOrigin}`);
  await expect(log).toContainText(`relay claims:   origin:${new URL(baseURL).origin}`);
  await expect(log).toContainText("real site:      401");
  await expect(frame.getByTestId("frame-status").getByTestId("status")).toContainText("Not logged in");
  // Honest about what is lost: the fake page saw the password.
  await expect(frame.getByTestId("frame-captured")).toContainText("the binding protects the proof, not the password");

  const me = await page.evaluate(async () => (await fetch("/lab/api/me")).status);
  expect(me).toBe(401);
  await test.info().attach("phishing-extension-mode", { body: await panel.screenshot(), contentType: "image/png" });
});

test("after an OPAQUE login the extension refuses a Schnorr proof for that account (no login/finish)", async () => {
  const a = account();
  await page.goto("/lab");
  await register(a, "opaque-v1");
  const panel = page.getByRole("region", { name: "Phishing" });
  const real = panel.getByTestId("ext-real").getByTestId("status");

  // First login: OPAQUE through the extension (mutual authentication), which pins the account.
  await extensionLogin(panel, a);
  await expect(real).toHaveText("Logged in.");
  await expect(panel.getByTestId("ext-plain").getByTestId("status")).toContainText("An OPAQUE account");

  // An attacker rewrites the next `login/start` answer to a Schnorr challenge (a downgrade).
  const finishes = bodiesOf("/unsaid-strict/login/finish");
  let rewritten = 0;
  await page.route("**/unsaid-strict/login/start", async (route) => {
    if (rewritten++ > 0) return route.continue();
    const b64 = (n: number): string => Buffer.from(Array.from({ length: n }, () => Math.floor(Math.random() * 256))).toString("base64url");
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        challenge_id: b64(16),
        nonce: b64(32),
        salt: b64(16),
        kdf: { alg: "argon2id", m_kib: 19456, t: 2, p: 1 },
        mode: "schnorr-v1",
        expires_at: new Date(Date.now() + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      }),
    });
  });
  await extensionLogin(panel, a);
  await expect(real).toContainText("Failed: unsupported_mode");
  // The page's own client (second attempt) saw the real answer and logged in with OPAQUE.
  await expect(panel.getByTestId("ext-plain").getByTestId("status")).toContainText("An OPAQUE account");
  expect(rewritten).toBe(2);
  expect(finishes).toEqual([]);
});
