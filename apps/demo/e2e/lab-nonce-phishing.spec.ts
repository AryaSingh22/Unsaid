import { expect, test, type Locator, type Page } from "@playwright/test";

/**
 * The attack lab's nonce-reuse and phishing panels (SPEC §14 panels 4–5, S24, D-072):
 * - with the insecure-demo build, two victim logins share one commitment R, and the attacker
 *   recovers x from them and logs in as the victim (same `/lab/api/me` user id); the red banner is up;
 * - the release client never repeats R;
 * - a password typed into the fake page is captured and logs in at the real site, on both sides;
 *   the text follows SPEC §2.2 / §2.3; without the extension loaded, the extension-mode half says
 *   how to install it (the binding mismatch itself is `extension.spec.ts`, S27).
 *
 * Needs `crates/unsaid-wasm/pkg/insecure-demo` (scripts/build-insecure-demo.sh; CI's wasm job
 * builds it into its own artifact) and the opt-in `UNSAID_LAB_INSECURE_DEMO=1`, which
 * `playwright.config.ts` sets for the dev server (D-074). Without them the first test fails on
 * purpose: it is the S24 "Done when" check.
 */

function account(): { username: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `lab-${id}`, password: `correct horse ${id} staple` };
}

async function submit(form: Locator, button: "Register" | "Log in", a: { username: string; password: string }): Promise<void> {
  await form.getByLabel("Username").fill(a.username);
  await form.getByLabel("Password").fill(a.password);
  await form.getByRole("button", { name: button, exact: true }).click();
  await expect(form.getByLabel("Password")).toHaveValue("");
}

async function register(page: Page, side: "Legacy login" | "Unsaid login", a: { username: string; password: string }): Promise<void> {
  const form = page.getByRole("form", { name: side });
  await submit(form, "Register", a);
  await expect(form.getByTestId("status")).toContainText(side === "Legacy login" ? "Registered." : "Registration request accepted");
}

test("nonce reuse: two victim logins reveal x and the attacker logs in as the victim", async ({ page }) => {
  await page.goto("/lab");
  // The red banner, on the lab and on every other page, while the insecure build is in the page.
  await expect(page.getByTestId("insecure-banner")).toContainText("INSECURE DEMO BUILD INCLUDED");
  const panel = page.getByRole("region", { name: "Nonce reuse" });
  await expect(panel.getByTestId("insecure-missing")).toHaveCount(0);

  await panel.getByRole("button", { name: "Victim: register and log in twice (buggy client)" }).click();
  await expect(panel.getByTestId("nonce-victim").getByTestId("status")).toContainText("logged in twice", { timeout: 90_000 });
  // The loaded module is the insecure build: its own warning carries the marker.
  await expect(panel.getByTestId("insecure-warning")).toContainText("UNSAID-INSECURE-DEMO-BUILD");

  const one = panel.getByTestId("capture-1");
  const two = panel.getByTestId("capture-2");
  expect(await one.getByTestId("capture-challenge").innerText()).not.toBe(await two.getByTestId("capture-challenge").innerText());
  expect(await one.getByTestId("capture-commitment").innerText()).toBe(await two.getByTestId("capture-commitment").innerText());
  expect(await one.getByTestId("capture-response").innerText()).not.toBe(await two.getByTestId("capture-response").innerText());
  await expect(panel.getByTestId("nonce-same-r")).toContainText("the nonce r was reused");

  await panel.getByRole("button", { name: "Attacker: recover x and log in as the victim" }).click();
  await expect(panel.getByTestId("nonce-attack").getByTestId("status")).toContainText("Logged in as nonce-victim-", { timeout: 90_000 });
  const result = panel.getByTestId("nonce-result");
  expect(await result.getByTestId("nonce-recovered-key").innerText()).toBe(await result.getByTestId("nonce-dumped-key").innerText());
  await expect(result.getByTestId("nonce-login-status")).toHaveText("200");
  const victimUser = await result.getByTestId("nonce-victim-user").innerText();
  expect(victimUser).not.toBe("–");
  await expect(result.getByTestId("nonce-attacker-user")).toHaveText(victimUser);
  await expect(result.getByTestId("nonce-explanation")).toContainText("x·G = X");
  await test.info().attach("nonce-reuse-panel", { body: await panel.screenshot(), contentType: "image/png" });

  // The session is the victim's.
  const me = await page.request.get("/lab/api/me");
  expect(me.status()).toBe(200);
  expect(((await me.json()) as { userId: string }).userId).toBe(victimUser);

  // On the ordinary pages the banner tells visitors first that their login is the normal one (R5 M2).
  await page.goto("/login");
  const banner = page.getByTestId("insecure-banner");
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("Logins on this site use the normal client");
  await expect(banner).toContainText("Operators: never deploy this build outside a lab");
});

test("the release client never repeats the commitment R", async ({ page }) => {
  const a = account();
  await page.goto("/lab");
  const form = page.getByRole("form", { name: "Unsaid login" });
  await register(page, "Unsaid login", a);
  for (let i = 0; i < 2; i++) {
    await submit(form, "Log in", a);
    await expect(form.getByTestId("status")).toContainText("Logged in.");
  }
  const bodies = page.getByTestId("inspector-unsaid").locator('[data-testid="wire-entry"][data-path="/unsaid-lab/login/finish"] [data-testid="wire-body"]');
  await expect(bodies).toHaveCount(2);
  const [r1, r2] = await Promise.all([0, 1].map(async (i) => (JSON.parse(await bodies.nth(i).innerText()) as { commitment: string }).commitment));
  expect(r1).not.toBe(r2);
});

test("phishing: a password typed into the fake page logs in at the real site, on both sides", async ({ page }) => {
  const a = account();
  await page.goto("/lab");
  await register(page, "Legacy login", a);
  await register(page, "Unsaid login", a);

  const panel = page.getByRole("region", { name: "Phishing" });
  await expect(panel.getByTestId("phish-url")).toContainText("unsaid-dem0-login.example");
  const fake = panel.getByRole("form", { name: "Fake login" });
  await fake.getByLabel("Username").fill(a.username);
  await fake.getByLabel("Password").fill(a.password);
  await fake.getByRole("button", { name: "Log in" }).click();

  const captured = JSON.parse(await panel.getByTestId("phish-captured").innerText()) as Record<string, string>;
  expect(captured).toEqual({ username: a.username, password: a.password });

  await panel.getByRole("button", { name: "Use it at the real site" }).click();
  await expect(panel.getByTestId("phish-unsaid").getByTestId("status")).toContainText("Logged in as the victim");
  await expect(panel.getByTestId("phish-legacy").getByTestId("status")).toContainText("200: logged in as the victim");

  await expect(panel.getByTestId("phish-plain-web")).toContainText("Phishing page where the user types the password (plain web): ❌");
  await expect(panel.getByTestId("phish-advice")).toHaveText(
    "If you type your password into a fake site, that site has your password. Use a password manager (autofill is domain-bound) and a second factor.",
  );
  await expect(panel.getByTestId("phish-extension")).toContainText(
    "✅ proof unusable at the real site; password still exposed to the phishing page",
  );
  await expect(panel.getByTestId("ext-missing")).toContainText("Extension not detected");
  await test.info().attach("phishing-panel", { body: await panel.screenshot(), contentType: "image/png" });
});
