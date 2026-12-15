import { expect, test, type Locator, type Page } from "@playwright/test";

/**
 * The attack lab shell and its network inspector (SPEC §14 panel 1, S22): the same username and
 * password, registered and logged in on the legacy site and on Unsaid. The inspector must show the
 * password in plaintext in the legacy bodies, and only a proof (`commitment`, `response`) in the
 * Unsaid login.
 */

function account(): { username: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `lab-${id}`, password: `correct horse ${id} staple` };
}

async function submit(form: Locator, button: "Register" | "Log in", a: { username: string; password: string }): Promise<void> {
  await form.getByLabel("Username").fill(a.username);
  await form.getByLabel("Password").fill(a.password);
  await form.getByRole("button", { name: button, exact: true }).click();
  // The form is reset as soon as the password has been taken.
  await expect(form.getByLabel("Password")).toHaveValue("");
}

/** The parsed body of the inspector's only entry for `path` on one side. */
async function body(page: Page, side: "legacy" | "unsaid", path: string): Promise<Record<string, unknown>> {
  const entry = page.getByTestId(`inspector-${side}`).locator(`[data-testid="wire-entry"][data-path="${path}"]`);
  await expect(entry).toHaveCount(1);
  return JSON.parse(await entry.getByTestId("wire-body").innerText()) as Record<string, unknown>;
}

test("the inspector shows the plaintext password in the legacy body and only a proof in the Unsaid body", async ({ page }, testInfo) => {
  const a = account();
  await page.goto("/lab");
  const legacy = page.getByRole("form", { name: "Legacy login" });
  const unsaid = page.getByRole("form", { name: "Unsaid login" });

  // Before any form: lab passwords are public (D-071, R5 I2).
  const warning = page.getByTestId("lab-throwaway-warning");
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("Use a made-up password");
  await expect(warning).toContainText("can be downloaded by anyone visiting this demo");
  const [warnTop, formTop] = await Promise.all([warning.boundingBox(), legacy.boundingBox()]);
  expect(warnTop !== null && formTop !== null && warnTop.y < formTop.y).toBe(true);

  await submit(legacy, "Register", a);
  await expect(legacy.getByTestId("status")).toContainText("Registered.");
  await submit(legacy, "Log in", a);
  await expect(legacy.getByTestId("status")).toContainText("Logged in.");

  await submit(unsaid, "Register", a);
  await expect(unsaid.getByTestId("status")).toContainText("Registration request accepted");
  await submit(unsaid, "Log in", a);
  await expect(unsaid.getByTestId("status")).toContainText("Logged in.");

  // Legacy: both bodies are the username and the password, in plaintext, and the inspector says so.
  for (const path of ["/lab/legacy/register", "/lab/legacy/login"]) {
    expect(await body(page, "legacy", path)).toEqual({ username: a.username, password: a.password });
  }
  const legacyInspector = page.getByTestId("inspector-legacy");
  await expect(legacyInspector.getByTestId("wire-body").first()).toContainText(a.password);
  await expect(legacyInspector.locator(".wire-verdict").first()).toContainText("The password, in plaintext.");

  // Unsaid: the login proof is a commitment and a response for a challenge; no password anywhere.
  const unsaidInspector = page.getByTestId("inspector-unsaid");
  await expect(unsaidInspector.getByTestId("wire-entry")).toHaveCount(3);
  expect(await unsaidInspector.getByTestId("wire-entry").evaluateAll((els) => els.map((e) => e.getAttribute("data-path")))).toEqual([
    "/unsaid-lab/register",
    "/unsaid-lab/login/start",
    "/unsaid-lab/login/finish",
  ]);
  expect(await body(page, "unsaid", "/unsaid-lab/login/start")).toEqual({ username: a.username });
  const finish = await body(page, "unsaid", "/unsaid-lab/login/finish");
  // Besides the proof, only the name and the id of the server's challenge.
  expect(Object.keys(finish).sort()).toEqual(["challenge_id", "commitment", "response", "username"]);
  expect(finish["username"]).toBe(a.username);
  for (const k of ["challenge_id", "commitment", "response"]) expect(finish[k]).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(await body(page, "unsaid", "/unsaid-lab/register")).not.toHaveProperty("password");
  for (const text of await unsaidInspector.getByTestId("wire-body").allInnerTexts()) {
    expect(text).not.toContain(a.password);
  }
  // The verdicts carry SPEC §2.2's ⚠️ row for Modes 1/2, never "no password hash" (R5 I1).
  const finishVerdict = unsaidInspector.locator('[data-path="/unsaid-lab/login/finish"] .wire-verdict');
  await expect(finishVerdict).toContainText("A Schnorr proof: commitment and response");
  await expect(finishVerdict).toContainText("⚠️ Modes 1/2: a recorded login, together with its challenge, lets an attacker test password guesses offline");
  await expect(finishVerdict).toHaveClass(/\bwarn\b/);
  const registerVerdict = unsaidInspector.locator('[data-path="/unsaid-lab/register"] .wire-verdict');
  await expect(registerVerdict).toContainText("⚠️ Like a strong password hash");
  await expect(registerVerdict).toHaveClass(/\bwarn\b/);
  for (const text of await unsaidInspector.locator(".wire-verdict").allInnerTexts()) {
    expect(text).not.toContain("no password hash");
  }

  // The snapshot of the inspector, kept with the test results.
  const shot = await page.getByRole("region", { name: "Network inspector" }).screenshot();
  await testInfo.attach("network-inspector", { body: shot, contentType: "image/png" });
  await page.screenshot({ path: testInfo.outputPath("lab.png"), fullPage: true });
});

test("the legacy endpoints answer an unknown user and a wrong password alike, and refuse a foreign Origin", async ({ page, request }) => {
  const a = account();
  await page.goto("/lab");
  const legacy = page.getByRole("form", { name: "Legacy login" });
  await submit(legacy, "Register", a);
  await expect(legacy.getByTestId("status")).toContainText("Registered.");
  await submit(legacy, "Register", a);
  await expect(legacy.getByTestId("status")).toHaveText("That username is taken.");

  await submit(legacy, "Log in", { ...a, password: `${a.password}!` });
  await expect(legacy.getByTestId("status")).toHaveText("Wrong username or password.");
  await submit(legacy, "Log in", { ...a, username: `${a.username}-nobody` });
  await expect(legacy.getByTestId("status")).toHaveText("Wrong username or password.");

  const origin = new URL(page.url()).origin;
  const wrong = await request.post("/lab/legacy/login", { headers: { Origin: origin }, data: { ...a, password: "nope" } });
  const unknown = await request.post("/lab/legacy/login", { headers: { Origin: origin }, data: { ...a, username: "nobody-at-all" } });
  expect(wrong.status()).toBe(401);
  expect(unknown.status()).toBe(401);
  expect(await wrong.text()).toBe(await unknown.text());

  const foreign = await request.post("/lab/legacy/login", { headers: { Origin: "https://evil.example" }, data: a });
  expect(foreign.status()).toBe(403);
  const malformed = await request.post("/lab/legacy/login", {
    headers: { Origin: origin, "Content-Type": "application/json" },
    data: '{"username": "x", "password": ',
  });
  expect(malformed.status()).toBe(400);
});
