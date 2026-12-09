// The demo's password-policy UX (SPEC §12.1–12.2, S31, D-084): NIST-style guidance for short and
// breached passwords, autocomplete attributes, paste allowed, and the opt-in Have I Been Pwned
// check against a mocked range API (no request leaves for the real one).

import { createHash } from "node:crypto";

import { expect, test, type Page, type Request } from "@playwright/test";

const RANGE = "https://api.pwnedpasswords.com/range/*";

function account(): { username: string; email: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `e2e-${id}`, email: `e2e-${id}@example.com`, password: `correct horse ${id} staple` };
}

function sha1(s: string): string {
  return createHash("sha1").update(s, "utf8").digest("hex").toUpperCase();
}

/** Mocks the range API: lists `breached` (count 3730) among padding lines. Returns the requests. */
async function mockRange(page: Page, breached: string): Promise<Request[]> {
  const seen: Request[] = [];
  await page.context().route(RANGE, async (route) => {
    seen.push(route.request());
    const prefix = route.request().url().slice(-5);
    const hash = sha1(breached);
    const lines = [`${"0".repeat(34)}1:2`, `${"0".repeat(34)}2:0`];
    if (hash.startsWith(prefix)) lines.push(`${hash.slice(5)}:3730`);
    await route.fulfill({ status: 200, body: lines.join("\r\n"), headers: { "Access-Control-Allow-Origin": "*" } });
  });
  return seen;
}

/** Every Unsaid request path the page sends. */
function unsaidPaths(page: Page): string[] {
  const paths: string[] = [];
  page.on("request", (req) => {
    const url = new URL(req.url());
    if (url.pathname.startsWith("/unsaid/")) paths.push(url.pathname);
  });
  return paths;
}

async function fillRegister(page: Page, a: { username: string; email: string; password: string }): Promise<void> {
  await page.goto("/register");
  await page.getByLabel("Username").fill(a.username);
  await page.getByLabel("Email").fill(a.email);
  await page.getByLabel("Password").fill(a.password);
}

test("a short password gets length guidance on blur and is refused on submit; nothing is sent", async ({ page }) => {
  const paths = unsaidPaths(page);
  const hibp = await mockRange(page, "unused");
  await fillRegister(page, { ...account(), password: "Tr0ub4dor&3" });
  await page.getByLabel("Email").focus(); // blur the password field
  await expect(page.getByTestId("password-advice")).toContainText("Use at least 15 characters");
  await expect(page.getByTestId("password-advice")).toContainText("no digits, symbols or capitals are required");
  await page.getByLabel("Password").fill("Tr0ub4dor&3");
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Use at least 15 characters");
  expect(paths).toEqual([]);
  // The breach check is opt-in: off by default, so the range API was never asked.
  expect(hibp).toHaveLength(0);
});

test("autocomplete attributes, and paste is allowed", async ({ page }) => {
  await page.goto("/register");
  const pw = page.getByLabel("Password");
  await expect(pw).toHaveAttribute("autocomplete", "new-password");
  await expect(page.getByLabel("Username")).toHaveAttribute("autocomplete", "username");
  const blocked = await pw.evaluate((el) => {
    const e = new Event("paste", { bubbles: true, cancelable: true });
    el.dispatchEvent(e);
    return e.defaultPrevented;
  });
  expect(blocked).toBe(false);
  await page.goto("/login");
  await expect(page.getByLabel("Password")).toHaveAttribute("autocomplete", "current-password");
});

test("opt-in Have I Been Pwned: a breached password is refused; only a 5-digit prefix is sent, padded", async ({ page }) => {
  const a = account();
  const breached = `${a.password} leaked`;
  const hibp = await mockRange(page, breached);
  const paths = unsaidPaths(page);
  await fillRegister(page, { ...a, password: breached });
  await page.getByLabel("Also check Have I Been Pwned").check();
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("appeared in a data breach");
  expect(paths).toEqual([]);
  expect(hibp.length).toBeGreaterThan(0);
  const hash = sha1(breached);
  for (const req of hibp) {
    expect(req.url()).toBe(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
    expect(req.headers()["add-padding"]).toBe("true");
    expect(req.url()).not.toContain(hash.slice(5));
  }

  // A password the range does not list registers.
  await fillRegister(page, a);
  await page.getByLabel("Also check Have I Been Pwned").check();
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Check your email");
});
