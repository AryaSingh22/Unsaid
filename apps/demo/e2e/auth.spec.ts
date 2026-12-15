import { expect, test, type Page } from "@playwright/test";

/** A fresh account per test: the in-memory database lives as long as the dev server. */
function account(): { username: string; email: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `e2e-${id}`, email: `e2e-${id}@example.com`, password: `correct horse ${id} staple` };
}

/** Every request body and URL the page and its workers send. */
function recordTraffic(page: Page): string[] {
  const seen: string[] = [];
  page.context().on("request", (req) => {
    seen.push(req.url());
    const body = req.postData();
    if (body !== null) seen.push(body);
  });
  return seen;
}

async function register(page: Page, a: { username: string; email: string; password: string }): Promise<void> {
  await page.goto("/register");
  await page.getByLabel("Username").fill(a.username);
  await page.getByLabel("Email").fill(a.email);
  await page.getByLabel("Password").fill(a.password);
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");
}

async function login(page: Page, username: string, password: string): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
}

test("register → login → me → logout, and the password never leaves the browser", async ({ page }) => {
  const a = account();
  const traffic = recordTraffic(page);

  await register(page, a);
  // The form was reset once the client took the password.
  await expect(page.getByLabel("Password")).toHaveValue("");

  // Not signed in yet.
  await page.goto("/me");
  await expect(page.getByTestId("me-out")).toBeVisible();

  await login(page, a.username, a.password);
  await expect(page).toHaveURL(/\/me$/);
  await expect(page.getByTestId("user-id")).toHaveText(/^[A-Za-z0-9_-]{22}$/);

  // The session cookie has the SPEC §10.5 / D-027 flags.
  const cookie = (await page.context().cookies()).find((c) => c.name === "__Host-unsaid_session");
  expect(cookie).toBeDefined();
  expect(cookie?.value).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.secure).toBe(true);
  expect(cookie?.sameSite).toBe("Lax");
  expect(cookie?.path).toBe("/");

  // The session survives a reload.
  await page.reload();
  await expect(page.getByTestId("user-id")).toBeVisible();

  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByTestId("me-out")).toBeVisible();
  expect((await page.context().cookies()).some((c) => c.name === "__Host-unsaid_session")).toBe(false);
  await page.reload();
  await expect(page.getByTestId("me-out")).toBeVisible();

  // The protocol ran: register, login/start, login/finish.
  for (const path of ["/unsaid/register", "/unsaid/login/start", "/unsaid/login/finish"]) {
    expect(traffic.some((t) => t.endsWith(path))).toBe(true);
  }
  // Zero knowledge, as far as the wire shows: no request URL or body contains the password.
  expect(traffic.length).toBeGreaterThan(0);
  for (const t of traffic) {
    expect(t).not.toContain(a.password);
  }
});

test("a wrong password and an unknown user get the same answer", async ({ page }) => {
  const a = account();
  await register(page, a);

  await login(page, a.username, `${a.password}!`);
  await expect(page.getByTestId("status")).toHaveText("Wrong username or password.");

  await login(page, `${a.username}-nobody`, a.password);
  await expect(page.getByTestId("status")).toHaveText("Wrong username or password.");

  await page.goto("/me");
  await expect(page.getByTestId("me-out")).toBeVisible();
});

test("logout refuses a foreign Origin", async ({ request }) => {
  const res = await request.post("/api/logout", { headers: { Origin: "https://evil.example" } });
  expect(res.status()).toBe(403);
});
