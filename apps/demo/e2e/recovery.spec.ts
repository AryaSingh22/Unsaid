import { expect, test } from "@playwright/test";

test("the reset page handles same-tab links, clears the fragment and accepts a second link", async ({ page }) => {
  await page.goto("/reset");
  await expect(page.getByText(/Password recovery is unavailable/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Send me a reset link" })).toHaveCount(0);
  for (const name of ["alice", "bob"]) {
    await page.goto("/reset#t=" + "A".repeat(43) + "&u=" + name);
    await expect(page.getByText("New password for " + name)).toBeVisible();
    await expect(page).toHaveURL(/\/reset$/);
    await expect(page.getByLabel("Mode")).toHaveCount(0);
  }
});

test("verification can retry after a temporary outage", async ({ page }) => {
  await page.goto("/verify");
  await expect(page.getByText(/needs the link/)).toBeVisible();
  await page.goto("/verify#t=example");
  await expect(page).toHaveURL(/\/verify$/);
  let attempt = 0;
  await page.route("**/unsaid/verify", (route) => route.fulfill({ status: ++attempt === 1 ? 503 : 200 }));
  const confirm = page.getByRole("button", { name: "Confirm my email address" });
  await confirm.click();
  await expect(page.getByTestId("status")).toContainText("Try this link again");
  await confirm.click();
  await expect(page.getByTestId("status")).toContainText("Email verified");
});

test("unavailable checks are reported, validation keeps choices and lab login leaves the main session intact", async ({ page }) => {
  const name = "demo" + Date.now();
  const email = name + "@example.com";
  const password = "a disposable local test phrase";
  let lookups = 0;
  await page.route("https://api.pwnedpasswords.com/**", (route) => {
    lookups++;
    return route.abort();
  });
  await page.goto("/register");
  await page.getByLabel("Username").fill(name);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Mode").selectOption("opaque-v1");
  const check = page.getByLabel("Also check Have I Been Pwned");
  await check.check();
  await page.getByLabel("Password").fill("short");
  const register = page.getByRole("button", { name: "Register" });
  await register.click();
  await expect(page.getByTestId("status")).toContainText("Use at least");
  await expect(page.getByLabel("Mode")).toHaveValue("opaque-v1");
  await expect(page.getByLabel("Email")).toHaveValue(email);
  await expect(page.getByLabel("Username")).toHaveValue(name);
  await expect(page.getByLabel("Password")).toHaveValue("");
  await expect(check).toBeChecked();
  lookups = 0;
  await page.getByLabel("Password").fill(password);
  await register.click();
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");
  await expect(page.getByText(/breach check was skipped/)).toBeVisible();
  expect(lookups).toBe(1);

  await page.goto("/login");
  await page.getByLabel("Username").fill(name);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  const id = await page.getByTestId("user-id").innerText();
  await page.goto("/lab");
  const lab = page.getByRole("form", { name: "Unsaid login" });
  await lab.getByLabel("Username").fill(name);
  await lab.getByLabel("Password").fill(password);
  await lab.getByRole("button", { name: "Register" }).click();
  await expect(lab.getByTestId("status")).toContainText("Registration request accepted");
  await lab.getByLabel("Username").fill(name);
  await lab.getByLabel("Password").fill(password);
  await lab.getByLabel("Password").press("Enter");
  await expect(lab.getByTestId("status")).toContainText("Logged in.");
  expect((await page.request.get("/lab/api/me")).status()).toBe(200);
  await page.goto("/me");
  await expect(page.getByTestId("user-id")).toHaveText(id);
  await page.route("**/api/logout", (route) => route.abort(), { times: 1 });
  const logout = page.getByRole("button", { name: "Log out" });
  await logout.click();
  await expect(page.getByRole("alert").filter({ hasText: "Logout" })).toContainText("may still be active");
  await logout.click();
  await expect(page.getByTestId("me-out")).toBeVisible();
  expect((await page.request.get("/lab/api/me")).status()).toBe(200);
});

test("cancel stops a slow login and navigation updates the heading and current page", async ({ page }) => {
  await page.goto("/login");
  await page.route("**/unsaid/login/start", async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 500));
    await route.abort().catch(() => {});
  });
  await page.getByLabel("Username").fill("demo");
  await page.getByLabel("Password").fill("example");
  await page.getByRole("button", { name: "Log in" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByTestId("status")).toContainText("Cancelled");
  const lab = page.locator('nav a[href="/lab"]');
  await lab.click();
  await expect(lab).toHaveAttribute("aria-current", "page");
  await expect(page).toHaveTitle(/Attack lab/);
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  await page.setViewportSize({ width: 320, height: 740 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
});

test("benchmark settings stay fixed until cancellation", async ({ page }) => {
  await page.goto("/bench");
  await page.getByLabel("Runs").fill("50");
  await page.getByRole("button", { name: "Run" }).click();
  await expect(page.getByLabel("Mode")).toBeDisabled();
  await expect(page.getByLabel("Thread")).toBeDisabled();
  await expect(page.getByLabel("Runs")).toBeDisabled();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByLabel("Runs")).toBeEnabled();
});
