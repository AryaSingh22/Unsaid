import { expect, test, type Page } from "@playwright/test";

/**
 * OPAQUE accounts in the browser (SPEC §11, S20b, D-064): register, log in and change the password
 * of an OPAQUE user, next to a Schnorr user on the same server and the same page.
 */

type Mode = "schnorr-v1" | "opaque-v1";

function account(tag: string): { username: string; email: string; password: string } {
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  return { username: `e2e-${tag}-${id}`, email: `e2e-${tag}-${id}@example.com`, password: `correct horse ${id} staple` };
}

/** Every request URL and body the page and its workers send. */
function recordTraffic(page: Page): string[] {
  const seen: string[] = [];
  page.context().on("request", (req) => {
    seen.push(req.url());
    const body = req.postData();
    if (body !== null) seen.push(body);
  });
  return seen;
}

/** The Unsaid paths the page posted to, in order. */
function unsaidPaths(traffic: string[]): string[] {
  return traffic.filter((t) => t.includes("/unsaid/")).map((t) => new URL(t).pathname.replace(/^\/unsaid/, ""));
}

async function register(page: Page, a: { username: string; email: string; password: string }, mode: Mode): Promise<void> {
  await page.goto("/register");
  await page.getByLabel("Username").fill(a.username);
  await page.getByLabel("Email").fill(a.email);
  await page.getByLabel("Password").fill(a.password);
  await page.getByLabel("Mode").selectOption(mode);
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");
}

async function login(page: Page, username: string, password: string): Promise<void> {
  await page.goto("/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
}

async function loggedIn(page: Page): Promise<string> {
  await expect(page).toHaveURL(/\/me$/);
  const id = page.getByTestId("user-id");
  await expect(id).toHaveText(/^[A-Za-z0-9_-]{22}$/);
  return (await id.textContent()) ?? "";
}

async function logout(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByTestId("me-out")).toBeVisible();
}

async function changePassword(page: Page, username: string, oldPassword: string, newPassword: string): Promise<void> {
  const form = page.getByRole("form", { name: "Change password" });
  await form.getByLabel("Username").fill(username);
  await form.getByLabel("Current password", { exact: true }).fill(oldPassword);
  await form.getByLabel("New password", { exact: true }).fill(newPassword);
  await form.getByRole("button", { name: "Change password" }).click();
}

test("an OPAQUE user registers, logs in and changes the password; the passwords never leave the browser", async ({ page }) => {
  const a = account("opaque");
  const next = `${a.password} renewed`;
  const traffic = recordTraffic(page);

  await register(page, a, "opaque-v1");
  await login(page, a.username, a.password);
  const userId = await loggedIn(page);

  // Registration and login ran through OPAQUE (the login/start answer picked the flow).
  expect(unsaidPaths(traffic)).toEqual([
    "/opaque/register/start",
    "/opaque/register/finish",
    "/login/start",
    "/opaque/login/start",
    "/opaque/login/finish",
  ]);

  const before = (await page.context().cookies()).find((c) => c.name === "__Host-unsaid_session")?.value;
  await changePassword(page, a.username, a.password, next);
  await expect(page.getByRole("form", { name: "Change password" }).getByTestId("status")).toHaveText(
    "Password changed. Every other session has ended.",
  );
  // The change ran through OPAQUE, and this browser got a new session token (SPEC §9.3 M8).
  expect(unsaidPaths(traffic).slice(-3)).toEqual([
    "/password/change/start",
    "/opaque/password/change/start",
    "/opaque/password/change",
  ]);
  const after = (await page.context().cookies()).find((c) => c.name === "__Host-unsaid_session")?.value;
  expect(after).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(after).not.toBe(before);
  await page.reload();
  expect(await loggedIn(page)).toBe(userId);

  await logout(page);
  // The old password fails like any wrong one; the new one logs in as the same user.
  await login(page, a.username, a.password);
  await expect(page.getByTestId("status")).toHaveText("Wrong username or password.");
  await login(page, a.username, next);
  expect(await loggedIn(page)).toBe(userId);

  // Neither password is in any request URL or body.
  for (const t of traffic) {
    expect(t).not.toContain(a.password);
    expect(t).not.toContain(next);
  }
});

test("a Schnorr user and an OPAQUE user coexist on one server and one page", async ({ page }) => {
  const s = account("schnorr");
  const o = account("opaque");
  const traffic = recordTraffic(page);

  await register(page, s, "schnorr-v1");
  await register(page, o, "opaque-v1");

  await login(page, s.username, s.password);
  const schnorrId = await loggedIn(page);
  await logout(page);
  await login(page, o.username, o.password);
  const opaqueId = await loggedIn(page);
  expect(opaqueId).not.toBe(schnorrId);
  await logout(page);

  // Each account ran its own protocol.
  const paths = unsaidPaths(traffic);
  expect(paths.filter((p) => p === "/register")).toHaveLength(1);
  expect(paths.filter((p) => p === "/opaque/register/finish")).toHaveLength(1);
  expect(paths.filter((p) => p === "/login/finish")).toHaveLength(1);
  expect(paths.filter((p) => p === "/opaque/login/finish")).toHaveLength(1);

  // The Schnorr user's password changes through Schnorr; the OPAQUE user's still logs in.
  const next = `${s.password} renewed`;
  await login(page, s.username, s.password);
  await loggedIn(page);
  await changePassword(page, s.username, s.password, next);
  await expect(page.getByRole("form", { name: "Change password" }).getByTestId("status")).toHaveText(
    "Password changed. Every other session has ended.",
  );
  expect(unsaidPaths(traffic).slice(-2)).toEqual(["/password/change/start", "/password/change"]);
  await logout(page);
  await login(page, s.username, next);
  expect(await loggedIn(page)).toBe(schnorrId);
  await logout(page);
  await login(page, o.username, o.password);
  expect(await loggedIn(page)).toBe(opaqueId);

  // Cross-mode logins fail like wrong passwords.
  await logout(page);
  await login(page, o.username, s.password);
  await expect(page.getByTestId("status")).toHaveText("Wrong username or password.");

  for (const t of traffic) {
    for (const p of [s.password, o.password, next]) expect(t).not.toContain(p);
  }
});
