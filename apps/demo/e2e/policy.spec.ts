// The demo's password policy (SPEC §12.1–12.3): NIST-style guidance for short and breached
// passwords, autocomplete attributes, paste allowed, and the opt-in Have I Been Pwned check
// against a mocked range API (no request leaves for the real one) (S31, D-084); and the ZK policy
// proof end to end (S33c): a Schnorr registration on the register page carries a real proof made
// from the demo's own `policy.json`, `tree.bin` and `policy.crs`, nothing goes to a third party
// (Aztec's CRS hosts included), a blocklisted password is refused in the browser, and the server
// refuses a registration without the proof.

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
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");
});

/** Aztec's CRS hosts, which bb.js would download the CRS from without the pinned file (D-086). */
const CRS_HOSTS = /^https?:\/\/crs\.aztec(-cdn\.foundation|-labs\.com)\//;

/**
 * Records every request of the browser context (the page's and its Web Worker's) and aborts any
 * that leaves the demo's origin, so a third-party request fails the test instead of reaching out.
 */
async function sameOriginOnly(page: Page): Promise<{ all: string[]; foreign: string[]; crs: string[] }> {
  const seen = { all: [] as string[], foreign: [] as string[], crs: [] as string[] };
  const origin = new URL(test.info().project.use.baseURL ?? "").origin;
  await page.context().route(
    (url) => url.origin !== origin,
    async (route) => {
      const url = route.request().url();
      seen.foreign.push(url);
      if (CRS_HOSTS.test(url)) seen.crs.push(url);
      await route.abort();
    },
  );
  page.context().on("request", (req) => seen.all.push(req.url()));
  return seen;
}

/** The JSON body of every `POST /unsaid/register` the page sends. */
function registerBodies(page: Page): Record<string, unknown>[] {
  const bodies: Record<string, unknown>[] = [];
  page.on("request", (req) => {
    if (req.method() === "POST" && new URL(req.url()).pathname === "/unsaid/register") {
      bodies.push(req.postDataJSON() as Record<string, unknown>);
    }
  });
  return bodies;
}

test("a compliant password registers with a real policy proof, made from same-origin files only", async ({ page }) => {
  const seen = await sameOriginOnly(page);
  const bodies = registerBodies(page);
  const a = account();
  await fillRegister(page, a);
  await expect(page.getByTestId("policy-note")).toContainText("zero-knowledge proof");
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");

  // One registration, with the proof (UltraHonk with ZK: 14,656 bytes, strict base64url).
  expect(bodies).toHaveLength(1);
  const proof = bodies[0]?.["policy_proof"];
  expect(typeof proof).toBe("string");
  expect(proof).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(Buffer.from(proof as string, "base64url")).toHaveLength(14_656);
  expect(bodies[0]).not.toHaveProperty("password");
  // The prover's three files came from the demo, and nothing left its origin: no Aztec CRS host.
  const paths = seen.all.map((u) => new URL(u).pathname);
  for (const file of ["/policy/policy.json", "/policy/tree.bin", "/policy/policy.crs"]) expect(paths).toContain(file);
  expect(seen.crs).toEqual([]);
  expect(seen.foreign).toEqual([]);

  // The registered key works.
  await page.goto("/login");
  await page.getByLabel("Username").fill(a.username);
  await page.getByLabel("Password").fill(a.password);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page).toHaveURL(/\/me$/);
});

test("a blocklisted password of 15+ characters is refused in the browser; nothing is posted", async ({ page }) => {
  const seen = await sameOriginOnly(page);
  const paths = unsaidPaths(page);
  // A keyboard walk from the SecLists top-100k list (16 characters, so the length check passes).
  await fillRegister(page, { ...account(), password: "1qaz2wsx3edc4rfv" });
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("This password is on a list of common passwords");
  expect(paths).toEqual([]);
  expect(seen.foreign).toEqual([]);
});

test("the server refuses a Schnorr registration whose proof was stripped", async ({ page }) => {
  await sameOriginOnly(page);
  const statuses: number[] = [];
  await page.route("**/unsaid/register", async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    expect(body).toHaveProperty("policy_proof");
    delete body["policy_proof"];
    const res = await route.fetch({ postData: JSON.stringify(body) });
    statuses.push(res.status());
    await route.fulfill({ response: res });
  });
  const a = account();
  await fillRegister(page, a);
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("The server refused the request.");
  expect(statuses).toEqual([400]);
});
