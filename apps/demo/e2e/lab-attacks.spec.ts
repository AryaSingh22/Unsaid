import { expect, test, type Locator, type Page } from "@playwright/test";

/**
 * The attack lab's replay and breach panels (SPEC §14 panels 2–3, S23):
 * - a captured Unsaid login body, sent again, gets the uniform 401; a captured legacy body logs in;
 * - after a database dump, the wordlist cracks the weak victims' bcrypt and Schnorr records, not
 *   the strong one, and no OPAQUE record can be attacked; the explanations follow SPEC §2.2;
 * - the dump endpoint keeps to the lab's own records and refuses foreign origins.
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

async function registerAndLogIn(page: Page, side: "Legacy login" | "Unsaid login", a: { username: string; password: string }): Promise<void> {
  const form = page.getByRole("form", { name: side });
  await submit(form, "Register", a);
  await expect(form.getByTestId("status")).toContainText(side === "Legacy login" ? "Registered." : "Registration request accepted");
  await submit(form, "Log in", a);
  await expect(form.getByTestId("status")).toContainText("Logged in.");
}

test("a replayed Unsaid login gets the uniform 401; a replayed legacy login logs in", async ({ page, request }) => {
  const a = account();
  await page.goto("/lab");
  await registerAndLogIn(page, "Legacy login", a);
  await registerAndLogIn(page, "Unsaid login", a);

  const panel = page.getByRole("region", { name: "Replay" });
  const legacy = panel.getByTestId("replay-legacy");
  const unsaid = panel.getByTestId("replay-unsaid");

  // What is replayed is the captured body itself.
  const captured = JSON.parse(await unsaid.getByTestId("replay-captured").innerText()) as Record<string, unknown>;
  expect(Object.keys(captured).sort()).toEqual(["challenge_id", "commitment", "response", "username"]);

  await legacy.getByRole("button", { name: "Replay Legacy login" }).click();
  await expect(legacy.getByTestId("replay-result")).toHaveAttribute("data-status", "200");
  await expect(legacy.getByTestId("replay-verdict")).toContainText("The captured body is the password itself");

  await unsaid.getByRole("button", { name: "Replay Unsaid login" }).click();
  await expect(unsaid.getByTestId("replay-result")).toHaveAttribute("data-status", "401");
  await expect(unsaid.getByTestId("replay-verdict")).toContainText("Replay of a captured login: ✅ single-use challenge");
  await expect(unsaid.getByTestId("replay-verdict")).toContainText("every captured login is a guessing oracle, as good as a DB record");

  // The replay's answer is the one every auth failure gets (SPEC §10.1): compare with an unknown user.
  const origin = new URL(page.url()).origin;
  const start = await request.post("/unsaid-lab/login/start", { headers: { Origin: origin }, data: { username: `${a.username}-nobody` } });
  expect(start.status()).toBe(200);
  const startBody = (await start.json()) as { challenge_id: string };
  const failed = await request.post("/unsaid-lab/login/finish", {
    headers: { Origin: origin },
    data: { ...captured, username: `${a.username}-nobody`, challenge_id: startBody.challenge_id },
  });
  expect(failed.status()).toBe(401);
  await expect(unsaid.getByTestId("replay-result")).toContainText(await failed.text());

  // The replay went through the inspector too, with its 401.
  const finishes = page.getByTestId("inspector-unsaid").locator('[data-testid="wire-entry"][data-path="/unsaid-lab/login/finish"]');
  await expect(finishes).toHaveCount(2);
  await expect(finishes.nth(1)).toContainText("→ 401");
});

test("the dictionary attack cracks weak bcrypt and Schnorr records; OPAQUE records cannot be attacked", async ({ page }, testInfo) => {
  test.setTimeout(240_000);
  await page.goto("/lab");
  const panel = page.getByRole("region", { name: "Breach and dictionary attack" });

  await panel.getByRole("button", { name: "Add victim accounts" }).click();
  const victims = panel.getByTestId("breach-victims").getByTestId("status");
  await expect(victims).toHaveClass("ok", { timeout: 60_000 });
  const tag = /victim-([0-9a-f]{6})-\*/.exec(await victims.innerText())?.[1];
  expect(tag).toBeDefined();

  await panel.getByRole("button", { name: "Dump DB" }).click();
  await expect(panel.getByTestId("breach-dump").getByTestId("status")).toContainText("Dumped");

  await page.setViewportSize({ width: 320, height: 740 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
  await page.setViewportSize({ width: 1280, height: 720 });

  // The dump is what the database holds for these records, and nothing else.
  const dump = JSON.parse(await panel.getByTestId("breach-dump-json").textContent() ?? "{}") as {
    legacy: { username: string; hash: string }[];
    unsaid: Record<string, unknown>[];
  };
  for (const n of [1, 2, 3]) {
    expect(dump.legacy.find((r) => r.username === `victim-${tag}-bcrypt-${n}`)?.hash).toMatch(/^\$2[aby]\$10\$/);
    expect(Object.keys(dump.unsaid.find((r) => r["username"] === `victim-${tag}-schnorr-${n}`) ?? {}).sort()).toEqual([
      "kdf",
      "mode",
      "public_key",
      "salt",
      "username",
    ]);
    expect(Object.keys(dump.unsaid.find((r) => r["username"] === `victim-${tag}-opaque-${n}`) ?? {}).sort()).toEqual([
      "mode",
      "opaque_record",
      "username",
    ]);
  }
  const dumpText = JSON.stringify(dump);
  for (const absent of ["email", "user_id", "token", "status", "server", "setup"]) expect(dumpText).not.toContain(`"${absent}`);

  await panel.getByRole("button", { name: "Run dictionary attack" }).click();
  await expect(panel.getByTestId("breach-conclusion")).toHaveText(
    "Weak passwords fall for bcrypt and Schnorr at similar rates; OPAQUE records cannot be attacked without ServerSetup.",
    { timeout: 200_000 },
  );

  const row = (system: string, n: number): Locator =>
    panel.locator(`[data-testid="breach-row"][data-username="victim-${tag}-${system}-${n}"]`);
  for (const system of ["bcrypt", "schnorr"]) {
    await expect(row(system, 1)).toHaveAttribute("data-outcome", "cracked");
    await expect(row(system, 1)).toContainText('cracked: "sunshine"');
    await expect(row(system, 2)).toHaveAttribute("data-outcome", "cracked");
    await expect(row(system, 2)).toContainText('cracked: "trustno1"');
    await expect(row(system, 3)).toHaveAttribute("data-outcome", "not_found");
  }
  for (const n of [1, 2, 3]) {
    await expect(row("opaque", n)).toHaveAttribute("data-outcome", "not_attackable");
    await expect(row("opaque", n)).toContainText("cannot test a guess (no ServerSetup)");
  }
  // Every OPAQUE record in the dump, not only the victims', is out of reach.
  for (const outcome of await panel.locator('[data-testid="breach-row"][data-system="opaque-v1"]').evaluateAll((els) => els.map((e) => e.getAttribute("data-outcome")))) {
    expect(outcome).toBe("not_attackable");
  }
  await expect(panel.locator('[data-testid="breach-explanation"][data-system="opaque-v1"] [data-testid="breach-cracked"]')).toHaveText(/^0 of \d+ cracked$/);

  // The explanations say what SPEC §2.2 says.
  const explain = (system: string): Locator => panel.locator(`[data-testid="breach-explanation"][data-system="${system}"]`);
  await expect(explain("bcrypt")).toContainText("it receives the password itself at every login");
  await expect(explain("schnorr-v1")).toContainText("DB breach only: offline guessing possible (like a strong hash)");
  await expect(explain("schnorr-v1")).toContainText(
    "Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash. Use Mode 3 for breach resistance.",
  );
  await expect(explain("opaque-v1")).toContainText("DB breach only: offline guessing impossible without ServerSetup");
  await expect(explain("opaque-v1")).toContainText("If the database and the server secrets are both stolen, offline guessing is possible again (no precomputation)");

  const shot = await panel.screenshot();
  await testInfo.attach("breach-panel", { body: shot, contentType: "image/png" });
  await panel.screenshot({ path: testInfo.outputPath("breach.png") });
});

test("the dump holds only lab accounts and refuses a foreign Origin or a GET", async ({ page, request }) => {
  // An account made on the ordinary register page, with its own address. That page enforces the
  // password policy (SPEC §12.1, S31): the lab's weak victim password is refused there, so the
  // account gets a compliant one (even an address shaped like a lab address stays private).
  const id = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
  await page.goto("/register");
  await page.getByLabel("Username").fill(`e2e-${id}`);
  await page.getByLabel("Email").fill("lab-001122334455@example.com");
  await page.getByLabel("Password").fill("sunshine");
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Use at least 15 characters");
  await page.getByLabel("Username").fill(`e2e-${id}`);
  await page.getByLabel("Email").fill("lab-001122334455@example.com");
  await page.getByLabel("Password").fill(`sunshine on ${id} all day`);
  await page.getByRole("button", { name: "Register" }).click();
  await expect(page.getByTestId("status")).toContainText("Registration request accepted");

  const origin = new URL(page.url()).origin;
  const dump = await request.post("/lab/breach/dump", { headers: { Origin: origin } });
  expect(dump.status()).toBe(200);
  expect(dump.headers()["cache-control"]).toBe("no-store");
  expect(await dump.text()).not.toContain(`e2e-${id}`);

  expect((await request.post("/lab/breach/dump", { headers: { Origin: "https://evil.example" } })).status()).toBe(403);
  expect((await request.post("/lab/breach/dump")).status()).toBe(403);
  expect((await request.get("/lab/breach/dump", { headers: { Origin: origin } })).status()).toBe(405);
});
