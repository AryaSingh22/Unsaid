// Runs both example apps and drives the React page in headless Chromium (S34):
// `pnpm --filter @unsaid/react example:smoke` (builds first; `node example/smoke.mjs --dev` uses
// the dev server instead). Starts the passport-unsaid example
// server (:3034) and `vite preview` (:5173), then register → dev inbox → verify → log in →
// `/api/me` → log out, and checks that no request carries the password. Exits 1 on failure.

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const passportDir = fileURLToPath(new URL("../../passport/", import.meta.url));
const reactDir = fileURLToPath(new URL("../", import.meta.url));
const PAGE = "http://localhost:5173";
/** `--dev`: the Vite dev server instead of `vite preview` of the build. */
const DEV = process.argv.includes("--dev");
const USER = `smoke${Date.now()}`;
const PASSWORD = "correct horse battery staple";

/** Starts a node process and resolves once its output contains `ready`. */
function start(name, args, cwd, ready) {
  const child = spawn(process.execPath, args, { cwd, env: { ...process.env, NO_COLOR: "1" } });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${name}: not ready after 120 s`)), 120_000);
    const onData = (d) => {
      if (String(d).includes(ready)) {
        clearTimeout(timer);
        resolve(child);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", (d) => process.stderr.write(`[${name}] ${d}`));
    child.on("exit", (code) => reject(new Error(`${name} exited (${code})`)));
  });
}

const children = [];
let browser;
let failed = false;
try {
  children.push(await start("server", ["--import", "tsx", "example/server.ts"], passportDir, "passport-unsaid example on"));
  children.push(
    await start("vite", [fileURLToPath(new URL("node_modules/vite/bin/vite.js", new URL("../", import.meta.url))), ...(DEV ? ["example"] : ["preview", "example"]), "--strictPort"], reactDir, "5173"),
  );

  browser = await chromium.launch();
  const page = await browser.newPage();
  const leaked = [];
  page.on("request", (r) => {
    if ((r.postData() ?? "").includes(PASSWORD) || r.url().includes(encodeURIComponent(PASSWORD))) leaked.push(r.url());
  });
  const step = (s) => console.log(`ok  ${s}`);

  await page.goto(PAGE);
  const register = page.getByRole("form", { name: "Register" });
  await register.getByPlaceholder("username").fill(USER);
  await register.getByPlaceholder("email").fill(`${USER}@example.com`);
  await register.getByPlaceholder("password").fill(PASSWORD);
  await register.getByRole("button", { name: "Register" }).click();
  await page.getByText("Check your email").waitFor({ timeout: 30_000 });
  step("register through useUnsaid().register");

  await page.getByRole("button", { name: "Refresh" }).click();
  await page.getByRole("link", { name: "open link" }).first().click();
  await page.getByText("Email verified").waitFor();
  step("verify link from the dev inbox");

  await page.getByRole("link", { name: "Log in" }).click();
  const login = page.getByRole("form", { name: "Log in" });
  await login.getByPlaceholder("username").fill(USER);
  await login.getByPlaceholder("password").fill(PASSWORD);
  await login.getByRole("button", { name: "Log in" }).click();
  const userId = await page.getByTestId("user-id").textContent({ timeout: 30_000 });
  if (!/^[A-Za-z0-9_-]+$/.test(userId ?? "")) throw new Error("no user id on the account page");
  step("log in through useUnsaid().login; GET /api/me admitted by passport-unsaid");

  await page.getByRole("button", { name: "Log out" }).click();
  await page.getByRole("form", { name: "Log in" }).waitFor();
  await page.reload();
  await page.getByRole("form", { name: "Log in" }).waitFor();
  step("log out; reload shows the login form (session revoked)");

  if (leaked.length > 0) throw new Error(`the password was sent: ${leaked.join(", ")}`);
  step("no request carried the password");
} catch (e) {
  failed = true;
  console.error(`FAIL ${e instanceof Error ? e.message : String(e)}`);
} finally {
  await browser?.close();
  for (const c of children) c.kill();
}
process.exit(failed ? 1 : 0);
