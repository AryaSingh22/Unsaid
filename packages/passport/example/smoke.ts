// Drives a running example server end to end (S34): `pnpm --filter passport-unsaid example:smoke`
// while `pnpm --filter passport-unsaid example` runs. Exits 1 on the first failure.

import { get, logIn, post, signUp, type Target } from "./node-client.js";

const t: Target = {
  base: process.env["EXAMPLE_BASE"] ?? "http://127.0.0.1:3034",
  origin: process.env["EXAMPLE_ORIGIN"] ?? "http://localhost:5173",
  realm: process.env["EXAMPLE_REALM"] ?? "localhost",
};

const step = (s: string): void => console.log(`ok  ${s}`);
const username = `smoke${Date.now()}`;
const password = "correct horse battery staple";

const anon = await get(t, "/api/me");
if (anon.status !== 401) throw new Error(`/api/me without a session: ${anon.status}`);
step("GET /api/me without a session -> 401");

await signUp(t, username, password);
step("register + verify (dev inbox)");

const cookie = await logIn(t, username, password);
step("login with a Schnorr proof -> session cookie");

const me = await get(t, "/api/me", cookie);
const body = (await me.json()) as { user?: { userId?: unknown } };
if (me.status !== 200 || typeof body.user?.userId !== "string") throw new Error(`/api/me: ${me.status}`);
step("GET /api/me through passport-unsaid -> 200 with req.user");

const out = await post(t, "/api/logout", {}, cookie);
if (out.status !== 204) throw new Error(`/api/logout: ${out.status}`);
const after = await get(t, "/api/me", cookie);
if (after.status !== 401) throw new Error(`/api/me after logout: ${after.status}`);
step("logout -> the old cookie is refused (401)");
