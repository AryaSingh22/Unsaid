// A scripted Unsaid user for the example server (S34): registers, verifies through the dev
// inbox and logs in with a real proof, using the Node build of `unsaid-wasm` (the browser uses
// `@unsaid/client` instead). The tests and `smoke.ts` share it. Example only.

import { randomBytes } from "node:crypto";
import { deriveKeypair, normalizePassword, prove } from "@unsaid/wasm/node";

/** `kdf_v1` (SPEC §6), the router's default. */
const KDF = { alg: "argon2id", m_kib: 19456, t: 2, p: 1 };

/** Where the example runs. */
export interface Target {
  /** e.g. `http://127.0.0.1:3034` */
  base: string;
  /** The `Origin` the server expects. */
  origin: string;
  realm: string;
}

/** A JSON POST as the page would send it (SPEC §10.5: exact Content-Type, the page's Origin). */
export async function post(t: Target, path: string, body: unknown, cookie?: string): Promise<Response> {
  const headers: Record<string, string> = { "Content-Type": "application/json", Origin: t.origin };
  if (cookie !== undefined) headers["Cookie"] = cookie;
  return fetch(`${t.base}${path}`, { method: "POST", headers, body: JSON.stringify(body) });
}

/** GET with an optional cookie. */
export async function get(t: Target, path: string, cookie?: string): Promise<Response> {
  return fetch(`${t.base}${path}`, cookie === undefined ? {} : { headers: { Cookie: cookie } });
}

/** The `name=value` of the session cookie a response sets, or `undefined`. */
export function sessionCookieOf(res: Response): string | undefined {
  for (const c of res.headers.getSetCookie()) {
    const pair = c.split(";")[0] ?? "";
    if (pair.startsWith("__Host-unsaid_session=") && pair.length > "__Host-unsaid_session=".length) return pair;
  }
  return undefined;
}

async function expectStatus(res: Response, status: number, step: string): Promise<void> {
  if (res.status !== status) throw new Error(`${step}: expected ${status}, got ${res.status}`);
}

/** Registers `username` and activates it with the link from the dev inbox. */
export async function signUp(t: Target, username: string, password: string): Promise<void> {
  const salt = randomBytes(16).toString("base64url");
  const pw = normalizePassword(password);
  let publicKey: string;
  try {
    const k = deriveKeypair(pw, t.realm, username, salt, JSON.stringify(KDF));
    publicKey = k.publicKey;
    k.free();
  } finally {
    pw.free();
  }
  const email = `${username}@example.com`;
  await expectStatus(await post(t, "/unsaid/register", { username, email, salt, kdf: KDF, public_key: publicKey }), 202, "register");

  const inbox = (await (await get(t, "/dev/inbox")).json()) as { kind: string; username?: string; link?: string }[];
  const mail = inbox.find((m) => m.kind === "verify_email" && m.username === username);
  const token = mail?.link?.split("#t=")[1];
  if (token === undefined) throw new Error("signUp: no verification mail in the dev inbox");
  await expectStatus(await post(t, "/unsaid/verify", { token }), 200, "verify");
}

/** Logs in with a proof; resolves the session cookie (`name=value`). */
export async function logIn(t: Target, username: string, password: string): Promise<string> {
  const startRes = await post(t, "/unsaid/login/start", { username });
  await expectStatus(startRes, 200, "login/start");
  const start = (await startRes.json()) as { challenge_id: string; nonce: string; salt: string; kdf: unknown; mode: string };
  if (start.mode !== "schnorr-v1") throw new Error("logIn: unexpected mode");

  const pw = normalizePassword(password);
  let body: Record<string, string>;
  try {
    const k = deriveKeypair(pw, t.realm, username, start.salt, JSON.stringify(start.kdf));
    try {
      const p = prove(k, "login", undefined, t.realm, username, "schnorr-v1", undefined, start.challenge_id, start.nonce);
      body = { challenge_id: start.challenge_id, username, commitment: p.commitment, response: p.response };
      p.free();
    } finally {
      k.free();
    }
  } finally {
    pw.free();
  }
  const finish = await post(t, "/unsaid/login/finish", body);
  await expectStatus(finish, 200, "login/finish");
  const cookie = sessionCookieOf(finish);
  if (cookie === undefined) throw new Error("logIn: no session cookie");
  return cookie;
}
