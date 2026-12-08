import { createHmac } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { coarseIp } from "../src/index.js";
import { ipRateKey } from "../src/log.js";
import {
  PASSWORD,
  SALT,
  SECRET,
  SECRET_BYTES,
  WRONG,
  finishBody,
  harness,
  key,
  sessionCookieOf,
  startMongo,
  stopMongo,
} from "./harness.js";

beforeAll(startMongo);
afterAll(stopMongo);

const ref = (username: string) =>
  createHmac("sha256", SECRET_BYTES).update(`unsaid/log-user/${username}`).digest("base64url");

describe("log events (SPEC §10.6)", () => {
  it("carry only the allowed fields, user_ref before auth, user_id after, and no secrets", async () => {
    const h = await harness({ rateLimit: { ip: { capacity: 5, periodSecs: 60 } } });
    await h.register("alice");
    const verificationToken = await h.tokenFor("alice");
    await h.activate("alice");
    const secrets: string[] = [PASSWORD, WRONG, SECRET, verificationToken];
    const wrong = await h.login("alice", WRONG);
    expect(wrong.status).toBe(401);
    const s = await h.start("mallory");
    const unknownBody = finishBody(key(PASSWORD, "mallory", s.salt), "mallory", s);
    secrets.push(unknownBody["response"] ?? "");
    await h.post("/login/finish", unknownBody);
    const s2 = await h.start("alice");
    const okBody = finishBody(key(PASSWORD, "alice", SALT), "alice", s2);
    secrets.push(okBody["response"] ?? "");
    const ok = await h.post("/login/finish", okBody);
    const cookie = sessionCookieOf(ok) ?? "";
    secrets.push(cookie.split("=")[1] ?? "");
    await h.post("/login/finish", okBody); // replay
    for (let i = 0; i < 4; i++) await h.post("/login/start", { username: "alice" });

    const all = JSON.stringify(h.logs);
    for (const s of secrets) {
      expect(s.length).toBeGreaterThan(10);
      expect(all).not.toContain(s);
    }
    const allowed = new Set(["event", "result", "at", "ip", "user_ref", "user_id", "reason"]);
    for (const e of h.logs) {
      for (const k of Object.keys(e)) expect(allowed.has(k), k).toBe(true);
      expect(e.ip).toBe("203.0.113.0/24");
      expect(e.at).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
      expect(e.user_ref !== undefined && e.user_id !== undefined).toBe(false);
      if (e.user_id !== undefined) expect(e).toMatchObject({ event: "login_finish", result: "ok" });
    }
    const userId = String((await h.db.collection("unsaid_users").findOne({ username: "alice" }))?.["user_id"]);
    const summary = h.logs.map((e) => [e.event, e.result, e.user_ref ?? e.user_id]);
    expect(summary).toEqual([
      ["register", "check_email", ref("alice")],
      ["verify", "ok", undefined],
      ["login_start", "ok", ref("alice")],
      ["login_finish", "invalid_credentials", ref("alice")],
      ["login_start", "ok", ref("mallory")],
      ["login_finish", "invalid_credentials", ref("mallory")],
      ["login_start", "ok", ref("alice")],
      ["login_finish", "ok", userId],
      ["login_finish", "invalid_credentials", ref("alice")],
      ["login_start", "ok", ref("alice")],
      ["login_start", "ok", ref("alice")],
      ["login_start", "rate_limited", undefined],
      ["login_start", "rate_limited", undefined],
    ]);
    // A known and an unknown name fail with the same reason: the log does not reveal existence.
    const reasons = h.logs.filter((e) => e.result === "invalid_credentials").map((e) => e.reason);
    expect(reasons[0]).toBe(reasons[1]);
  });

  it("coarsens addresses to /24 and /48; rate-limit keys are the IPv4 address or IPv6 /64", () => {
    expect(coarseIp("192.0.2.77")).toBe("192.0.2.0/24");
    expect(coarseIp("::ffff:192.0.2.77")).toBe("192.0.2.0/24");
    expect(coarseIp("2001:db8:abcd:12:1::5")).toBe("2001:db8:abcd::/48");
    expect(coarseIp("::1")).toBe("0:0:0::/48");
    expect(coarseIp(undefined)).toBe("unknown");
    expect(coarseIp("not an ip")).toBe("unknown");
    expect(ipRateKey("::ffff:192.0.2.77")).toBe("192.0.2.77");
    expect(ipRateKey("2001:db8:abcd:12:1::5")).toBe("2001:db8:abcd:12::/64");
    expect(ipRateKey("2001:db8:abcd:12::ffff")).toBe(ipRateKey("2001:db8:abcd:12:1::5"));
  });
});

describe("CI log-field check (tools/check-log-fields.mjs)", () => {
  it("passes on the repository and fails on planted violations", async () => {
    // @ts-expect-error -- untyped .mjs tool
    const { scan } = (await import("../../../tools/check-log-fields.mjs")) as {
      scan: (roots: string[]) => { rule: string }[];
    };
    const repo = join(import.meta.dirname, "..", "..", "..");
    expect(scan(["crates", "packages", "apps", "tools", "extension"].map((d) => join(repo, d)))).toEqual([]);

    const dir = mkdtempSync(join(tmpdir(), "log-check-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(
      join(dir, "src", "bad.ts"),
      [
        'console.log("pw", password);',
        "log({ event: 'x', token });",
        "emit(c, 'ok', {\n  serverSecret,\n});",
        "log({ event: 'fine', user_ref });",
        "console.info(tok); // log-check: allow (fixture)",
        "process.stdout.write(`${JSON.stringify({ token })}\\n`);",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "src", "bad.rs"),
      'fn f() {\n    println!("{x}");\n    eprintln!("{:?}", s);\n    tracing::info!(pw_bytes = ?p);\n    println!("{}", user);\n    writeln!(out, "{:?}", secret_key);\n    panic!("bad {r}");\n}\n',
    );
    expect(scan([dir]).map((f) => f.rule).sort()).toEqual([
      "bare x/r/s (argument)",
      "bare x/r/s (format arg)",
      "bare x/r/s (format arg)", // panic!
      "password",
      "pw_bytes",
      "secret key", // writeln!
      "server_secret",
      "token",
      "token", // process.stdout.write
    ]);
  });
});
