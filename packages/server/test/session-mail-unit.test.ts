// Unit tests for the small pure helpers behind sessions and account mail. The router tests
// exercise them end to end; these pin the edge cases directly.

import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  MAIL_QUEUE_LIMIT,
  checkMailUrl,
  mailQueue,
  newVerificationToken,
  resetFragment,
  type UnsaidMail,
} from "../src/mail.js";
import {
  SESSION_COOKIE,
  clearedSessionCookie,
  newSessionToken,
  readSessionCookie,
  sessionCookie,
  sessionTokenHash,
} from "../src/session.js";

const mail = (to: string): UnsaidMail => ({ kind: "account_exists", to });

describe("session tokens", () => {
  it("a new token is 43 base64url chars and hashes to the stored value", () => {
    const { value, hash } = newSessionToken();
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sessionTokenHash(value)).toBe(hash);
    expect(hash).toBe(createHash("sha256").update(Buffer.from(value, "base64url")).digest("base64url"));
  });

  it("two tokens differ", () => {
    expect(newSessionToken().value).not.toBe(newSessionToken().value);
  });

  it("refuses values of the wrong length or alphabet", () => {
    const { value } = newSessionToken();
    expect(sessionTokenHash("")).toBeNull();
    expect(sessionTokenHash(value.slice(1))).toBeNull();
    expect(sessionTokenHash(value + "A")).toBeNull();
    expect(sessionTokenHash(value.slice(0, 42) + "+")).toBeNull();
    expect(sessionTokenHash(value.slice(0, 42) + "=")).toBeNull();
  });

  it("refuses a non-canonical encoding (non-zero trailing bits)", () => {
    // 32 bytes need 256 bits; 43 chars carry 258, so the last char's two low bits must be zero.
    const { value } = newSessionToken();
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = alphabet.indexOf(value.charAt(42));
    const sibling = alphabet.charAt((last & ~3) | ((last & 3) === 0 ? 1 : 0));
    const twin = value.slice(0, 42) + sibling;
    expect(Buffer.from(twin, "base64url").equals(Buffer.from(value, "base64url"))).toBe(true);
    expect(sessionTokenHash(twin)).toBeNull();
  });
});

describe("readSessionCookie", () => {
  it("reads the session cookie among others", () => {
    expect(readSessionCookie(`a=1; ${SESSION_COOKIE}=tok; b=2`)).toBe("tok");
    expect(readSessionCookie(`${SESSION_COOKIE}= tok `)).toBe("tok");
  });

  it("returns null when absent, and for a header with no cookie pairs", () => {
    expect(readSessionCookie(undefined)).toBeNull();
    expect(readSessionCookie("")).toBeNull();
    expect(readSessionCookie("a=1; b=2")).toBeNull();
    expect(readSessionCookie("garbage")).toBeNull();
  });

  it("refuses a cookie that appears twice, even with the same value", () => {
    expect(readSessionCookie(`${SESSION_COOKIE}=a; ${SESSION_COOKIE}=b`)).toBeNull();
    expect(readSessionCookie(`${SESSION_COOKIE}=a; ${SESSION_COOKIE}=a`)).toBeNull();
  });

  it("does not match a cookie whose name only contains the session name", () => {
    expect(readSessionCookie(`x${SESSION_COOKIE}=a`)).toBeNull();
    expect(readSessionCookie(`${SESSION_COOKIE}x=a`)).toBeNull();
  });
});

describe("session cookie headers", () => {
  it("sets the hardening attributes", () => {
    const set = sessionCookie("tok", 3600);
    expect(set).toBe(`${SESSION_COOKIE}=tok; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax`);
    expect(SESSION_COOKIE.startsWith("__Host-")).toBe(true);
  });

  it("clears with Max-Age=0 and the same attributes", () => {
    expect(clearedSessionCookie()).toBe(`${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`);
  });
});

describe("verification tokens", () => {
  it("hash the raw bytes, not the base64 text", () => {
    const { value, hash } = newVerificationToken();
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(hash).toBe(createHash("sha256").update(Buffer.from(value, "base64url")).digest("base64url"));
  });
});

describe("checkMailUrl", () => {
  const origins = new Set(["https://example.com"]);

  it("accepts an http(s) URL on an allowed origin", () => {
    expect(checkMailUrl("https://example.com/verify", "verifyUrl", origins)).toBe("https://example.com/verify");
  });

  const refused: Array<[string, RegExp]> = [
    ["not a url", /not an absolute URL/],
    ["/verify", /not an absolute URL/],
    ["javascript:alert(1)", /must be http\(s\)/],
    ["https://example.com/verify#x", /must not have a fragment/],
    ["https://example.com/verify#", /must not have a fragment/],
    ["https://evil.example/verify", /allowedOrigins/],
    ["https://example.com:8443/verify", /allowedOrigins/],
    ["http://example.com/verify", /allowedOrigins/],
  ];

  it.each(refused)("refuses %s", (url, message) => {
    expect(() => checkMailUrl(url, "resetUrl", origins)).toThrow(message);
  });

  it("names the option in the error", () => {
    expect(() => checkMailUrl("nope", "resetUrl", origins)).toThrow(/mail\.resetUrl/);
  });
});

describe("resetFragment", () => {
  it("URL-encodes the username", () => {
    expect(resetFragment("tok", "a b&c=d")).toBe("t=tok&u=a%20b%26c%3Dd");
  });
});

describe("mailQueue", () => {
  it("sends in order, after the current tick", async () => {
    const sent: string[] = [];
    const q = mailQueue(async (m) => void sent.push(m.to), () => {});
    q.push(mail("a"));
    q.push(mail("b"));
    expect(sent).toEqual([]);
    await q.idle();
    expect(sent).toEqual(["a", "b"]);
  });

  it("logs a data-free reason and keeps going when a send fails", async () => {
    const sent: string[] = [];
    const errors: string[] = [];
    const q = mailQueue(async (m) => {
      if (m.to === "bad@example.com") throw new Error("SMTP refused bad@example.com");
      sent.push(m.to);
    }, (reason) => errors.push(reason));
    q.push(mail("bad@example.com"));
    q.push(mail("good@example.com"));
    await q.idle();
    expect(sent).toEqual(["good@example.com"]);
    expect(errors).toEqual(["mail send failed"]);
  });

  it("drains again after going idle", async () => {
    const sent: string[] = [];
    const q = mailQueue(async (m) => void sent.push(m.to), () => {});
    q.push(mail("a"));
    await q.idle();
    q.push(mail("b"));
    await q.idle();
    expect(sent).toEqual(["a", "b"]);
  });

  it("drops mail past the limit instead of growing without bound", async () => {
    const errors: string[] = [];
    let sent = 0;
    const q = mailQueue(async () => void sent++, (reason) => errors.push(reason));
    for (let i = 0; i < MAIL_QUEUE_LIMIT + 3; i++) q.push(mail(`u${i}`));
    expect(errors).toEqual(["mail queue full", "mail queue full", "mail queue full"]);
    await q.idle();
    expect(sent).toBe(MAIL_QUEUE_LIMIT);
  });

  it("idle resolves at once when nothing was queued", async () => {
    const q = mailQueue(async () => {}, () => {});
    await expect(q.idle()).resolves.toBeUndefined();
  });
});
