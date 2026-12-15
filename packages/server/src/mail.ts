// Account mail (SPEC §9.1, §9.4, §10.3, D-050, D-052): what the router asks the app to send, and
// the queue that sends it after the response.
//
// Every `register` queues exactly one mail, always to the address in the request: the
// verification link (`verify_email`), "someone tried to register with your address"
// (`account_exists`) or "that username is not available" (`username_taken`). A
// `password/reset/request` queues a reset link (`reset_password`) only when the address belongs
// to an account and its hourly cap is not reached. A `login/finish` whose proof was correct for a
// `locked` account queues an unlock link (`unlock_account`, a reset link under the same cap,
// D-093). Which mail (if any) never changes the
// response, its headers, its timing or the log line. The app renders and delivers it (SMTP, an
// API, Mailpit in development); the router never talks to a mail server.

import { createHash, randomBytes } from "node:crypto";

/** A mail the router asks the app to send (D-050). `to` is always the registrant's address. */
export type UnsaidMail =
  | {
      kind: "verify_email";
      /** Normalized address. */
      to: string;
      /** The normalized username being registered, so the owner can tell whose sign-up it is. */
      username: string;
      /**
       * `verifyUrl#t=<token>`: the token rides in the fragment, so it never reaches server
       * logs or `Referer` (SPEC §9.1). Your page posts it to `POST /verify {token}`. Treat the
       * link as a secret: do not log it.
       */
      link: string;
      /** RFC 3339: the link dies 24 h after registration. */
      expiresAt: string;
    }
  | { kind: "account_exists"; to: string }
  | { kind: "username_taken"; to: string; username: string }
  | {
      kind: "reset_password";
      /** The account's normalized address. */
      to: string;
      /** The account's normalized username (also in the link: the client needs it). */
      username: string;
      /**
       * `resetUrl#t=<token>&u=<username>` (D-052): the token and the URL-encoded normalized
       * username ride in the fragment, so neither reaches server logs or `Referer`. Your page
       * reads them with `parseResetLink` from `@unsaid/client` and calls `completeReset`. Treat
       * the link as a secret: do not log it.
       */
      link: string;
      /** RFC 3339: the link dies 15 min after the request. */
      expiresAt: string;
    }
  | {
      /**
       * Someone signed in with the right password, but the account is `locked` (SPEC §10.2,
       * §10.4, D-093): the sign-in still failed, and this is the way back in. The link is an
       * ordinary reset link (same fields and rules as `reset_password`, same 3-per-hour cap per
       * address). Schnorr accounts only (D-090).
       */
      kind: "unlock_account";
      /** The account's normalized address. */
      to: string;
      /** The account's normalized username (also in the link: the client needs it). */
      username: string;
      /** `resetUrl#t=<token>&u=<username>`, as for `reset_password`. Do not log it. */
      link: string;
      /** RFC 3339: the link dies 15 min after the sign-in. */
      expiresAt: string;
    };

/** The `mail` option of `unsaidRouter` (SPEC §15.2). */
export interface UnsaidMailer {
  /**
   * The page that receives verification links, e.g. `https://example.com/verify`: an absolute
   * http(s) URL without a fragment, on one of the router's `allowedOrigins` (its page posts to
   * `/verify`). The router appends `#t=<token>`.
   */
  verifyUrl: string;
  /**
   * The page that receives password-reset links, e.g. `https://example.com/reset`, with the same
   * rules as `verifyUrl` (its page posts to `/password/reset/complete`). The router appends
   * `#t=<token>&u=<username>`.
   */
  resetUrl: string;
  /**
   * Delivers one mail. Called from a queue after the response is sent, one mail at a time,
   * never inside a request (SPEC §10.3). A rejection is logged without data and the mail is
   * dropped; the registrant can register again (or request another reset) to get a new link.
   */
  send(mail: UnsaidMail, signal: AbortSignal): Promise<void>;
  /** Per-message deadline, in milliseconds. Defaults to 15 seconds. */
  timeoutMs?: number;
}

/** Mails waiting beyond this are dropped (and logged): the queue must not grow without bound. */
export const MAIL_QUEUE_LIMIT = 10_000;

/** A FIFO mail queue drained after the current request (D-050). */
export interface MailQueue {
  /** Queues `mail`; returns at once. */
  push(mail: UnsaidMail): void;
  /** Resolves when the queue is empty (tests and graceful shutdown). */
  idle(): Promise<void>;
}

/** Builds the queue over `send`. `onError` gets a fixed, data-free reason. */
export function mailQueue(send: UnsaidMailer["send"], onError: (reason: string) => void, timeoutMs = 15_000): MailQueue {
  const queue: UnsaidMail[] = [];
  let draining: Promise<void> | null = null;

  const drain = async (): Promise<void> => {
    // Start after the request's own work (the response is already on its way).
    await new Promise<void>((resolve) => setImmediate(resolve));
    for (let mail = queue.shift(); mail !== undefined; mail = queue.shift()) {
      const controller = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const deadline = new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            reject(new Error("mail timeout"));
            controller.abort();
          }, timeoutMs);
        });
        // Adapters should honor the signal. Even an unresponsive adapter cannot block the queue.
        await Promise.race([send(mail, controller.signal), deadline]);
      } catch {
        // The error may quote the address or the link: log none of it (SPEC §10.6).
        onError(controller.signal.aborted ? "mail send timed out" : "mail send failed");
      } finally {
        clearTimeout(timer);
      }
    }
    draining = null;
  };

  return {
    push(mail) {
      if (queue.length >= MAIL_QUEUE_LIMIT) {
        onError("mail queue full");
        return;
      }
      queue.push(mail);
      draining ??= drain();
    },
    async idle() {
      while (draining !== null) await draining;
    },
  };
}

/**
 * A fresh verification or reset token (SPEC §9.1, §9.4, D-028): 32 CSPRNG bytes, base64url for
 * the link, and the SHA-256 to store (the same construction `unsaid-wasm`'s `decodeVerifyRequest`
 * and `decodeResetCompleteRequest` hash). The raw bytes are wiped.
 */
export function newVerificationToken(): { value: string; hash: string } {
  const bytes = randomBytes(32);
  const value = bytes.toString("base64url");
  const hash = createHash("sha256").update(bytes).digest("base64url");
  bytes.fill(0);
  return { value, hash };
}

/**
 * Checks a link page option, `mail.verifyUrl` or `mail.resetUrl` (see {@link UnsaidMailer});
 * throws a data-free `TypeError` naming the option.
 */
export function checkMailUrl(url: string, what: "verifyUrl" | "resetUrl", allowedOrigins: ReadonlySet<string>): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new TypeError(`unsaidRouter: mail.${what} is not an absolute URL`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new TypeError(`unsaidRouter: mail.${what} must be http(s)`);
  }
  if (url.includes("#")) throw new TypeError(`unsaidRouter: mail.${what} must not have a fragment`);
  if (!allowedOrigins.has(u.origin)) {
    throw new TypeError(`unsaidRouter: mail.${what} must be on one of allowedOrigins`);
  }
  return url;
}

/** The fragment of a reset link (D-052): the token and the URL-encoded normalized username. */
export function resetFragment(token: string, username: string): string {
  return `t=${token}&u=${encodeURIComponent(username)}`;
}
