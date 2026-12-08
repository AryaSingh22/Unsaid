// Registration mail (SPEC §9.1, §10.3, D-050): what the router asks the app to send, and the
// queue that sends it after the response.
//
// Every `register` queues exactly one mail, always to the address in the request: the
// verification link (`verify_email`), "someone tried to register with your address"
// (`account_exists`) or "that username is not available" (`username_taken`). Which one it is never
// changes the response, its headers, its timing or the log line. The app renders and delivers
// it (SMTP, an API, Mailpit in development); the router never talks to a mail server.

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
  | { kind: "username_taken"; to: string; username: string };

/** The `mail` option of `unsaidRouter` (SPEC §15.2). */
export interface UnsaidMailer {
  /**
   * The page that receives verification links, e.g. `https://example.com/verify`: an absolute
   * http(s) URL without a fragment, on one of the router's `allowedOrigins` (its page posts to
   * `/verify`). The router appends `#t=<token>`.
   */
  verifyUrl: string;
  /**
   * Delivers one mail. Called from a queue after the response is sent, one mail at a time,
   * never inside a request (SPEC §10.3). A rejection is logged without data and the mail is
   * dropped; the registrant can register again to get a new link.
   */
  send(mail: UnsaidMail): Promise<void>;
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
export function mailQueue(send: (mail: UnsaidMail) => Promise<void>, onError: (reason: string) => void): MailQueue {
  const queue: UnsaidMail[] = [];
  let draining: Promise<void> | null = null;

  const drain = async (): Promise<void> => {
    // Start after the request's own work (the response is already on its way).
    await new Promise<void>((resolve) => setImmediate(resolve));
    for (let mail = queue.shift(); mail !== undefined; mail = queue.shift()) {
      try {
        await send(mail);
      } catch {
        // The error may quote the address or the link: log none of it (SPEC §10.6).
        onError("mail send failed");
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
 * A fresh verification token (SPEC §9.1, D-028): 32 CSPRNG bytes, base64url for the link, and
 * the SHA-256 to store (the same construction `unsaid-wasm`'s `decodeVerifyRequest` hashes).
 * The raw bytes are wiped.
 */
export function newVerificationToken(): { value: string; hash: string } {
  const bytes = randomBytes(32);
  const value = bytes.toString("base64url");
  const hash = createHash("sha256").update(bytes).digest("base64url");
  bytes.fill(0);
  return { value, hash };
}

/** Checks `verifyUrl` (see {@link UnsaidMailer}); throws a data-free `TypeError`. */
export function checkVerifyUrl(verifyUrl: string, allowedOrigins: ReadonlySet<string>): string {
  let u: URL;
  try {
    u = new URL(verifyUrl);
  } catch {
    throw new TypeError("unsaidRouter: mail.verifyUrl is not an absolute URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new TypeError("unsaidRouter: mail.verifyUrl must be http(s)");
  }
  if (verifyUrl.includes("#")) throw new TypeError("unsaidRouter: mail.verifyUrl must not have a fragment");
  if (!allowedOrigins.has(u.origin)) {
    throw new TypeError("unsaidRouter: mail.verifyUrl must be on one of allowedOrigins");
  }
  return verifyUrl;
}
