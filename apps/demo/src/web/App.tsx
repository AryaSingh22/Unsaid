/**
 * The demo pages: register (Schnorr or OPAQUE), login, `/me` (with logout and password change), `/bench`, `/lab` (the
 * attack lab, `Lab.tsx`), `/verify` (the landing page of
 * the emailed verification link, SPEC §9.1) and `/reset` (request a reset link, and its landing
 * page, SPEC §9.4); the last two are not in the nav. A tiny history-API router keeps the
 * dependency list short.
 *
 * Password fields are cleared on submission. A local length check runs on blur.
 * Optional breach checks run only on submission, after the user finishes editing.
 * A Schnorr registration also proves the policy in zero knowledge (SPEC §12.3, S33c): the client
 * gets `DEMO_POLICY`, whose files the demo serves itself, and the server at `/unsaid` requires
 * the proof. The blocklist is checked only there, in the Web Worker, before anything is posted.
 */

import { createContext, useContext, useLayoutEffect, useCallback, useEffect, useRef, useState, type FormEvent, type MouseEvent, type ReactNode } from "react";
import {
  createUnsaidClient,
  isUnsaidClientError,
  parseResetLink,
  passwordGuidance,
  passwordIssueOf,
  type UnsaidClient,
  type UnsaidClientOptions,
} from "@unsaid/client";
import { unsaidWasm } from "virtual:unsaid-wasm-pin";

import { DEMO_POLICY, DEMO_REALM, UNSAID_BASE, type DemoConfig } from "../shared/config";
import { Bench } from "./Bench";
import { InsecureDemoBanner } from "./insecure-wasm";
import { PhishFrame } from "./LabExtensionMode";
import { Lab } from "./Lab";

/** SPEC §12.1: the password is the only factor in this demo, so at least 15 characters. */
const MIN_LENGTH = DEMO_POLICY.minLength;

/**
 * The demo's client options; `hibp` turns on the opt-in Have I Been Pwned check (SPEC §12.2).
 * `wasm` pins the `.wasm` the worker loads to the hash compiled into this script (D-091).
 * `policy` makes Schnorr registrations prove the policy (SPEC §12.3); OPAQUE ones do not (D-085).
 * One prover thread: this page is not cross-origin isolated.
 */
function options(mode: "schnorr-v1" | "opaque-v1", hibp: boolean): UnsaidClientOptions {
  return {
    realm: DEMO_REALM,
    baseUrl: UNSAID_BASE,
    mode,
    passwordCheck: { minLength: MIN_LENGTH, breached: hibp },
    policy: DEMO_POLICY,
    wasm: unsaidWasm,
  };
}

const localCheck = createUnsaidClient(options("schnorr-v1", false));
const Settings = createContext<DemoConfig | null | undefined>(undefined);

/**
 * A new-password field (SPEC §12.1): paste and autofill allowed, `autocomplete="new-password"`,
 * the policy said up front, and a check when the field loses focus. The value is read from the
 * element and handed to the client (its worker), never kept in React state; only the verdict is.
 */
function NewPasswordField(props: { name: string; label: string }): ReactNode {
  const [advice, setAdvice] = useState<string | null>(null);
  const hintId = `${props.name}-hint`;
  const revision = useRef(0);
  const edited = (): void => {
    revision.current++;
    setAdvice(null);
  };
  const onBlur = async (input: HTMLInputElement): Promise<void> => {
    const current = ++revision.current;
    if (input.value === "") {
      setAdvice(null);
      return;
    }
    try {
      const result = await localCheck.checkPassword(input.value);
      if (current !== revision.current || input.value === "") return;
      const [issue] = result.issues;
      setAdvice(issue === undefined ? null : passwordGuidance(issue, { minLength: MIN_LENGTH }));
    } catch (err) {
      if (current === revision.current && input.value) setAdvice(describe(err));
    }
  };
  return (
    <>
      <label>
        {props.label}
        <input
          name={props.name}
          type="password"
          autoComplete="new-password"
          required
          aria-describedby={hintId}
          onInput={edited}
          onBlur={(e) => void onBlur(e.currentTarget)}
        />
      </label>
      <p id={hintId} className="note">
        At least {MIN_LENGTH} characters. A few unrelated words make a good password; no digits, symbols or capitals
        required. Paste and password managers welcome.
      </p>
      {advice !== null && (
        <p className="error" data-testid={`${props.name}-advice`} aria-live="polite">
          {advice}
        </p>
      )}
    </>
  );
}

/**
 * The opt-in breach check (SPEC §12.2), as a form field. The label avoids the word "password" so
 * that `getByLabel("Password")` keeps naming the password field alone.
 */
function HibpField(): ReactNode {
  return (
    <>
      <label className="check">
        <input type="checkbox" name="hibp" aria-describedby="hibp-note" /> Also check Have I Been Pwned
      </label>
      <p id="hibp-note" className="note">
        Optional. On submission, sends only the first 5 hex digits of the SHA-1 hash to the Pwned Passwords range API (with padding);
        the match happens in this browser.
      </p>
    </>
  );
}

/** The record kinds a new account (or a reset) can have, as a form field. */
function ModeField(): ReactNode {
  return (
    <label>
      Mode
      <select name="mode" defaultValue="schnorr-v1">
        <option value="schnorr-v1">Schnorr proof (Mode 1)</option>
        <option value="opaque-v1">OPAQUE (Mode 3)</option>
      </select>
    </label>
  );
}

type Navigate = (to: string) => void;

function usePath(): [string, number, Navigate] {
  const [route, setRoute] = useState({ path: location.pathname, revision: 0 });
  const sync = useCallback(() => {
    const path = location.pathname;
    const fragment = location.hash;
    setRoute((old) => old.path === path && !fragment ? old : { path, revision: old.revision + 1 });
  }, []);
  useEffect(() => {
    window.addEventListener("popstate", sync);
    window.addEventListener("hashchange", sync);
    return () => {
      window.removeEventListener("popstate", sync);
      window.removeEventListener("hashchange", sync);
    };
  }, [sync]);
  const navigate = useCallback((to: string) => {
    window.history.pushState(null, "", to);
    sync();
  }, [sync]);
  return [route.path, route.revision, navigate];
}

/** Read the fragment before the first paint and immediately remove it from history. */
function useLinkFragment(): string {
  const [fragment] = useState(() => location.hash);
  useLayoutEffect(() => {
    if (fragment && location.hash === fragment) history.replaceState(null, "", location.pathname + location.search);
  }, [fragment]);
  return fragment;
}

function Link(props: { to: string; path: string; navigate: Navigate; children: ReactNode }): ReactNode {
  const onClick = (e: MouseEvent<HTMLAnchorElement>): void => {
    if (e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    props.navigate(props.to);
  };
  return (
    <a aria-current={props.path === props.to ? "page" : undefined} href={props.to} onClick={onClick} className={props.path === props.to ? "active" : undefined}>
      {props.children}
    </a>
  );
}

/** A user-facing message for any failure of `@unsaid/client`. Never includes input values. */
function describe(e: unknown): string {
  if (!isUnsaidClientError(e)) return "Something went wrong.";
  const field = e.field ?? "input";
  switch (e.code) {
    case "invalid_credentials":
      return "Wrong username or password.";
    case "rate_limited":
      return e.retryAfter === undefined
        ? "Too many attempts. Try again later."
        : `Too many attempts. Try again in ${e.retryAfter} s.`;
    case "empty_string":
      return `The ${field} is empty.`;
    case "disallowed_code_point":
    case "invalid_string":
      return `The ${field} contains characters that are not allowed.`;
    case "too_long":
      return `The ${field} is too long.`;
    case "invalid_email":
      return "The email address is not valid.";
    case "invalid_request":
      return "The server refused the request.";
    case "network_error":
      return "Could not reach the server.";
    case "policy_unavailable":
      return "Could not load the policy files. Check your connection and try again.";
    case "worker_error":
      return "Could not start the crypto worker.";
    case "password_too_short":
    case "password_blocklisted":
    case "password_breached": {
      const issue = passwordIssueOf(e);
      return issue === undefined ? `Failed: ${e.code}` : passwordGuidance(issue, { minLength: MIN_LENGTH });
    }
    default:
      return `Failed: ${e.code}`;
  }
}

/** Reads a text field of a submitted form. */
function field(form: HTMLFormElement, name: string): string {
  const v = new FormData(form).get(name);
  return typeof v === "string" ? v : "";
}

type Status = { kind: "idle" } | { kind: "busy"; text: string } | { kind: "ok"; text: string } | { kind: "error"; text: string };

function StatusLine({ status }: { status: Status }): ReactNode {
  if (status.kind === "idle") return null;
  const cls = status.kind === "busy" ? "note" : status.kind;
  return (
    <p role="status" data-testid="status" className={cls}>
      {status.text}
    </p>
  );
}

/** Each submission owns its worker and network requests. A cancelled attempt cannot
 * update a later form or navigate after its page has been left. */
function useSubmission(reconcileLogin = false) {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const [breach, setBreach] = useState("");
  const [checking, setChecking] = useState(false);
  const active = useRef<AbortController | null>(null);
  const probe = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => {
    active.current?.abort();
    probe.current?.abort();
  }, []);

  function interrupted(reason: string): void {
    if (!reconcileLogin) {
      setStatus({ kind: "error", text: reason + " A submitted request may have completed." });
      return;
    }
    const controller = new AbortController();
    probe.current = controller;
    setChecking(true);
    setStatus({ kind: "busy", text: reason + " Checking the current session…" });
    void fetch("/api/me", {
      cache: "no-store",
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]),
    }).then((res) => res.status, () => 0).then((code) => {
      if (controller.signal.aborted) return;
      probe.current = null;
      setChecking(false);
      const detail = code === 200 ? "A session is active. Open Me to check it."
        : code === 401 ? "You are signed out." : "Could not confirm your session. Check Me before retrying.";
      setStatus({ kind: "error", text: reason + " " + detail });
    });
  }

  async function submit<T>(
    form: HTMLFormElement,
    message: string,
    operation: (client: UnsaidClient) => Promise<T>,
    success: (result: T) => string,
    failure: (err: unknown) => string = describe,
  ): Promise<void> {
    if (active.current || probe.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setStatus({ kind: "busy", text: message });
    setBreach("");
    const mode = field(form, "mode") === "opaque-v1" ? "opaque-v1" : "schnorr-v1";
    const config = options(mode, field(form, "hibp") === "on");
    const client = createUnsaidClient({
      ...config,
      fetch: (url, init) => fetch(url, {
        ...init,
        signal: init.signal ? AbortSignal.any([init.signal, signal]) : signal,
      }),
      passwordCheck: {
        ...config.passwordCheck,
        onBreachCheck: (result) => {
          signal.throwIfAborted();
          if (result === "unavailable") setBreach("Have I Been Pwned was unavailable. The breach check was skipped.");
          if (result === "not_found") setBreach("No match was found in Have I Been Pwned.");
        },
      },
    });
    const timer = setTimeout(() => {
      controller.abort();
      active.current = null;
      interrupted("Operation timed out.");
    }, 90_000);
    signal.addEventListener("abort", () => {
      clearTimeout(timer);
      client.close();
    }, { once: true });
    try {
      const pending = operation(client);
      for (const input of form.querySelectorAll<HTMLInputElement>('input[type="password"]')) {
        input.value = "";
        input.dispatchEvent(new Event("input", { bubbles: true }));
      }
      const result = await pending;
      if (!signal.aborted) setStatus({ kind: "ok", text: success(result) });
    } catch (err) {
      if (signal.aborted) return;
      if (reconcileLogin && isUnsaidClientError(err) && err.code === "network_error") {
        interrupted("Login was interrupted.");
        return;
      }
      setStatus({ kind: "error", text: failure(err) });
      const name = isUnsaidClientError(err) ? err.field : undefined;
      const target = form.elements.namedItem(name === "newPassword" ? "new" : name ?? "password");
      if (target instanceof HTMLInputElement) target.focus();
      else form.querySelector<HTMLInputElement>('input[type="password"]')?.focus();
    } finally {
      clearTimeout(timer);
      client.close();
      if (active.current === controller) active.current = null;
    }
  }

  function cancel(): void {
    active.current?.abort();
    active.current = null;
    interrupted("Cancelled.");
  }

  const feedback = (
    <>
      {status.kind === "busy" && !checking && <button type="button" onClick={cancel}>Cancel</button>}
      <StatusLine status={status} />
      {breach && <p role="note" className="note" aria-live="polite">{breach}</p>}
    </>
  );
  return { submit, status, feedback };
}

function Register({ navigate }: { navigate: Navigate }): ReactNode {
  const settings = useContext(Settings);
  const { submit, status, feedback } = useSubmission();
  const available = settings?.mail || settings?.autoActivate;
  function onSubmit(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    if (!available) return;
    const form = e.currentTarget;
    void submit(form, field(form, "mode") === "opaque-v1" ? "Creating an OPAQUE account…" : "Deriving your key and proving the password policy…",
      (client) => client.register({
        username: field(form, "username"), email: field(form, "email"), password: field(form, "password"),
      }),
      () => settings?.autoActivate
        ? "Registration request accepted. New demo accounts are active immediately. Try logging in."
        : "Registration request accepted. Check your email in Mailpit for next steps.",
    );
  }
  return (
    <section>
      <h1>Register</h1>
      {settings && !available && <p className="warn">Registration requires email verification. This demo has no mail delivery configured.</p>}
      <form onSubmit={(e) => void onSubmit(e)}>
        <label>
          Username
          <input name="username" autoComplete="username" required />
        </label>
        <label>
          Email
          <input name="email" type="email" autoComplete="email" required />
        </label>
        <NewPasswordField name="password" label="Password" />
        <ModeField />
        <HibpField />
        <button type="submit" disabled={!available || status.kind === "busy"}>
          Register
        </button>
      </form>
      {feedback}
      {status.kind === "ok" && (
        <p>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
      <p className="note">
        Schnorr lets you try the policy proof. OPAQUE protects against guessing from a stolen
        database alone. Both keep the password in this browser.
      </p>
      <p className="note" data-testid="policy-note">
        Schnorr registrations also carry a zero-knowledge proof that the password has at least {MIN_LENGTH} characters
        and is not on a list of 100,000 common passwords; this server refuses a registration without one. The proof
        shows that this page checked <em>a</em> password, not that it is the one behind your key, so it catches bugs
        in an honest page rather than stopping a modified one.
      </p>
    </section>
  );
}

function Login({ navigate }: { navigate: Navigate }): ReactNode {
  const { submit, status, feedback } = useSubmission(true);
  function onSubmit(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    const form = e.currentTarget;
    void submit(form, "Proving you know the password…",
      (client) => client.login({ username: field(form, "username"), password: field(form, "password") }),
      (result) => {
        if (result.status !== "ok") return "A second factor is required (unavailable in this demo).";
        navigate("/me");
        return "Signed in.";
      });
  }
  return (
    <section>
      <h1>Log in</h1>
      <form onSubmit={(e) => void onSubmit(e)}>
        <label>
          Username
          <input name="username" autoComplete="username" required />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <button type="submit" disabled={status.kind === "busy"}>
          Log in
        </button>
      </form>
      {feedback}
      <p>
        <Link to="/reset" path="" navigate={navigate}>
          Forgot your password?
        </Link>
      </p>
      <p className="note">The server receives a zero-knowledge proof, not the password.</p>
    </section>
  );
}

/**
 * The landing page of the verification link (SPEC §9.1): `/verify#t=<token>`. The fragment never
 * reaches the server; the page posts the token only when the user clicks, so a mail scanner that
 * opens (or even renders) the link cannot verify the account.
 */
function Verify({ navigate }: { navigate: Navigate }): ReactNode {
  const token = new URLSearchParams(useLinkFragment().slice(1)).get("t");
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const confirm = async (): Promise<void> => {
    if (token === null) return;
    setStatus({ kind: "busy", text: "Verifying…" });
    try {
      const res = await fetch(`${UNSAID_BASE}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(15_000),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      setStatus(
        res.status === 200
          ? { kind: "ok", text: "Email verified. You can log in now." }
          : res.status === 401
            ? { kind: "error", text: "This link is invalid, already used, or expired. Register again to get a new one." }
            : { kind: "error", text: "Could not verify your email right now. Try this link again." },
      );
    } catch {
      setStatus({ kind: "error", text: "Could not reach the server." });
    }
  };
  return (
    <section>
      <h1>Verify your email</h1>
      {token === null ? (
        <p className="error">This page needs the link from the verification email.</p>
      ) : (
        <button type="button" onClick={() => void confirm()} disabled={status.kind === "busy" || status.kind === "ok"}>
          Confirm my email address
        </button>
      )}
      <StatusLine status={status} />
      {status.kind === "ok" && (
        <p>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
    </section>
  );
}

function Reset({ navigate }: { navigate: Navigate }): ReactNode {
  const link = parseResetLink(useLinkFragment());
  const { submit, status, feedback } = useSubmission();
  const settings = useContext(Settings);
  const mail = settings?.mail;

  function onRequest(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    if (!mail) return;
    const form = e.currentTarget;
    void submit(form, "Requesting a reset link…",
      (client) => client.requestReset({ email: field(form, "email") }),
      () => "If an account uses this address, check Mailpit for a link. Reset links last 15 minutes.",
    );
  }

  function onComplete(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    if (link === null) return;
    const form = e.currentTarget;
    void submit(form, "Preparing your new credentials…",
      (client) => client.completeReset({ ...link, newPassword: field(form, "password") }),
      () => "Password changed and every session ended. Log in with the new password.",
      (err) => {
        if (isUnsaidClientError(err)) {
          if (err.code === "invalid_credentials") return "This link is invalid, already used, or expired. Request a new one.";
          if (err.code === "conflict") return "The account changed meanwhile. Request a new link.";
        }
        return describe(err);
      });
  }

  return (
    <section>
      <h1>Reset your password</h1>
      {link === null && settings === undefined ? (
        <p className="note">Checking mail settings…</p>
      ) : link === null && settings === null ? <p>Mail settings unavailable.</p> : link === null && !mail ? (
        <p className="warn">Password recovery is unavailable because this demo has no mail delivery.
          For local testing, start Mailpit and set MAILPIT_URL before restarting the demo.</p>
      ) : link === null ? (
        <form onSubmit={(e) => void onRequest(e)}>
          <label>
            Email
            <input name="email" type="email" autoComplete="email" required />
          </label>
          <button type="submit" disabled={status.kind === "busy"}>
            Send me a reset link
          </button>
        </form>
      ) : (
        <form onSubmit={(e) => void onComplete(e)}>
          <p>
            New password for <strong>{link.username}</strong>
          </p>
          <NewPasswordField name="password" label="New password" />
          <p className="note">Your account keeps its current sign-in mode.</p>
          <HibpField />
          <button type="submit" disabled={status.kind === "busy" || status.kind === "ok"}>
            Set the new password
          </button>
        </form>
      )}
      {feedback}
      {status.kind === "ok" && link !== null && (
        <p>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
      <p className="note">The browser creates the new credentials locally. Your password stays on this device.</p>
    </section>
  );
}

/**
 * Password change for the signed-in user (SPEC §9.3): the client asks the server which kind the
 * account is and runs the Schnorr or the OPAQUE change (D-064). The username is asked for so the
 * form also works after a reload (`changePassword` otherwise uses the last login's).
 */
function ChangePassword(): ReactNode {
  const { submit, status, feedback } = useSubmission();
  function onSubmit(e: FormEvent<HTMLFormElement>): void {
    e.preventDefault();
    const form = e.currentTarget;
    void submit(form, "Proving the current password and preparing the new one…",
      (client) => client.changePassword({
        username: field(form, "username"), oldPassword: field(form, "old"), newPassword: field(form, "new"),
      }),
      () => "Password changed. Every other session has ended.",
      (err) => isUnsaidClientError(err) && err.code === "conflict" ? "The account changed meanwhile. Try again." : describe(err),
    );
  }
  return (
    <form onSubmit={(e) => void onSubmit(e)} aria-label="Change password">
      <h2>Change password</h2>
      <label>
        Username
        <input name="username" autoComplete="username" required />
      </label>
      <label>
        Current password
        <input name="old" type="password" autoComplete="current-password" required />
      </label>
      <NewPasswordField name="new" label="New password" />
      <HibpField />
      <button type="submit" disabled={status.kind === "busy"}>
        Change password
      </button>
      {feedback}
    </form>
  );
}

type Me = { kind: "loading" } | { kind: "in"; userId: string } | { kind: "out" } | { kind: "error" };

function MePage({ navigate }: { navigate: Navigate }): ReactNode {
  const [me, setMe] = useState<Me>({ kind: "loading" });

  const [leaving, setLeaving] = useState(false);
  const [warning, setWarning] = useState("");
  const refresh = useCallback(async (): Promise<Me> => {
    try {
      const res = await fetch("/api/me", { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10_000) });
      if (res.status === 401) return { kind: "out" };
      const body: unknown = await res.json();
      if (res.ok && typeof body === "object" && body && "userId" in body && typeof body.userId === "string") {
        return { kind: "in", userId: body.userId };
      }
    } catch {
      // A network failure leaves the session state unknown.
    }
    return { kind: "error" };
  }, []);

  useEffect(() => {
    let live = true;
    void refresh().then((state) => { if (live) setMe(state); });
    return () => { live = false; };
  }, [refresh]);

  async function logout(): Promise<void> {
    setLeaving(true);
    setWarning("");
    try {
      const res = await fetch("/api/logout", {
        method: "POST", credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10_000),
      });
      if (res.status === 204) {
        setMe({ kind: "out" });
        return;
      }
    } catch {
      // The server may have revoked the session before the response was lost.
    }
    const state = await refresh();
    setMe(state);
    if (state.kind !== "out") setWarning("Logout was not confirmed. Your session may still be active. Try logging out again.");
    setLeaving(false);
  }

  return (
    <section>
      <h1>Me</h1>
      {me.kind === "loading" && <p className="note">Loading…</p>}
      {me.kind === "in" && (
        <p data-testid="me">Signed in as user <code data-testid="user-id">{me.userId}</code></p>
      )}
      {warning && <p role="alert" className="error">{warning}</p>}
      {(me.kind === "in" || me.kind === "error") && (
        <button type="button" disabled={leaving} onClick={() => void logout()}>
          {leaving ? "Logging out…" : "Log out"}
        </button>
      )}
      {me.kind === "in" && !leaving && <ChangePassword />}
      {me.kind === "out" && (
        <p data-testid="me-out">
          Not signed in.{" "}
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
      {me.kind === "error" && <p className="error">Could not load the session.</p>}
    </section>
  );
}

function Home({ navigate }: { navigate: Navigate }): ReactNode {
  return (
    <section>
      <h1>Unsaid demo</h1>
      <p>
        Password login where the password never leaves the browser. The browser derives a key with Argon2id and
        proves it knows it (a Schnorr proof over Ristretto255); the server stores only a public key. Or pick OPAQUE
        when you register: the server then also proves itself to the browser, and its database alone is useless for
        guessing passwords.
      </p>
      <ol>
        <li>
          <Link to="/register" path="" navigate={navigate}>
            Register
          </Link>
        </li>
        <li>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </li>
        <li>
          <Link to="/me" path="" navigate={navigate}>
            See your session
          </Link>
        </li>
      </ol>
      <p>
        <Link to="/bench" path="" navigate={navigate}>
          Benchmark this device
        </Link>{" "}
        (KDF + proof timing).
      </p>
      <p>
        <Link to="/lab" path="" navigate={navigate}>
          Attack lab
        </Link>
        : the same login done the legacy way (password sent, bcrypt) and the Unsaid way, with the exact request bodies of
        both.
      </p>
    </section>
  );
}

const PAGES: Readonly<Record<string, (p: { navigate: Navigate }) => ReactNode>> = {
  "/": Home,
  "/register": Register,
  "/login": Login,
  "/me": MePage,
  "/bench": Bench,
  "/lab": Lab,
};

/** Pages reached from links, not from the nav. */
const HIDDEN_PAGES: Readonly<Record<string, (p: { navigate: Navigate }) => ReactNode>> = {
  "/verify": Verify,
  "/reset": Reset,
};

/** The attack lab's extension-mode fake page, loaded in an iframe on the phishing origin (S27). */
const PHISH_FRAME_PATH = "/lab/phish-frame";

/** The demo app. */
export function App(): ReactNode {
  const [path, revision, navigate] = usePath();
  const [settings, setSettings] = useState<DemoConfig | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (path === PHISH_FRAME_PATH || settings) return;
    const controller = new AbortController();
    void fetch("/api/config", { cache: "no-store", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]) })
      .then(async (res) => {
        if (!res.ok) throw new Error();
        const data = await res.json() as DemoConfig;
        if (![data.mail, data.autoActivate, data.temporary].every((flag) => typeof flag === "boolean")) throw new Error();
        if (!controller.signal.aborted) setSettings(data);
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [path, settings]);
  useLayoutEffect(() => {
    const heading = document.querySelector("main h1");
    document.title = (heading?.textContent ?? "Page unavailable") + " · Unsaid";
    if (revision && heading instanceof HTMLElement) {
      heading.tabIndex = -1;
      heading.focus();
    }
  }, [revision]);
  const Page = PAGES[path] ?? HIDDEN_PAGES[path];
  if (path === PHISH_FRAME_PATH) {
    // The attack lab's fake page, framed from another origin (S27): no nav, just the form.
    return (
      <main>
        <InsecureDemoBanner />
        <PhishFrame />
      </main>
    );
  }
  return (
    <main className={path === "/lab" ? "wide" : undefined}>
      <InsecureDemoBanner />
      <nav>
        {Object.keys(PAGES).map((to) => (
          <Link key={to} to={to} path={path} navigate={navigate}>
            {to === "/" ? "Home" : to.slice(1)}
          </Link>
        ))}
      </nav>
      {path !== "/lab" && path !== "/bench" && (
        <aside className="demo-notice">
          <strong>Experimental demo.</strong> Use a disposable account and a made-up password.
          {settings && (settings.temporary ? " Data is erased on restart." : " Data persists across restarts.")}
          {settings && (settings.mail ? " Mail goes to Mailpit." : " Email recovery is off.")}
          {failed && !settings && " Could not load demo settings. Reload to try again."}
        </aside>
      )}
      <Settings.Provider value={settings ?? (failed ? null : undefined)}>
        {Page === undefined ? <h1>Page not found</h1> : <Page key={revision} navigate={navigate} />}
      </Settings.Provider>
    </main>
  );
}
