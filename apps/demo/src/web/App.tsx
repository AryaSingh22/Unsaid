/**
 * The demo pages: register (Schnorr or OPAQUE), login, `/me` (with logout and password change), `/bench`, `/lab` (the
 * attack lab, `Lab.tsx`), `/verify` (the landing page of
 * the emailed verification link, SPEC §9.1) and `/reset` (request a reset link, and its landing
 * page, SPEC §9.4); the last two are not in the nav. A tiny history-API router keeps the
 * dependency list short.
 *
 * Passwords are read from the form on submit and never put in React state; the form is reset
 * right after `@unsaid/client` has taken them (it hands them to its Web Worker at once).
 */

import { useCallback, useEffect, useState, type FormEvent, type MouseEvent, type ReactNode } from "react";
import {
  createUnsaidClient,
  isUnsaidClientError,
  parseResetLink,
  type ResetLink,
  type UnsaidClient,
} from "@unsaid/client";

import { DEMO_REALM, UNSAID_BASE } from "../shared/config";
import { Bench } from "./Bench";
import { InsecureDemoBanner } from "./insecure-wasm";
import { PhishFrame } from "./LabExtensionMode";
import { Lab } from "./Lab";

/** Logs in (and changes the password of) Schnorr and OPAQUE accounts alike; registers Schnorr ones. */
const unsaid = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_BASE });
/** Registers (and resets to) OPAQUE accounts (SPEC §11, Mode 3). */
const unsaidOpaque = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_BASE, mode: "opaque-v1" });

/** The client whose `mode` creates records of the form's chosen kind. */
function clientFor(mode: string): UnsaidClient {
  return mode === "opaque-v1" ? unsaidOpaque : unsaid;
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

function usePath(): [string, Navigate] {
  const [path, setPath] = useState(() => window.location.pathname);
  useEffect(() => {
    const onPop = (): void => setPath(window.location.pathname);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const navigate = useCallback((to: string) => {
    window.history.pushState(null, "", to);
    setPath(to);
  }, []);
  return [path, navigate];
}

function Link(props: { to: string; path: string; navigate: Navigate; children: ReactNode }): ReactNode {
  const onClick = (e: MouseEvent<HTMLAnchorElement>): void => {
    e.preventDefault();
    props.navigate(props.to);
  };
  return (
    <a href={props.to} onClick={onClick} className={props.path === props.to ? "active" : undefined}>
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
    case "worker_error":
      return "Could not start the crypto worker.";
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

function Register({ navigate }: { navigate: Navigate }): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const pending = clientFor(field(form, "mode")).register({
      username: field(form, "username"),
      email: field(form, "email"),
      password: field(form, "password"),
    });
    form.reset();
    setStatus({ kind: "busy", text: "Deriving your key (Argon2id in a Web Worker)…" });
    try {
      await pending;
      setStatus({
        kind: "ok",
        text:
          "Check your email to finish registering. (With the throwaway in-memory database the demo activates the account at once; otherwise open the link in Mailpit.)",
      });
    } catch (err) {
      setStatus({ kind: "error", text: describe(err) });
    }
  };
  return (
    <section>
      <h1>Register</h1>
      <form onSubmit={(e) => void onSubmit(e)}>
        <label>
          Username
          <input name="username" autoComplete="username" required />
        </label>
        <label>
          Email
          <input name="email" type="email" autoComplete="email" required />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="new-password" required />
        </label>
        <ModeField />
        <button type="submit" disabled={status.kind === "busy"}>
          Register
        </button>
      </form>
      <StatusLine status={status} />
      {status.kind === "ok" && (
        <p>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
      <p className="note">
        The password is never sent. Schnorr: only your public key leaves this page. OPAQUE: only a blinded
        password and a sealed envelope do, and a stolen database alone allows no password guessing.
      </p>
    </section>
  );
}

function Login({ navigate }: { navigate: Navigate }): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const pending = unsaid.login({ username: field(form, "username"), password: field(form, "password") });
    form.reset();
    setStatus({ kind: "busy", text: "Proving you know the password…" });
    try {
      const result = await pending;
      if (result.status === "ok") {
        navigate("/me");
      } else {
        setStatus({ kind: "error", text: "A second factor is required (not part of this demo)." });
      }
    } catch (err) {
      setStatus({ kind: "error", text: describe(err) });
    }
  };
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
      <StatusLine status={status} />
      <p>
        <Link to="/reset" path="" navigate={navigate}>
          Forgot your password?
        </Link>
      </p>
      <p className="note">The server receives a zero-knowledge proof, not the password.</p>
    </section>
  );
}

/** Reads `t` from the link's fragment once, then removes it from the address bar and history. */
function takeFragmentToken(): string | null {
  const t = new URLSearchParams(window.location.hash.slice(1)).get("t");
  if (window.location.hash !== "") {
    window.history.replaceState(null, "", window.location.pathname);
  }
  return t;
}

/**
 * The landing page of the verification link (SPEC §9.1): `/verify#t=<token>`. The fragment never
 * reaches the server; the page posts the token only when the user clicks, so a mail scanner that
 * opens (or even renders) the link cannot verify the account.
 */
function Verify({ navigate }: { navigate: Navigate }): ReactNode {
  const [token] = useState(takeFragmentToken);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const confirm = async (): Promise<void> => {
    if (token === null) return;
    setStatus({ kind: "busy", text: "Verifying…" });
    try {
      const res = await fetch(`${UNSAID_BASE}/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      setStatus(
        res.status === 200
          ? { kind: "ok", text: "Email verified. You can log in now." }
          : { kind: "error", text: "This link is invalid, already used, or expired. Register again to get a new one." },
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

/** Reads the reset link (`#t=<token>&u=<username>`) once, then removes it from the address bar. */
function takeResetLink(): ResetLink | null {
  const link = parseResetLink(window.location.hash);
  if (window.location.hash !== "") {
    window.history.replaceState(null, "", window.location.pathname);
  }
  return link;
}

/**
 * `/reset` (SPEC §9.4): without a link, a form that asks for a reset mail; as the landing page of
 * the emailed link (`/reset#t=<token>&u=<username>`), a form for the new password. The fragment
 * never reaches the server, and nothing is posted until the user submits, so a mail scanner
 * that opens the link cannot use it.
 */
function Reset({ navigate }: { navigate: Navigate }): ReactNode {
  const [link] = useState(takeResetLink);
  const [status, setStatus] = useState<Status>({ kind: "idle" });

  const onRequest = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const pending = unsaid.requestReset({ email: field(e.currentTarget, "email") });
    setStatus({ kind: "busy", text: "Sending…" });
    try {
      await pending;
      setStatus({
        kind: "ok",
        text: "If an account uses this address, a reset link is on its way (open it in Mailpit). It works for 15 minutes.",
      });
    } catch (err) {
      setStatus({ kind: "error", text: describe(err) });
    }
  };

  const onComplete = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    if (link === null) return;
    const form = e.currentTarget;
    // A reset writes a new record: the chosen mode picks its kind (D-064).
    const pending = clientFor(field(form, "mode")).completeReset({ ...link, newPassword: field(form, "password") });
    form.reset();
    setStatus({ kind: "busy", text: "Deriving your new key (Argon2id in a Web Worker)…" });
    try {
      await pending;
      setStatus({ kind: "ok", text: "Password changed and every session ended. Log in with the new password." });
    } catch (err) {
      const code = isUnsaidClientError(err) ? err.code : undefined;
      setStatus({
        kind: "error",
        text:
          code === "invalid_credentials"
            ? "This link is invalid, already used, or expired. Request a new one."
            : code === "conflict"
              ? "The account changed meanwhile. Request a new link."
              : describe(err),
      });
    }
  };

  return (
    <section>
      <h1>Reset your password</h1>
      {link === null ? (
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
          <label>
            New password
            <input name="password" type="password" autoComplete="new-password" required />
          </label>
          <ModeField />
          <button type="submit" disabled={status.kind === "busy" || status.kind === "ok"}>
            Set the new password
          </button>
        </form>
      )}
      <StatusLine status={status} />
      {status.kind === "ok" && link !== null && (
        <p>
          <Link to="/login" path="" navigate={navigate}>
            Log in
          </Link>
        </p>
      )}
      <p className="note">The new password never leaves this page; only its public key is sent.</p>
    </section>
  );
}

/**
 * Password change for the signed-in user (SPEC §9.3): the client asks the server which kind the
 * account is and runs the Schnorr or the OPAQUE change (D-064). The username is asked for so the
 * form also works after a reload (`changePassword` otherwise uses the last login's).
 */
function ChangePassword(): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const pending = unsaid.changePassword({
      username: field(form, "username"),
      oldPassword: field(form, "old"),
      newPassword: field(form, "new"),
    });
    form.reset();
    setStatus({ kind: "busy", text: "Proving the current password and preparing the new one…" });
    try {
      await pending;
      setStatus({ kind: "ok", text: "Password changed. Every other session has ended." });
    } catch (err) {
      const code = isUnsaidClientError(err) ? err.code : undefined;
      setStatus({
        kind: "error",
        text: code === "conflict" ? "The account changed meanwhile. Try again." : describe(err),
      });
    }
  };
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
      <label>
        New password
        <input name="new" type="password" autoComplete="new-password" required />
      </label>
      <button type="submit" disabled={status.kind === "busy"}>
        Change password
      </button>
      <StatusLine status={status} />
    </form>
  );
}

type Me = { kind: "loading" } | { kind: "in"; userId: string } | { kind: "out" } | { kind: "error" };

function MePage({ navigate }: { navigate: Navigate }): ReactNode {
  const [me, setMe] = useState<Me>({ kind: "loading" });

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const res = await fetch("/api/me", { credentials: "same-origin", cache: "no-store" });
        if (!live) return;
        if (res.status === 401) {
          setMe({ kind: "out" });
          return;
        }
        const body: unknown = await res.json();
        const userId =
          typeof body === "object" && body !== null && "userId" in body && typeof body.userId === "string"
            ? body.userId
            : undefined;
        if (live) setMe(res.ok && userId !== undefined ? { kind: "in", userId } : { kind: "error" });
      } catch {
        if (live) setMe({ kind: "error" });
      }
    })();
    return () => {
      live = false;
    };
  }, []);

  const logout = async (): Promise<void> => {
    try {
      const res = await fetch("/api/logout", { method: "POST", credentials: "same-origin", cache: "no-store" });
      setMe(res.status === 204 ? { kind: "out" } : { kind: "error" });
    } catch {
      setMe({ kind: "error" });
    }
  };

  return (
    <section>
      <h1>Me</h1>
      {me.kind === "loading" && <p className="note">Loading…</p>}
      {me.kind === "in" && (
        <>
          <p data-testid="me">
            Signed in as user <code data-testid="user-id">{me.userId}</code>
          </p>
          <button type="button" onClick={() => void logout()}>
            Log out
          </button>
          <ChangePassword />
        </>
      )}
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
  const [path, navigate] = usePath();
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
      {Page === undefined ? <p>Not found.</p> : <Page key={path} navigate={navigate} />}
    </main>
  );
}
