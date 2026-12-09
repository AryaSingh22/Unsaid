/**
 * The demo pages: register (Schnorr or OPAQUE), login, `/me` (with logout and password change), `/bench`, `/lab` (the
 * attack lab, `Lab.tsx`), `/verify` (the landing page of
 * the emailed verification link, SPEC §9.1) and `/reset` (request a reset link, and its landing
 * page, SPEC §9.4); the last two are not in the nav. A tiny history-API router keeps the
 * dependency list short.
 *
 * Passwords are read from the form on submit and never put in React state; the form is reset
 * right after `@unsaid/client` has taken them (it hands them to its Web Worker at once).
 *
 * New passwords follow SPEC §12.1 (S31, D-084): at least {@link MIN_LENGTH} characters, no
 * composition rules, paste and password managers allowed (`autocomplete="new-password"`), and an
 * opt-in Have I Been Pwned check. A new-password field is checked when it loses focus (read from
 * the DOM, not React state) and again by the client on submit; refusals show NIST-style guidance.
 * A Schnorr registration also proves the policy in zero knowledge (SPEC §12.3, S33c): the client
 * gets `DEMO_POLICY`, whose files the demo serves itself, and the server at `/unsaid` requires
 * the proof. The blocklist is checked only there, in the Web Worker, before anything is posted.
 */

import { useCallback, useEffect, useRef, useState, type FormEvent, type MouseEvent, type ReactNode } from "react";
import {
  createUnsaidClient,
  isUnsaidClientError,
  parseResetLink,
  passwordGuidance,
  passwordIssueOf,
  type ResetLink,
  type UnsaidClient,
  type UnsaidClientOptions,
} from "@unsaid/client";
import { unsaidWasm } from "virtual:unsaid-wasm-pin";

import { DEMO_POLICY, DEMO_REALM, UNSAID_BASE } from "../shared/config";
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

/** Logs in (and changes the password of) Schnorr and OPAQUE accounts alike; registers Schnorr ones. */
const unsaid = createUnsaidClient(options("schnorr-v1", false));
/** Registers (and resets to) OPAQUE accounts (SPEC §11, Mode 3). */
const unsaidOpaque = createUnsaidClient(options("opaque-v1", false));
/** The same two with the breach check on; each starts its worker only when first used. */
const unsaidHibp = createUnsaidClient(options("schnorr-v1", true));
const unsaidOpaqueHibp = createUnsaidClient(options("opaque-v1", true));

/** The client whose `mode` creates records of the form's chosen kind, with or without the breach check. */
function clientFor(mode: string, hibp = false): UnsaidClient {
  if (mode === "opaque-v1") return hibp ? unsaidOpaqueHibp : unsaidOpaque;
  return hibp ? unsaidHibp : unsaid;
}

/** Whether the form's "Have I Been Pwned" box is ticked. */
function hibpOf(form: HTMLFormElement | null): boolean {
  return form !== null && new FormData(form).get("hibp") === "on";
}

/**
 * A new-password field (SPEC §12.1): paste and autofill allowed, `autocomplete="new-password"`,
 * the policy said up front, and a check when the field loses focus. The value is read from the
 * element and handed to the client (its worker), never kept in React state; only the verdict is.
 */
function NewPasswordField(props: { name: string; label: string; client: (form: HTMLFormElement | null) => UnsaidClient }): ReactNode {
  const [advice, setAdvice] = useState<string | null>(null);
  const ref = useRef<HTMLInputElement>(null);
  const hintId = `${props.name}-hint`;
  // The advice is about the value that was in the field: drop it when the form is reset (on submit).
  useEffect(() => {
    const form = ref.current?.form;
    if (form === null || form === undefined) return;
    const clear = (): void => setAdvice(null);
    form.addEventListener("reset", clear);
    return () => form.removeEventListener("reset", clear);
  }, []);
  const onBlur = async (input: HTMLInputElement): Promise<void> => {
    if (input.value === "") {
      setAdvice(null);
      return;
    }
    try {
      const result = await props.client(input.form).checkPassword(input.value);
      // Submitted (and reset) meanwhile: the submit's own status speaks for this value.
      if (input.value === "") return;
      const [issue] = result.issues;
      setAdvice(issue === undefined ? null : passwordGuidance(issue, { minLength: MIN_LENGTH }));
    } catch (err) {
      setAdvice(describe(err));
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
          ref={ref}
          onInput={() => setAdvice(null)}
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
        Optional. Sends only the first 5 hex digits of the SHA-1 hash to the Pwned Passwords range API (with padding);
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

function Register({ navigate }: { navigate: Navigate }): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const proving = field(form, "mode") !== "opaque-v1";
    const pending = clientFor(field(form, "mode"), hibpOf(form)).register({
      username: field(form, "username"),
      email: field(form, "email"),
      password: field(form, "password"),
    });
    form.reset();
    setStatus({
      kind: "busy",
      text: proving
        ? "Deriving your key (Argon2id) and proving the password meets the policy (zero-knowledge), in a Web Worker…"
        : "Deriving your key (Argon2id in a Web Worker)…",
    });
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
        <NewPasswordField
          name="password"
          label="Password"
          client={(form) => clientFor(form === null ? "" : field(form, "mode"), hibpOf(form))}
        />
        <ModeField />
        <HibpField />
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
    const pending = clientFor(field(form, "mode"), hibpOf(form)).completeReset({ ...link, newPassword: field(form, "password") });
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
          <NewPasswordField
            name="password"
            label="New password"
            client={(form) => clientFor(form === null ? "" : field(form, "mode"), hibpOf(form))}
          />
          <ModeField />
          <HibpField />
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
    const pending = clientFor("", hibpOf(form)).changePassword({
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
      <NewPasswordField name="new" label="New password" client={(form) => clientFor("", hibpOf(form))} />
      <HibpField />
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
