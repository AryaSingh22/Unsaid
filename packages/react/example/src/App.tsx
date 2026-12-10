// The React example's pages (S34). Password fields are uncontrolled and read with FormData on
// submit, so no password ever sits in React state; they go straight to `useUnsaid()`'s actions.

import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { parseResetLink, passwordGuidance, passwordIssueOf, type UnsaidClientError } from "@unsaid/client";
import { useUnsaid } from "@unsaid/react";

interface Me {
  userId: string;
}

/** A form's text field by name. */
function field(form: HTMLFormElement, name: string): string {
  const v = new FormData(form).get(name);
  return typeof v === "string" ? v : "";
}

/** Words an error for the page: password guidance where it applies, else the stable code. */
function describe(error: UnsaidClientError): string {
  const issue = passwordIssueOf(error);
  if (issue !== undefined) return passwordGuidance(issue);
  switch (error.code) {
    case "invalid_credentials":
      return "Wrong username or password, or the link has expired.";
    case "rate_limited":
      return `Too many attempts. Try again${error.retryAfter === undefined ? " later" : ` in ${error.retryAfter} s`}.`;
    default:
      return `Something went wrong (${error.code}).`;
  }
}

function Status(): ReactNode {
  const { pending, error } = useUnsaid();
  if (pending) return <p role="status">Working…</p>;
  if (error !== null) return <p role="alert">{describe(error)}</p>;
  return null;
}

function RegisterForm({ onDone }: { onDone(msg: string): void }): ReactNode {
  const { register, pending } = useUnsaid();
  const submit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const r = await register({ username: field(form, "username"), email: field(form, "email"), password: field(form, "password") });
    if (r !== null) {
      form.reset();
      onDone("Check your email for the verification link (the dev inbox below).");
    }
  };
  return (
    <form onSubmit={(e) => void submit(e)} aria-label="Register">
      <h2>Register</h2>
      <input name="username" placeholder="username" autoComplete="username" required />
      <input name="email" type="email" placeholder="email" autoComplete="email" required />
      <input name="password" type="password" placeholder="password" autoComplete="new-password" required />
      <button disabled={pending}>Register</button>
    </form>
  );
}

function LoginForm({ onLogin }: { onLogin(): void }): ReactNode {
  const { login, pending } = useUnsaid();
  const submit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const r = await login({ username: field(form, "username"), password: field(form, "password") });
    form.reset();
    if (r?.status === "ok") onLogin();
  };
  return (
    <form onSubmit={(e) => void submit(e)} aria-label="Log in">
      <h2>Log in</h2>
      <input name="username" placeholder="username" autoComplete="username" required />
      <input name="password" type="password" placeholder="password" autoComplete="current-password" required />
      <button disabled={pending}>Log in</button>
    </form>
  );
}

function Account({ me, onLogout }: { me: Me; onLogout(): void }): ReactNode {
  const { changePassword, pending } = useUnsaid();
  const [note, setNote] = useState("");
  const change = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const r = await changePassword({ oldPassword: field(form, "old"), newPassword: field(form, "new") });
    form.reset();
    if (r !== null) setNote("Password changed. Every other session has ended.");
  };
  const logout = async (): Promise<void> => {
    await fetch("/api/logout", { method: "POST", credentials: "same-origin" });
    onLogout();
  };
  return (
    <section aria-label="Account">
      <h2>Signed in</h2>
      <p>
        <code data-testid="user-id">{me.userId}</code> (from <code>GET /api/me</code>, checked by passport-unsaid)
      </p>
      <form onSubmit={(e) => void change(e)} aria-label="Change password">
        <input name="old" type="password" placeholder="current password" autoComplete="current-password" required />
        <input name="new" type="password" placeholder="new password" autoComplete="new-password" required />
        <button disabled={pending}>Change password</button>
      </form>
      {note !== "" && <p>{note}</p>}
      <button onClick={() => void logout()}>Log out</button>
    </section>
  );
}

function ResetRequest(): ReactNode {
  const { requestReset, pending } = useUnsaid();
  const [sent, setSent] = useState(false);
  const submit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    if ((await requestReset({ email: field(e.currentTarget, "email") })) !== null) setSent(true);
  };
  return (
    <form onSubmit={(e) => void submit(e)} aria-label="Forgot password">
      <h2>Forgot password</h2>
      <input name="email" type="email" placeholder="email" required />
      <button disabled={pending}>Send reset link</button>
      {sent && <p>If that address has an account, a link is on its way.</p>}
    </form>
  );
}

/** `/verify#t=<token>`: activates the account (SPEC §9.1). `@unsaid/client` has no verify call. */
function VerifyPage(): ReactNode {
  const [state, setState] = useState<"working" | "ok" | "failed">("working");
  useEffect(() => {
    const token = new URLSearchParams(location.hash.slice(1)).get("t");
    history.replaceState(null, "", "/verify"); // keep the token out of history
    if (token === null) {
      setState("failed");
      return;
    }
    void fetch("/unsaid/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    }).then((r) => setState(r.ok ? "ok" : "failed"));
  }, []);
  if (state === "working") return <p role="status">Verifying…</p>;
  return state === "ok" ? (
    <p>
      Email verified. <a href="/">Log in</a>.
    </p>
  ) : (
    <p role="alert">This link is invalid, used or expired.</p>
  );
}

/** `/reset#t=<token>&u=<username>`: sets a new password (SPEC §9.4, D-052). */
function ResetPage(): ReactNode {
  const { completeReset, pending } = useUnsaid();
  const [link] = useState(() => parseResetLink(location.hash));
  const [done, setDone] = useState(false);
  useEffect(() => history.replaceState(null, "", "/reset"), []);
  if (link === null) return <p role="alert">This reset link is malformed.</p>;
  const submit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const form = e.currentTarget;
    const r = await completeReset({ ...link, newPassword: field(form, "new") });
    form.reset();
    if (r !== null) setDone(true);
  };
  if (done) {
    return (
      <p>
        Password set. <a href="/">Log in</a>.
      </p>
    );
  }
  return (
    <form onSubmit={(e) => void submit(e)} aria-label="Reset password">
      <h2>New password for {link.username}</h2>
      <input name="new" type="password" placeholder="new password" autoComplete="new-password" required />
      <button disabled={pending}>Set password</button>
    </form>
  );
}

interface Mail {
  kind: string;
  to: string;
  link?: string;
}

/** The example server's dev inbox (local development only: it hands out every mailed link). */
function DevInbox(): ReactNode {
  const [mails, setMails] = useState<Mail[]>([]);
  const load = useCallback(() => {
    void fetch("/dev/inbox")
      .then((r) => (r.ok ? (r.json() as Promise<Mail[]>) : []))
      .then(setMails);
  }, []);
  useEffect(load, [load]);
  return (
    <section aria-label="Dev inbox">
      <h2>
        Dev inbox <button onClick={load}>Refresh</button>
      </h2>
      <ul>
        {mails.map((m, i) => (
          <li key={i}>
            {m.kind} → {m.to} {m.link !== undefined && <a href={m.link.replace(/^https?:\/\/[^/]+/, "")}>open link</a>}
          </li>
        ))}
      </ul>
    </section>
  );
}

function Home(): ReactNode {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [note, setNote] = useState("");
  const refresh = useCallback(() => {
    void fetch("/api/me", { credentials: "same-origin" })
      .then((r) => (r.ok ? (r.json() as Promise<{ user: Me }>) : null))
      .then((b) => setMe(b?.user ?? null));
  }, []);
  useEffect(refresh, [refresh]);

  if (me === undefined) return <p role="status">Loading…</p>;
  return (
    <>
      {me !== null ? (
        <Account me={me} onLogout={() => setMe(null)} />
      ) : (
        <>
          <LoginForm onLogin={refresh} />
          <RegisterForm onDone={setNote} />
          <ResetRequest />
          {note !== "" && <p>{note}</p>}
        </>
      )}
      <DevInbox />
    </>
  );
}

export function App(): ReactNode {
  const page = location.pathname === "/verify" ? <VerifyPage /> : location.pathname === "/reset" ? <ResetPage /> : <Home />;
  return (
    <main>
      <h1>Unsaid + React + Passport</h1>
      <p>The password never leaves this page: the browser proves it knows it.</p>
      <Status />
      {page}
    </main>
  );
}
