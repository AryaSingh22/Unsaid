/**
 * `/lab`: the attack lab shell (SPEC §14, S22). Two logins side by side: a "legacy" site (bcrypt
 * on the server, the password sent in the request body) and Unsaid (a Schnorr proof, Mode 1).
 * Below them, the network inspector (panel 1) shows every register and login request body of
 * both, exactly as sent (`wire-tap.ts`). The later panels (replay, breach, nonce reuse, phishing)
 * come in S23 and S24.
 *
 * As on the other pages, passwords are read from the form on submit and never put in React state.
 * The legacy body in the inspector does show the password: that is what the panel demonstrates.
 */

import { useEffect, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { createUnsaidClient, isUnsaidClientError } from "@unsaid/client";

import { DEMO_REALM, LEGACY_BASE, UNSAID_BASE } from "../shared/config";
import { clearWire, setTapEnabled, subscribeWire, wireRecords, type WireRecord, type WireSide } from "./wire-tap";

/** The lab's Unsaid client: registers Schnorr accounts, logs in any kind. */
const unsaid = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_BASE });

type Status = { kind: "idle" } | { kind: "busy"; text: string } | { kind: "ok"; text: string } | { kind: "error"; text: string };

type Action = "register" | "login";

function StatusLine({ status }: { status: Status }): ReactNode {
  if (status.kind === "idle") return null;
  return (
    <p role="status" data-testid="status" className={status.kind === "busy" ? "note" : status.kind}>
      {status.text}
    </p>
  );
}

/** Reads the username and password of a submitted lab form, and which button submitted it. */
function submitted(e: FormEvent<HTMLFormElement>): { action: Action; username: string; password: string } {
  const data = new FormData(e.currentTarget);
  const submitter = (e.nativeEvent as SubmitEvent).submitter;
  const text = (name: string): string => {
    const v = data.get(name);
    return typeof v === "string" ? v : "";
  };
  return {
    action: submitter instanceof HTMLButtonElement && submitter.value === "register" ? "register" : "login",
    username: text("username"),
    password: text("password"),
  };
}

/** A user-facing message for a failed Unsaid call. Never includes input values. */
function describeUnsaid(e: unknown): string {
  if (!isUnsaidClientError(e)) return "Something went wrong.";
  switch (e.code) {
    case "invalid_credentials":
      return "Wrong username or password.";
    case "rate_limited":
      return "Too many attempts. Try again later.";
    case "network_error":
      return "Could not reach the server.";
    default:
      return `Failed: ${e.code}`;
  }
}

/** POSTs `{username, password}` to the legacy site, as a typical login form does. */
async function legacyPost(action: Action, username: string, password: string): Promise<number> {
  const res = await fetch(`${LEGACY_BASE}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  return res.status;
}

function legacyMessage(action: Action, status: number): Status {
  if (status === 200) {
    return action === "register"
      ? { kind: "ok", text: "Registered. The server stored a bcrypt hash of the password it received." }
      : { kind: "ok", text: "Logged in. The server compared the password it received with its bcrypt hash." };
  }
  switch (status) {
    case 401:
      return { kind: "error", text: "Wrong username or password." };
    case 409:
      return { kind: "error", text: "That username is taken." };
    case 429:
      return { kind: "error", text: "The server is busy. Try again in a second." };
    case 400:
      return { kind: "error", text: "The server refused the request (password over 72 bytes?)." };
    default:
      return { kind: "error", text: "The server refused the request." };
  }
}

/** The username and password fields with the two buttons, shared by both sides. */
function LoginForm(props: {
  label: string;
  status: Status;
  onSubmit: (e: FormEvent<HTMLFormElement>) => Promise<void>;
}): ReactNode {
  return (
    <form aria-label={props.label} onSubmit={(e) => void props.onSubmit(e)}>
      <label>
        Username
        <input name="username" autoComplete="off" required />
      </label>
      <label>
        Password
        <input name="password" type="password" autoComplete="off" required />
      </label>
      <div className="buttons">
        <button type="submit" value="register" disabled={props.status.kind === "busy"}>
          Register
        </button>
        <button type="submit" value="login" disabled={props.status.kind === "busy"}>
          Log in
        </button>
      </div>
      <StatusLine status={props.status} />
    </form>
  );
}

function LegacyPanel(): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const { action, username, password } = submitted(e);
    const pending = legacyPost(action, username, password);
    e.currentTarget.reset();
    setStatus({ kind: "busy", text: "Sending the password to the server…" });
    try {
      setStatus(legacyMessage(action, await pending));
    } catch {
      setStatus({ kind: "error", text: "Could not reach the server." });
    }
  };
  return (
    <div className="lab-side legacy" data-testid="lab-legacy">
      <h2>Legacy</h2>
      <p className="note">bcrypt on the server. The password is sent with every login.</p>
      <LoginForm label="Legacy login" status={status} onSubmit={onSubmit} />
    </div>
  );
}

/** A throwaway address for a lab registration: the lab asks only for a name and a password. */
function labEmail(): string {
  const id = crypto.getRandomValues(new Uint8Array(6)).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");
  return `lab-${id}@example.com`;
}

function UnsaidPanel(): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const { action, username, password } = submitted(e);
    const pending =
      action === "register"
        ? unsaid.register({ username, email: labEmail(), password }).then(() => "registered" as const)
        : unsaid.login({ username, password }).then((r) => r.status);
    e.currentTarget.reset();
    setStatus({
      kind: "busy",
      text: action === "register" ? "Deriving the key (Argon2id in a Web Worker)…" : "Proving the password…",
    });
    try {
      const result = await pending;
      setStatus(
        result === "registered"
          ? {
              kind: "ok",
              text: "Registered. The server stored a public key. (Activated at once only with the throwaway in-memory database.)",
            }
          : result === "ok"
            ? { kind: "ok", text: "Logged in. The server checked a proof and never saw the password." }
            : { kind: "error", text: "A second factor is required (not part of this demo)." },
      );
    } catch (err) {
      setStatus({ kind: "error", text: describeUnsaid(err) });
    }
  };
  return (
    <div className="lab-side unsaid" data-testid="lab-unsaid">
      <h2>Unsaid</h2>
      <p className="note">A zero-knowledge proof (Schnorr, Mode 1). The password stays in the browser.</p>
      <LoginForm label="Unsaid login" status={status} onSubmit={onSubmit} />
    </div>
  );
}

/** The top-level field names of a JSON body, or `null` if it is not a JSON object. */
function jsonKeys(body: string): string[] | null {
  try {
    const v: unknown = JSON.parse(body);
    return typeof v === "object" && v !== null && !Array.isArray(v) ? Object.keys(v) : null;
  } catch {
    return null;
  }
}

/** What the inspector says about a body, from its field names alone. */
function verdict(r: WireRecord): { cls: "error" | "ok" | "note"; text: string } {
  const keys = jsonKeys(r.body) ?? [];
  if (keys.includes("password")) {
    return { cls: "error", text: "The password, in plaintext. The server, and anything that can read this body, learns it." };
  }
  if (keys.includes("commitment") && keys.includes("response")) {
    return {
      cls: "ok",
      text: "A Schnorr proof: commitment and response, fresh for this login's challenge. No password, no password hash.",
    };
  }
  if (keys.includes("public_key")) {
    return { cls: "ok", text: "A public key derived from the password. The password itself is not here." };
  }
  if (r.path.endsWith("/start")) return { cls: "note", text: "Asks for a challenge. No secret is sent." };
  return { cls: "note", text: "No password field." };
}

function WireEntry({ record }: { record: WireRecord }): ReactNode {
  const v = verdict(record);
  return (
    <li className="wire-entry" data-testid="wire-entry" data-path={record.path}>
      <div className="wire-head">
        <code>
          {record.method} {record.path}
        </code>
        <span className="note"> → {record.status ?? "…"}</span>
      </div>
      <pre data-testid="wire-body">{record.body}</pre>
      <p className={`wire-verdict ${v.cls}`}>{v.text}</p>
    </li>
  );
}

function WireColumn({ side, records }: { side: WireSide; records: readonly WireRecord[] }): ReactNode {
  const mine = records.filter((r) => r.side === side);
  return (
    <div className="lab-side" data-testid={`inspector-${side}`}>
      <h3>{side === "legacy" ? "Legacy requests" : "Unsaid requests"}</h3>
      {mine.length === 0 ? (
        <p className="note">Nothing sent yet.</p>
      ) : (
        <ol className="wire-list">
          {mine.map((r) => (
            <WireEntry key={r.id} record={r} />
          ))}
        </ol>
      )}
    </div>
  );
}

/** Panel 1: every register and login request body of both sides, exactly as sent. */
function Inspector(): ReactNode {
  const records = useSyncExternalStore(subscribeWire, wireRecords);
  return (
    <section className="inspector" aria-label="Network inspector">
      <div className="inspector-head">
        <h2>Network inspector</h2>
        <button type="button" onClick={clearWire} disabled={records.length === 0}>
          Clear
        </button>
      </div>
      <p className="note">
        The exact request bodies this page sent (recorded from inside the page, before they leave). Only the
        register and login endpoints are recorded, and only while this page is open.
      </p>
      <div className="lab-columns">
        <WireColumn side="legacy" records={records} />
        <WireColumn side="unsaid" records={records} />
      </div>
    </section>
  );
}

/** The `/lab` page. */
export function Lab(): ReactNode {
  useEffect(() => {
    setTapEnabled(true);
    return () => {
      setTapEnabled(false);
      clearWire();
    };
  }, []);
  return (
    <section className="lab">
      <h1>Attack lab</h1>
      <p>
        The same login done two ways. Register a username and password on both sides, log in on both, and compare
        what each one sends to the server.
      </p>
      <div className="lab-columns">
        <LegacyPanel />
        <UnsaidPanel />
      </div>
      <Inspector />
    </section>
  );
}
