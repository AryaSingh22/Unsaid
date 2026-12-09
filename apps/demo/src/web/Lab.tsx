/**
 * `/lab`: the attack lab (SPEC §14, S22, S23). Two logins side by side: a "legacy" site (bcrypt
 * on the server, the password sent in the request body) and Unsaid (a Schnorr proof, Mode 1, or
 * OPAQUE, Mode 3, picked at registration). Below them, the network inspector (panel 1) shows every
 * register and login request body of both, exactly as sent (`wire-tap.ts`); then the replay
 * (panel 2) and breach + dictionary attack (panel 3) panels (`LabAttacks.tsx`), nonce reuse
 * (panel 4, `LabNonceReuse.tsx`, with the `insecure-demo` build) and phishing (panel 5,
 * `LabPhishing.tsx`), S24.
 *
 * As on the other pages, passwords are read from the form on submit and never put in React state.
 * The legacy body in the inspector does show the password: that is what the panel demonstrates.
 */

import { useEffect, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";

import { BreachPanel, ReplayPanel } from "./LabAttacks";
import { NonceReusePanel } from "./LabNonceReuse";
import { PhishingPanel } from "./LabPhishing";
import { clientFor, describeUnsaid, labEmail, legacyPost, StatusLine, type Action, type LabMode, type Status } from "./lab-common";
import { clearWire, setTapEnabled, subscribeWire, wireRecords, type WireRecord, type WireSide } from "./wire-tap";

/** Reads the username, password and mode of a submitted lab form, and which button submitted it. */
function submitted(e: FormEvent<HTMLFormElement>): { action: Action; username: string; password: string; mode: LabMode } {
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
    mode: text("mode") === "opaque-v1" ? "opaque-v1" : "schnorr-v1",
  };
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
  /** Extra fields after the password (the Unsaid side's mode). */
  children?: ReactNode;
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
      {props.children}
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

function UnsaidPanel(): ReactNode {
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const { action, username, password, mode } = submitted(e);
    // Either client logs in either kind of account; the mode only picks what `register` creates.
    const client = clientFor(mode);
    const pending =
      action === "register"
        ? client.register({ username, email: labEmail(), password }).then(() => "registered" as const)
        : client.login({ username, password }).then((r) => r.status);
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
              text: `Registered. The server stored ${mode === "opaque-v1" ? "an OPAQUE record" : "a public key"}. Lab accounts are activated at once unless the demo runs with auto-activation off (docs/demo.md).`,
            }
          : result === "ok"
            ? { kind: "ok", text: "Logged in. The server checked the login and never saw the password." }
            : { kind: "error", text: "A second factor is required (not part of this demo)." },
      );
    } catch (err) {
      setStatus({ kind: "error", text: describeUnsaid(err) });
    }
  };
  return (
    <div className="lab-side unsaid" data-testid="lab-unsaid">
      <h2>Unsaid</h2>
      <p className="note">
        A zero-knowledge proof (Schnorr, Mode 1) or OPAQUE (Mode 3). The password stays in the browser.
      </p>
      <LoginForm label="Unsaid login" status={status} onSubmit={onSubmit}>
        <label>
          Mode (for Register)
          <select name="mode" defaultValue="schnorr-v1">
            <option value="schnorr-v1">Schnorr proof (Mode 1)</option>
            <option value="opaque-v1">OPAQUE (Mode 3)</option>
          </select>
        </label>
      </LoginForm>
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

/**
 * What the inspector says about a body, from its field names alone. The Mode 1 bodies carry SPEC
 * §2.2's ⚠️ row (a recording is a guessing oracle) and are styled `warn`, not `ok` (R5 I1).
 */
function verdict(r: WireRecord): { cls: "error" | "warn" | "ok" | "note"; text: string } {
  const keys = jsonKeys(r.body) ?? [];
  if (keys.includes("password")) {
    return { cls: "error", text: "The password, in plaintext. The server, and anything that can read this body, learns it." };
  }
  if (keys.includes("commitment") && keys.includes("response")) {
    return {
      cls: "warn",
      text:
        "A Schnorr proof: commitment and response, fresh for this login's challenge. No password is sent. " +
        "⚠️ Modes 1/2: a recorded login, together with its challenge, lets an attacker test password guesses " +
        "offline, as a stolen database record does (SPEC §2.2). Mode 3 does not have this problem.",
    };
  }
  if (keys.includes("public_key")) {
    return {
      cls: "warn",
      text:
        "A public key derived from the password. The password itself is not here. ⚠️ Like a strong password " +
        "hash: whoever records or steals it can test guesses offline (see the breach panel).",
    };
  }
  // OPAQUE (Mode 3) bodies, by path (R5 M1).
  if (r.path.endsWith("/opaque/login/start") || r.path.endsWith("/opaque/register/start")) {
    return {
      cls: "note",
      text: "A blinded value derived from the password; it reveals nothing without the server's OPRF key.",
    };
  }
  if (r.path.endsWith("/opaque/login/finish")) {
    return {
      cls: "ok",
      text: "The key exchange's final message. No password is sent. ✅ Mode 3: a recording is not a guessing oracle (SPEC §2.2).",
    };
  }
  if (r.path.endsWith("/opaque/register/finish")) {
    return {
      cls: "note",
      text:
        "The OPAQUE registration record (an encrypted envelope and a public key). Testing a guess against it needs the " +
        "server's OPRF key, which is not in the database (see the breach panel).",
    };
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
        what each one sends to the server. Logging in here, and the nonce-reuse and phishing panels below, replace this
        browser's demo session with the account they log in as.
      </p>
      <p className="lab-warning" role="note" data-testid="lab-throwaway-warning">
        ⚠️ Use a made-up password, not one you use anywhere else. Every account created here can be downloaded by
        anyone visiting this demo (see <em>Breach + dictionary attack</em> below) and tested against guesses, and the legacy side shows the
        password on screen.
      </p>
      <details className="lab-terms" data-testid="lab-terms">
        <summary>Terms used on this page</summary>
        <dl>
          <dt>Mode 1/2 (Schnorr)</dt>
          <dd>
            The browser turns the password into a secret key <code>x</code> (with Argon2id) and registers only the public key{" "}
            <code>X = x·G</code>. Each login is a zero-knowledge proof of knowing <code>x</code>. Mode 2 is Mode 1 plus the
            server hardening; both send the same messages.
          </dd>
          <dt>Mode 3 (OPAQUE)</dt>
          <dd>
            A standard password protocol (RFC 9807) in which the server also holds a secret key of its own, so a stolen record
            or a recorded login is not enough to test password guesses.
          </dd>
          <dt>ServerSetup, OPRF key</dt>
          <dd>
            The OPAQUE server's long-term secret. It is kept outside the database; without it, OPAQUE records cannot be
            attacked offline.
          </dd>
          <dt>Challenge, transcript</dt>
          <dd>
            Each login starts with a fresh, single-use challenge from the server. The transcript is everything the proof is
            bound to (site, username, challenge and keys), so a proof only fits the login it was made for.
          </dd>
          <dt>Nonce r, c₁ − c₂</dt>
          <dd>
            Each Schnorr proof uses a fresh random number <code>r</code>; <code>c</code> is the proof's challenge value. If{" "}
            <code>r</code> is ever reused, two proofs with different <code>c₁</code>, <code>c₂</code> reveal{" "}
            <code>x = (s₁ − s₂) / (c₁ − c₂)</code>.
          </dd>
        </dl>
      </details>
      <div className="lab-columns">
        <LegacyPanel />
        <UnsaidPanel />
      </div>
      <Inspector />
      <ReplayPanel />
      <BreachPanel />
      <NonceReusePanel />
      <PhishingPanel />
    </section>
  );
}
