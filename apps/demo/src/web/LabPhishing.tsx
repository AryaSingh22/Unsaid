/**
 * The attack lab's panel 5: phishing (SPEC §14, S24).
 *
 * A lookalike of this demo's login, framed as if it were on the attacker's own domain. Whatever is
 * typed into it is "captured": the panel shows it in the attacker's log, then uses it at the real
 * site, on both sides: the legacy login, and the ordinary Unsaid client (the attacker runs their own
 * copy of the real client with the stolen password). Both log in: SPEC §2.2, "Phishing page where
 * the user types the password (plain web)": ❌ for every mode.
 *
 * The captured password is put in React state and shown: that is what the panel demonstrates (as
 * the inspector shows the legacy body). It stays in page memory, is never sent anywhere except to
 * the two login endpoints (the Unsaid one receives only a proof), and is dropped with the panel or
 * by "Forget". Use a throwaway lab password.
 *
 * The second half of SPEC §14 panel 5, the same attack against extension mode (the origin bound by
 * the browser, SPEC §13.3), needs the extension and `requireOriginBinding`, which come in S27. Until
 * then the panel says what extension mode will and will not change, worded after SPEC §2.2.
 */

import { useState, type FormEvent, type ReactNode } from "react";

import { describeUnsaid, legacyPost, StatusLine, unsaid, type Status } from "./lab-common";

/** The attacker's lookalike address. */
export const PHISHING_URL = "https://unsaid-dem0-login.example/login";

/** SPEC §2.3, verbatim. */
export const PHISHING_ADVICE =
  "If you type your password into a fake site, that site has your password. Use a password manager (autofill is domain-bound) and a second factor.";

interface Captured {
  username: string;
  password: string;
}

/** Panel 5: a fake login page captures the password, and the attacker uses it at the real site. */
export function PhishingPanel(): ReactNode {
  const [captured, setCaptured] = useState<Captured | null>(null);
  const [unsaidStatus, setUnsaidStatus] = useState<Status>({ kind: "idle" });
  const [legacyStatus, setLegacyStatus] = useState<Status>({ kind: "idle" });
  const busy = unsaidStatus.kind === "busy" || legacyStatus.kind === "busy";

  const onFakeSubmit = (e: FormEvent<HTMLFormElement>): void => {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const text = (name: string): string => {
      const v = data.get(name);
      return typeof v === "string" ? v : "";
    };
    setCaptured({ username: text("username"), password: text("password") });
    setUnsaidStatus({ kind: "idle" });
    setLegacyStatus({ kind: "idle" });
    e.currentTarget.reset();
  };

  const onUse = async (): Promise<void> => {
    if (captured === null) return;
    const { username, password } = captured;
    setUnsaidStatus({ kind: "busy", text: "Running the real Unsaid client with the stolen password…" });
    setLegacyStatus({ kind: "busy", text: "Sending the stolen password to the legacy site…" });
    const legacy = legacyPost("login", username, password).then(
      (status): Status =>
        status === 200
          ? { kind: "error", text: "200: logged in as the victim." }
          : { kind: "ok", text: `${status}: not logged in (no legacy account with this name and password?).` },
      (): Status => ({ kind: "error", text: "Could not reach the server." }),
    );
    try {
      const r = await unsaid.login({ username, password });
      setUnsaidStatus(
        r.status === "ok"
          ? { kind: "error", text: "Logged in as the victim. The server checked a valid proof: it cannot tell who made it." }
          : { kind: "error", text: "Primary authentication succeeded; a second factor would have been asked for." },
      );
    } catch (err) {
      setUnsaidStatus({ kind: "ok", text: `Not logged in: ${describeUnsaid(err)}` });
    }
    setLegacyStatus(await legacy);
  };

  return (
    <section className="lab-panel" aria-label="Phishing">
      <h2>Phishing</h2>
      <p className="note">
        The attacker puts a copy of this demo's login page on their own domain and sends the victim a link. Type a lab
        account's username and password into it (register one above first, on either side or both). Use a throwaway
        password: the attacker's log below shows it. The attacker's login replaces this browser's demo session with
        the phished account.
      </p>

      <div className="lab-columns">
        <div className="fake-browser" data-testid="phish-page">
          <div className="fake-address" aria-label="Address bar of the fake page">
            🔒 <span data-testid="phish-url">{PHISHING_URL}</span>
          </div>
          <div className="fake-content">
            <h3>Unsaid demo · Log in</h3>
            <form aria-label="Fake login" onSubmit={onFakeSubmit}>
              <label>
                Username
                <input name="username" autoComplete="off" required />
              </label>
              <label>
                Password
                <input name="password" type="password" autoComplete="off" required />
              </label>
              <button type="submit">Log in</button>
            </form>
          </div>
        </div>

        <div className="lab-side legacy" data-testid="phish-log">
          <h3>The attacker's log</h3>
          {captured === null ? (
            <p className="note">Nothing captured yet.</p>
          ) : (
            <>
              <pre data-testid="phish-captured">{JSON.stringify(captured, null, 2)}</pre>
              <div className="buttons">
                <button type="button" onClick={() => void onUse()} disabled={busy}>
                  Use it at the real site
                </button>
                <button type="button" onClick={() => setCaptured(null)} disabled={busy}>
                  Forget
                </button>
              </div>
              <p className="note">Unsaid login:</p>
              <div data-testid="phish-unsaid">
                <StatusLine status={unsaidStatus} />
              </div>
              <p className="note">Legacy login:</p>
              <div data-testid="phish-legacy">
                <StatusLine status={legacyStatus} />
              </div>
            </>
          )}
        </div>
      </div>

      <div className="lab-columns">
        <div className="lab-side legacy" data-testid="phish-plain-web">
          <h3>Plain web (this demo): ❌</h3>
          <p>
            Phishing page where the user types the password (plain web): ❌, in every mode, Unsaid included. Unsaid keeps
            the password off the network, out of request logs and out of the server's database; it cannot keep it from the
            page it is typed into. That page has the password, so it can run its own copy of the Unsaid client, and the real server
            sees an ordinary login with a valid proof.
          </p>
          <p data-testid="phish-advice">
            <strong>{PHISHING_ADVICE}</strong>
          </p>
        </div>
        <div className="lab-side" data-testid="phish-extension">
          <h3>Same, with extension mode: comes with S27</h3>
          <p className="note">
            In extension mode the browser extension, not the page, puts the page's origin into the proof (the
            <code> client-binding</code> of SPEC §8.1, §13.3). A proof made on the phishing page is bound to the phishing
            origin, so the real site rejects it: ✅ proof unusable at the real site; password still exposed to the phishing
            page (SPEC §2.2). The binding stops the page from relaying its proof, not from keeping the password, which works
            at the real site like any password. This half of the panel will show the binding mismatch once the extension is
            built (S27).
          </p>
        </div>
      </div>
    </section>
  );
}
