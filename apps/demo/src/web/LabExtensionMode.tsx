/**
 * The second half of the attack lab's phishing panel (SPEC §14 panel 5, S27, D-078): the same
 * attack against extension mode (SPEC §13.3).
 *
 * Everything here logs in at `/unsaid-strict`, the demo's own deployment with
 * `requireOriginBinding: true`. Three attempts, side by side:
 *
 * 1. The victim logs in on the real origin with the extension: the extension binds the proof to
 *    `origin:<this origin>` and the server accepts it.
 * 2. The same login with the page's own client (no extension): its proof is `web-unbound`, which
 *    this server refuses.
 * 3. A fake login page in a real iframe on **another origin** (`http://127.0.0.1:<port>`, served by
 *    the demo itself). The victim's extension binds the proof made there to *that* origin. The fake
 *    page relays the real site's API through the attacker (this page plays the attacker's relay),
 *    which even rewrites `client_binding` to the real origin's so it passes the accept set; the
 *    server then builds the transcript with its own origin and the proof does not verify: 401.
 *    An OPAQUE account relays successfully: OPAQUE logins carry no client binding (D-063, D-078).
 *
 * The fake page also sees the typed password, like any phishing page (SPEC §2.2): the binding makes
 * the *proof* useless elsewhere, not the password. The relay forwards only the four login paths.
 */

import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { createUnsaidClient, detectUnsaidExtension, extensionWorker, type UnsaidClient } from "@unsaid/client";
import { unsaidWasm } from "virtual:unsaid-wasm-pin";

import { DEMO_REALM, UNSAID_STRICT_BASE } from "../shared/config";
import { describeUnsaid, StatusLine, type Status } from "./lab-common";

/** `GET /lab/config`. */
interface LabConfig {
  readonly realOrigin: string;
  readonly phishOrigin: string | null;
}

async function labConfig(): Promise<LabConfig> {
  const res = await fetch("/lab/config", { cache: "no-store" });
  const body = (await res.json()) as { realOrigin?: unknown; phishOrigin?: unknown };
  if (typeof body.realOrigin !== "string") throw new Error("bad /lab/config");
  return { realOrigin: body.realOrigin, phishOrigin: typeof body.phishOrigin === "string" ? body.phishOrigin : null };
}

/** The only paths the attacker's relay forwards. */
const RELAYED = new Set(["/login/start", "/login/finish", "/opaque/login/start", "/opaque/login/finish"].map((p) => UNSAID_STRICT_BASE + p));

/** Frame → relay. */
interface RelayRequest {
  readonly kind: "unsaid-lab-relay";
  readonly id: number;
  readonly path: string;
  readonly body: string;
}

/** Relay → frame. */
interface RelayResponse {
  readonly kind: "unsaid-lab-relay-response";
  readonly id: number;
  readonly status: number;
  readonly body: string;
}

/** One relayed `login/finish`, as the lab shows it. */
interface RelayEntry {
  readonly path: string;
  /** The `client_binding` the victim's extension put into the proof (absent for OPAQUE). */
  readonly madeWith: string | null;
  /** What the relay forwarded to the real site. */
  readonly forwarded: string | null;
  readonly status: number;
}

function isRelayRequest(v: unknown): v is RelayRequest {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return r["kind"] === "unsaid-lab-relay" && typeof r["id"] === "number" && typeof r["path"] === "string" && typeof r["body"] === "string";
}

/** The extension-mode half of panel 5. */
export function ExtensionModeHalf(): ReactNode {
  const [binding, setBinding] = useState<string | null | undefined>(undefined);
  const [config, setConfig] = useState<LabConfig | null>(null);
  const [extStatus, setExtStatus] = useState<Status>({ kind: "idle" });
  const [plainStatus, setPlainStatus] = useState<Status>({ kind: "idle" });
  const [relayStatus, setRelayStatus] = useState<Status>({ kind: "idle" });
  const [relayLog, setRelayLog] = useState<RelayEntry[]>([]);
  const frame = useRef<HTMLIFrameElement>(null);

  useEffect(() => {
    let live = true;
    void detectUnsaidExtension({ timeoutMs: 1_500 }).then((b) => live && setBinding(b));
    void labConfig().then(
      (c) => live && setConfig(c),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, []);

  // The attacker's relay: forwards the fake page's API calls to the real site.
  useEffect(() => {
    const phishOrigin = config?.phishOrigin;
    if (phishOrigin === null || phishOrigin === undefined) return;
    const realBinding = `origin:${window.location.origin}`;
    const onMessage = (event: MessageEvent): void => {
      if (event.origin !== phishOrigin || event.source !== frame.current?.contentWindow) return;
      const req: unknown = event.data;
      if (!isRelayRequest(req) || !RELAYED.has(req.path)) return;
      void (async () => {
        let body = req.body;
        let madeWith: string | null = null;
        const finish = req.path.endsWith("/login/finish");
        if (finish && !req.path.includes("/opaque/")) {
          // The attacker swaps the phishing origin's binding for the real one, to pass the accept set.
          let parsed: Record<string, unknown> = {};
          try {
            parsed = JSON.parse(body) as Record<string, unknown>;
          } catch {
            // Forwarded as is; the real site answers 400.
          }
          madeWith = typeof parsed["client_binding"] === "string" ? parsed["client_binding"] : "web-unbound";
          body = JSON.stringify({ ...parsed, client_binding: realBinding });
        }
        if (finish) setRelayStatus({ kind: "busy", text: "Relaying the victim's proof to the real site…" });
        let status = 0;
        let text = "";
        try {
          const res = await fetch(req.path, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body,
            credentials: "same-origin",
            cache: "no-store",
          });
          status = res.status;
          text = await res.text();
        } catch {
          status = 0;
        }
        if (finish) {
          const opaque = req.path.includes("/opaque/");
          setRelayLog((log) => [...log, { path: req.path, madeWith, forwarded: opaque ? null : realBinding, status }]);
          setRelayStatus(
            status === 200
              ? opaque
                ? { kind: "error", text: "200: logged in as the victim. OPAQUE logins carry no client binding (D-063): extension mode does not bind them." }
                : { kind: "error", text: "200: logged in as the victim." }
              : status === 401
                ? { kind: "ok", text: "401: refused. The proof was bound to the phishing origin; the real site checks it against its own origin." }
                : { kind: "ok", text: `${status}: not logged in.` },
          );
        }
        const answer: RelayResponse = { kind: "unsaid-lab-relay-response", id: req.id, status, body: text };
        frame.current?.contentWindow?.postMessage(answer, phishOrigin);
      })();
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [config]);

  const credentials = (e: FormEvent<HTMLFormElement>): { username: string; password: string } => {
    const data = new FormData(e.currentTarget);
    const text = (name: string): string => {
      const v = data.get(name);
      return typeof v === "string" ? v : "";
    };
    return { username: text("username"), password: text("password") };
  };

  /** Logs in at the strict deployment with `client`, then closes it. */
  const attempt = async (client: UnsaidClient, username: string, password: string): Promise<{ in: boolean; text: string }> => {
    try {
      const r = await client.login({ username, password });
      return r.status === "ok"
        ? { in: true, text: "Logged in." }
        : { in: true, text: "Primary authentication succeeded; a second factor would have been asked for." };
    } catch (err) {
      return { in: false, text: `Not logged in: ${describeUnsaid(err)}` };
    } finally {
      client.close();
    }
  };

  const onExtension = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    const { username, password } = credentials(e);
    e.currentTarget.reset();
    setExtStatus({ kind: "busy", text: "Logging in with the extension…" });
    setPlainStatus({ kind: "busy", text: "Logging in with the page's own client…" });
    const ext = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_STRICT_BASE, worker: () => extensionWorker() });
    const x = await attempt(ext, username, password);
    setExtStatus({ kind: x.in ? "ok" : "error", text: x.text });
    const plain = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_STRICT_BASE, wasm: unsaidWasm });
    const p = await attempt(plain, username, password);
    // Here a refusal is the expected outcome (green), and a login the surprising one.
    setPlainStatus(
      !p.in
        ? { kind: "ok", text: `${p.text} A web-unbound proof is refused: this deployment requires origin binding.` }
        : { kind: "error", text: `${p.text} (An OPAQUE account: OPAQUE logins carry no client binding, D-063.)` },
    );
  };

  const checking = binding === undefined;
  return (
    <div className="lab-side" data-testid="phish-extension">
      <h3>Same, with extension mode</h3>
      <p>
        In extension mode the browser extension, not the page, puts the page's origin into the proof (the
        <code> client-binding</code> of SPEC §8.1, §13.3). A proof made on the phishing page is bound to the phishing
        origin, so the real site rejects it (Schnorr accounts; OPAQUE logins carry no binding): ✅ proof unusable at
        the real site; password still exposed to the phishing page (SPEC §2.2). The binding stops the page from relaying its proof, not from keeping the password, which works
        at the real site like any password. The attempts below log in at <code>{UNSAID_STRICT_BASE}</code>, this demo
        with <code>requireOriginBinding: true</code>.
      </p>
      {checking ? (
        <p className="note">Looking for the Unsaid extension…</p>
      ) : binding === null ? (
        <p className="note" data-testid="ext-missing">
          Extension not detected. Build it with <code>pnpm --filter @unsaid/extension build</code>, load{" "}
          <code>extension/dist</code> in Chrome (chrome://extensions → Developer mode → Load unpacked), then reload
          this page.
        </p>
      ) : (
        <>
          <p className="note" data-testid="ext-binding">
            Extension found. On this page it binds proofs to <code>{binding}</code>.
          </p>
          <h4>1–2. The victim at the real site</h4>
          <form aria-label="Extension login" onSubmit={(e) => void onExtension(e)}>
            <label>
              Username
              <input name="username" autoComplete="off" required />
            </label>
            <label>
              Password
              <input name="password" type="password" autoComplete="off" required />
            </label>
            <button type="submit">Log in with the extension, then without it</button>
          </form>
          <p className="note">With the extension (bound to this origin):</p>
          <div data-testid="ext-real">
            <StatusLine status={extStatus} />
          </div>
          <p className="note">The page's own client (web-unbound):</p>
          <div data-testid="ext-plain">
            <StatusLine status={plainStatus} />
          </div>
          <p className="note">
            Requiring the binding refuses proofs made by a page's own copy of the client. It is not a secret, though:
            someone who has the password can compute a proof with this origin's binding in their own code, which is why
            the plain-web half above still applies.
          </p>

          <h4>3. A fake page on another origin, relayed by the attacker</h4>
          <p className="note">
            In a real deployment the extension runs only on the site's own origins, so it would not run on this fake
            page at all. The lab build includes this origin to show what the binding does to a relayed proof.
          </p>
          {config?.phishOrigin === null || config === null ? (
            <p className="note">This deployment has no second origin for the fake page (UNSAID_LAB_PHISH_PORT).</p>
          ) : (
            <>
              <div className="fake-browser">
                <div className="fake-address" aria-label="Address bar of the fake page (extension mode)">
                  <span data-testid="ext-phish-origin">{config.phishOrigin}/lab/phish-frame</span>
                </div>
                <iframe
                  ref={frame}
                  title="Fake login on another origin"
                  src={`${config.phishOrigin}/lab/phish-frame`}
                  className="phish-frame"
                />
              </div>
              <p className="note">The attacker's relay (this page) forwards the fake page's calls to the real site:</p>
              <div data-testid="ext-relay">
                <StatusLine status={relayStatus} />
              </div>
              {relayLog.length > 0 && (
                <pre data-testid="ext-relay-log">
                  {relayLog
                    .map((r) =>
                      r.forwarded === null
                        ? `${r.path}: OPAQUE, no binding → ${r.status}`
                        : `${r.path}\n  proof bound to: ${r.madeWith ?? ""}\n  relay claims:   ${r.forwarded}\n  real site:      ${r.status}`,
                    )
                    .join("\n")}
                </pre>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}

/**
 * The fake login page inside the iframe, on the phishing origin. It has no access to the real
 * site (its POSTs fail the `Origin` check), so it relays every call through the attacker (the
 * parent page). The proof itself comes from the victim's extension, which binds it to this origin.
 */
export function PhishFrame(): ReactNode {
  const [config, setConfig] = useState<LabConfig | null>(null);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const [captured, setCaptured] = useState<string | null>(null);

  useEffect(() => {
    void labConfig().then(setConfig, () => undefined);
  }, []);

  const onSubmit = async (e: FormEvent<HTMLFormElement>): Promise<void> => {
    e.preventDefault();
    if (config === null || window.parent === window) return;
    const parentOrigin = config.realOrigin;
    const data = new FormData(e.currentTarget);
    const username = String(data.get("username") ?? "");
    const password = String(data.get("password") ?? "");
    e.currentTarget.reset();
    // A phishing page sees what is typed into it; the extension cannot change that (SPEC §2.2).
    setCaptured(username);
    let nextId = 1;
    const relayFetch = (input: string, init: RequestInit): Promise<Response> =>
      new Promise((resolve, reject) => {
        const id = nextId++;
        const onAnswer = (event: MessageEvent): void => {
          if (event.origin !== parentOrigin || event.source !== window.parent) return;
          const a = event.data as Partial<RelayResponse> | null;
          if (a?.kind !== "unsaid-lab-relay-response" || a.id !== id) return;
          window.removeEventListener("message", onAnswer);
          if (a.status === 0 || typeof a.status !== "number") reject(new TypeError("relay failed"));
          else resolve(new Response(a.body ?? "", { status: a.status, headers: { "Content-Type": "application/json" } }));
        };
        window.addEventListener("message", onAnswer);
        const req: RelayRequest = { kind: "unsaid-lab-relay", id, path: input, body: typeof init.body === "string" ? init.body : "" };
        window.parent.postMessage(req, parentOrigin);
      });
    setStatus({ kind: "busy", text: "Logging in…" });
    const client = createUnsaidClient({
      realm: DEMO_REALM,
      baseUrl: UNSAID_STRICT_BASE,
      worker: () => extensionWorker(),
      fetch: relayFetch,
    });
    try {
      await client.login({ username, password });
      setStatus({ kind: "error", text: "Logged in (through the relay)." });
    } catch (err) {
      setStatus({ kind: "ok", text: `Not logged in: ${describeUnsaid(err)}` });
    } finally {
      client.close();
    }
  };

  return (
    <div className="phish-frame-page">
      <h3>Unsaid demo · Log in</h3>
      <p className="note" data-testid="frame-origin">
        This page: {window.location.origin}
      </p>
      <form aria-label="Fake login (extension mode)" onSubmit={(e) => void onSubmit(e)}>
        <label>
          Username
          <input name="username" autoComplete="off" required />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="off" required />
        </label>
        <button type="submit" disabled={config === null}>
          Log in
        </button>
      </form>
      <div data-testid="frame-status">
        <StatusLine status={status} />
      </div>
      {captured !== null && (
        <p className="note" data-testid="frame-captured">
          The fake page also has the password typed for “{captured}”: the binding protects the proof, not the password.
        </p>
      )}
    </div>
  );
}
