/**
 * The attack lab's panel 4: nonce reuse (SPEC §14, S24, D-072).
 *
 * A victim's client is the `insecure-demo` WebAssembly build (`insecure-wasm.tsx`): every proof uses
 * the same nonce `r`. The victim registers (with the ordinary client, a random password that is
 * never shown) and logs in twice with the buggy build. The panel records what a reader of login
 * traffic sees: each `login/start` answer's `challenge_id` and `nonce`, each `login/finish` body's
 * `commitment` and `response`. Both commitments are the same `R = r·G`.
 *
 * The attacker then takes the victim's public key `X` from the breach dump (panel 3's endpoint),
 * recovers `x = (s₁ − s₂) / (c₁ − c₂)` inside the insecure build (`insecureDemoRecoverKey`), and
 * logs in as the victim with a fresh challenge. `GET /lab/api/me` before and after shows the same user
 * id. `x` is never shown: it stays in a WASM key handle like any derived key, and the panel shows
 * only that `x·G` equals `X` (CLAUDE.md rule 3).
 */

import { useState, type ReactNode } from "react";

import { BREACH_BASE, DEMO_REALM, UNSAID_LAB_BASE } from "../shared/config";
import { parseDump } from "../shared/dump";
import { describeUnsaid, LabStepError, labEmail, randomHex, StatusLine, unsaid, type Status } from "./lab-common";
import {
  INSECURE_DEMO_BUILD_COMMAND,
  INSECURE_DEMO_BUILT,
  INSECURE_DEMO_OPT_IN,
  INSECURE_DEMO_OPTED_IN,
  loadInsecureWasm,
  type InsecureWasm,
} from "./insecure-wasm";

/** What a reader of one login's traffic sees (SPEC §8.4). All public. */
interface Capture {
  challenge_id: string;
  nonce: string;
  commitment: string;
  response: string;
}

interface Victim {
  username: string;
  captures: [Capture, Capture];
  /** `GET /lab/api/me` right after the victim's second login. */
  userId: string | null;
}

interface Attack {
  /** `X` from the breach dump. */
  dumpedKey: string;
  /** `x·G` for the recovered `x`. */
  recoveredKey: string;
  loginStatus: number;
  userId: string | null;
}

/** POSTs JSON the way `@unsaid/client` does and returns the status and parsed body. */
async function postJson(path: string, body: unknown): Promise<{ status: number; body: unknown }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  let parsed: unknown = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed };
}

/** The `login/start` answer fields the prover needs, or an error if the answer is not one. */
function loginStart(v: unknown): { challenge_id: string; nonce: string; salt: string; kdf: unknown; mode: string } {
  const o = typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
  const { challenge_id, nonce, salt, kdf, mode } = o;
  if (typeof challenge_id !== "string" || typeof nonce !== "string" || typeof salt !== "string" || typeof mode !== "string") {
    throw new LabStepError("The server's login/start answer was not a Schnorr challenge.");
  }
  if (mode !== "schnorr-v1") throw new LabStepError("The account is not a Schnorr (Mode 1) account.");
  return { challenge_id, nonce, salt, kdf, mode };
}

/** One Schnorr login with `key`: start, prove, finish. Returns the capture and the finish status. */
async function loginWith(
  w: InsecureWasm,
  username: string,
  key: (start: ReturnType<typeof loginStart>) => ReturnType<InsecureWasm["deriveKeypair"]>,
): Promise<{ capture: Capture; status: number }> {
  const started = await postJson(`${UNSAID_LAB_BASE}/login/start`, { username });
  if (started.status !== 200) throw new LabStepError(`login/start answered ${started.status}.`);
  const start = loginStart(started.body);
  const k = key(start);
  let commitment: string;
  let response: string;
  try {
    const proof = w.prove(k, "login", undefined, DEMO_REALM, username, start.mode, undefined, start.challenge_id, start.nonce);
    commitment = proof.commitment;
    response = proof.response;
    proof.free();
  } finally {
    k.free();
  }
  const finish = await postJson(`${UNSAID_LAB_BASE}/login/finish`, { challenge_id: start.challenge_id, username, commitment, response });
  return { capture: { challenge_id: start.challenge_id, nonce: start.nonce, commitment, response }, status: finish.status };
}

/** `GET /lab/api/me`: the logged-in user id, or `null`. */
async function me(): Promise<string | null> {
  const res = await fetch("/lab/api/me", { credentials: "same-origin", cache: "no-store" });
  if (res.status !== 200) return null;
  const body = (await res.json()) as { userId?: unknown };
  return typeof body.userId === "string" ? body.userId : null;
}

/**
 * The victim: registers with the ordinary client, then logs in twice with the buggy build. The
 * password is random, never shown, and dropped when this returns.
 */
async function victimLogsInTwice(w: InsecureWasm, onStep: (text: string) => void): Promise<Victim> {
  const username = w.normalizeUsername(`nonce-victim-${randomHex(4)}`);
  const password = randomHex(16);
  onStep("Registering the victim (random 32-character password, never shown)…");
  await unsaid.register({ username, email: labEmail(), password });
  const captures: Capture[] = [];
  for (const n of [1, 2]) {
    onStep(`Victim's login ${n} of 2 with the buggy build…`);
    const { capture, status } = await loginWith(w, username, (start) => {
      const pw = w.normalizePassword(password);
      try {
        return w.deriveKeypair(pw, DEMO_REALM, username, start.salt, JSON.stringify(start.kdf));
      } finally {
        pw.free();
      }
    });
    if (status === 401) {
      throw new LabStepError(
        "The victim's login was refused (401): is auto-activation on? Lab accounts must be active at once (docs/demo.md).",
      );
    }
    if (status !== 200) throw new LabStepError(`The victim's login answered ${status}.`);
    captures.push(capture);
  }
  const [a, b] = captures;
  if (a === undefined || b === undefined) throw new LabStepError("The victim's two logins were not both captured.");
  return { username, captures: [a, b], userId: await me() };
}

/** The attacker: `X` from the dump, `x` from the two captures, then a fresh login as the victim. */
async function attackerLogsIn(w: InsecureWasm, victim: Victim, onStep: (text: string) => void): Promise<Attack> {
  // Leave the victim's session, so the session after the attack can only be the attacker's.
  await fetch("/lab/api/logout", { method: "POST", credentials: "same-origin", cache: "no-store" });
  onStep("Dumping the database for the victim's public key X…");
  const res = await fetch(`${BREACH_BASE}/dump`, { method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error" });
  if (!res.ok) throw new LabStepError(`The dump request answered ${res.status}.`);
  const record = parseDump(await res.json()).unsaid.find((r) => r.username === victim.username && r.mode === "schnorr-v1");
  if (record === undefined || record.mode !== "schnorr-v1") {
    throw new LabStepError(
      "The victim is no longer in the dump (it holds only the newest lab accounts): run the victim step again, then attack at once.",
    );
  }
  const dumpedKey = record.public_key;

  onStep("Recovering x = (s₁ − s₂) / (c₁ − c₂)…");
  const [a, b] = victim.captures;
  let stolen: ReturnType<InsecureWasm["insecureDemoRecoverKey"]>;
  try {
    stolen = w.insecureDemoRecoverKey(DEMO_REALM, victim.username, "schnorr-v1", JSON.stringify(a), JSON.stringify(b), dumpedKey);
  } catch {
    throw new LabStepError("Key recovery failed: the two captures do not give a key whose x·G is the dumped X.");
  }
  const recoveredKey = stolen.publicKey;

  onStep("Logging in as the victim with the recovered key…");
  // `loginWith` frees the handle once it has it; free it here if it never got that far.
  let handedOver = false;
  try {
    const { status } = await loginWith(w, victim.username, () => {
      handedOver = true;
      return stolen;
    });
    return { dumpedKey, recoveredKey, loginStatus: status, userId: status === 200 ? await me() : null };
  } finally {
    if (!handedOver) stolen.free();
  }
}

function CaptureCard({ n, capture, same }: { n: 1 | 2; capture: Capture; same: boolean }): ReactNode {
  return (
    <div className="lab-side" data-testid={`capture-${n}`}>
      <h3>Victim's login {n}</h3>
      <dl className="capture">
        <dt>challenge_id (from login/start)</dt>
        <dd>
          <code data-testid="capture-challenge">{capture.challenge_id}</code>
        </dd>
        <dt>nonce (from login/start)</dt>
        <dd>
          <code>{capture.nonce}</code>
        </dd>
        <dt>commitment R (in login/finish)</dt>
        <dd>
          <code data-testid="capture-commitment" className={same ? "error" : undefined}>
            {capture.commitment}
          </code>
        </dd>
        <dt>response s (in login/finish)</dt>
        <dd>
          <code data-testid="capture-response">{capture.response}</code>
        </dd>
      </dl>
    </div>
  );
}

/** Panel 4: a client that reuses its nonce gives its key away. */
export function NonceReusePanel(): ReactNode {
  const [warning, setWarning] = useState<string | null>(null);
  const [victimStatus, setVictimStatus] = useState<Status>({ kind: "idle" });
  const [attackStatus, setAttackStatus] = useState<Status>({ kind: "idle" });
  const [victim, setVictim] = useState<Victim | null>(null);
  const [attack, setAttack] = useState<Attack | null>(null);
  const busy = victimStatus.kind === "busy" || attackStatus.kind === "busy";

  const load = async (): Promise<InsecureWasm> => {
    const w = await loadInsecureWasm();
    setWarning(w.insecureDemoWarning());
    return w;
  };

  const onVictim = async (): Promise<void> => {
    setVictim(null);
    setAttack(null);
    setAttackStatus({ kind: "idle" });
    setVictimStatus({ kind: "busy", text: "Loading the insecure-demo build…" });
    try {
      const w = await load();
      const v = await victimLogsInTwice(w, (text) => setVictimStatus({ kind: "busy", text }));
      setVictim(v);
      setVictimStatus({
        kind: "ok",
        text: `${v.username} logged in twice. Two different challenges, one commitment R: the nonce r was reused.`,
      });
    } catch (e) {
      setVictimStatus({ kind: "error", text: e instanceof Error && e.message.includes("insecure-demo") ? "The insecure-demo build could not be loaded." : describeUnsaid(e) });
    }
  };

  const onAttack = async (): Promise<void> => {
    if (victim === null) return;
    setAttack(null);
    setAttackStatus({ kind: "busy", text: "…" });
    try {
      const w = await load();
      const a = await attackerLogsIn(w, victim, (text) => setAttackStatus({ kind: "busy", text }));
      setAttack(a);
      setAttackStatus(
        a.loginStatus === 200 && a.userId !== null && a.userId === victim.userId
          ? { kind: "ok", text: `Logged in as ${victim.username}. The server saw a valid proof for the victim's key.` }
          : { kind: "error", text: `The attacker's login answered ${a.loginStatus}.` },
      );
    } catch (e) {
      setAttackStatus({ kind: "error", text: `The attack failed. ${describeUnsaid(e)}` });
    }
  };

  const [a, b] = victim?.captures ?? [];
  const sameR = a !== undefined && b !== undefined && a.commitment === b.commitment;

  return (
    <section className="lab-panel" aria-label="Nonce reuse">
      <h2>Nonce reuse</h2>
      <div className="insecure-box" data-testid="insecure-warning">
        <strong>Insecure build.</strong>{" "}
        {warning ??
          "This panel runs a special WebAssembly build of the client (Cargo feature insecure-demo) that uses the same nonce r for every proof. The real client never does; release builds cannot contain this feature, and CI checks that they do not."}
      </div>
      <p className="note">
        A Schnorr proof is <code>R = r·G</code>, <code>s = r + c·x</code>, with a fresh nonce <code>r</code> each time. If
        a client ever uses the same <code>r</code> for two different challenges, anyone who sees both logins and knows the
        public key <code>X</code> can compute the secret key: <code>x = (s₁ − s₂) / (c₁ − c₂)</code>. Here the victim's
        logins are read off the wire (as in the replay panel) and <code>X</code> comes from the breach dump.
      </p>
      <p className="note">This logs this browser out and in as the victim, so any lab session you had is replaced.</p>

      {!INSECURE_DEMO_BUILT ? (
        <p className="error" data-testid="insecure-missing">
          The insecure-demo build is not part of this page.{" "}
          {INSECURE_DEMO_OPTED_IN ? (
            <>
              Build it with <code>{INSECURE_DEMO_BUILD_COMMAND}</code> (WSL or Linux, with wasm-pack), then restart the demo.
            </>
          ) : (
            <>
              It is left out unless the demo is started or built with <code>{INSECURE_DEMO_OPT_IN}</code> (and built with{" "}
              <code>{INSECURE_DEMO_BUILD_COMMAND}</code>); see docs/demo.md.
            </>
          )}
        </p>
      ) : (
        <div className="buttons">
          <button type="button" onClick={() => void onVictim()} disabled={busy}>
            Victim: register and log in twice (buggy client)
          </button>
          <button type="button" onClick={() => void onAttack()} disabled={busy || victim === null}>
            Attacker: recover x and log in as the victim
          </button>
        </div>
      )}
      <div data-testid="nonce-victim">
        <StatusLine status={victimStatus} />
      </div>

      {a !== undefined && b !== undefined && (
        <>
          <div className="lab-columns">
            <CaptureCard n={1} capture={a} same={sameR} />
            <CaptureCard n={2} capture={b} same={sameR} />
          </div>
          <p className={sameR ? "error" : "note"} data-testid="nonce-same-r">
            {sameR
              ? "Same commitment R in both logins, though the challenges differ: the nonce r was reused."
              : "The commitments differ: no nonce reuse."}
          </p>
        </>
      )}

      <div data-testid="nonce-attack">
        <StatusLine status={attackStatus} />
      </div>
      {attack !== null && victim !== null && (
        <div data-testid="nonce-result">
          <table>
            <tbody>
              <tr>
                <th>X from the breach dump</th>
                <td>
                  <code data-testid="nonce-dumped-key">{attack.dumpedKey}</code>
                </td>
              </tr>
              <tr>
                <th>x·G for the recovered x</th>
                <td>
                  <code data-testid="nonce-recovered-key">{attack.recoveredKey}</code>
                </td>
              </tr>
              <tr>
                <th>Attacker's login (fresh challenge)</th>
                <td data-testid="nonce-login-status">{attack.loginStatus}</td>
              </tr>
              <tr>
                <th>/lab/api/me after the victim's login</th>
                <td>
                  <code data-testid="nonce-victim-user">{victim.userId ?? "–"}</code>
                </td>
              </tr>
              <tr>
                <th>/lab/api/me after the attacker's login</th>
                <td>
                  <code data-testid="nonce-attacker-user">{attack.userId ?? "–"}</code>
                </td>
              </tr>
            </tbody>
          </table>
          <p data-testid="nonce-explanation">
            {attack.recoveredKey === attack.dumpedKey ? "x·G = X: the recovered x is the victim's secret key. " : "x·G ≠ X. "}
            The victim's password was random and in no wordlist, so the dictionary attack of the breach panel gets nowhere;
            it did not matter. The two responses differ only by <code>(c₁ − c₂)·x</code>, and both challenges can be
            recomputed from the public transcript (SPEC §8.1). With <code>x</code>, the attacker answers any new challenge
            and logs in as the victim until the password is changed. <code>x</code> is not the password, and it is not
            shown here: it stays inside the WebAssembly key handle.
          </p>
          <p className="ok">
            The real client cannot do this. Its nonce is hedged (SPEC §8.2): derived from the transcript, <code>x</code> and
            fresh randomness, so a broken random number generator alone cannot repeat it, and every login's fresh challenge
            gives a different <code>R</code>.
          </p>
        </div>
      )}
    </section>
  );
}
