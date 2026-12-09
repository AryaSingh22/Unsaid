/**
 * The attack lab's panels 2 and 3 (SPEC §14, S23).
 *
 * - **Replay** ({@link ReplayPanel}): takes the last successful login body the inspector captured on
 *   each side and sends it again, byte for byte. Legacy: accepted, because the body is the password.
 *   Unsaid: the uniform `401`, because the proof answered a single-use challenge that the first
 *   login consumed (SPEC §2.2 "Replay of a captured login").
 * - **Breach + dictionary attack** ({@link BreachPanel}): optionally registers victim accounts with
 *   weak and strong passwords on all three record kinds, dumps the lab's records
 *   (`POST /lab/breach/dump`, `breach.ts`), and runs the wordlist against them in a Web Worker
 *   (`crack.worker.ts`). Expected (SPEC §14): weak passwords fall for bcrypt and Schnorr at similar
 *   rates; OPAQUE records cannot be attacked without `ServerSetup`.
 *
 * The victims bypass the register page's password policy (SPEC §12.1, R5 M9, D-084): the lab's
 * clients have no `passwordCheck`, and the panel says so, since weak passwords that got in anyway
 * (accounts older than the policy, a client that skipped the check) are what a breach exposes.
 *
 * Every explanation is worded after SPEC §2.2. Victim passwords are never put in React state; the
 * strong one is random, used once and dropped. Cracked passwords are shown: that is the panel's
 * point, and they come from the public wordlist.
 */

import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";

import { BREACH_BASE, LEGACY_BASE, UNSAID_LAB_BASE } from "../shared/config";
import { parseDump, type Dump } from "../shared/dump";
import type { CrackEvent, CrackOutcome, CrackSystem, CrackTarget } from "./crack-core";
import { clientFor, describeUnsaid, legacyPost, labEmail, randomHex, StatusLine, type Status } from "./lab-common";
import { WEAK_VICTIM_PASSWORDS, WORDLIST } from "./wordlist";
import { subscribeWire, wireRecords, type WireRecord } from "./wire-tap";

// ---------------------------------------------------------------------------------------------
// Panel 2: replay
// ---------------------------------------------------------------------------------------------

/** The login bodies worth replaying on each side. */
const UNSAID_FINISH = new Set([`${UNSAID_LAB_BASE}/login/finish`, `${UNSAID_LAB_BASE}/opaque/login/finish`]);
const LEGACY_LOGIN = `${LEGACY_BASE}/login`;

/** The newest captured request on `paths` that logged in (`200`). */
function lastLogin(records: readonly WireRecord[], paths: ReadonlySet<string>): WireRecord | undefined {
  return records.filter((r) => paths.has(r.path) && r.status === 200).at(-1);
}

interface ReplayResult {
  status: number;
  body: string;
}

/** Sends `record`'s body again to its path, exactly as captured. */
async function replay(record: WireRecord): Promise<ReplayResult> {
  const res = await fetch(record.path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: record.body,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  return { status: res.status, body: await res.text() };
}

function ReplaySide(props: {
  side: "legacy" | "unsaid";
  captured: WireRecord | undefined;
  explain: (r: ReplayResult) => { cls: "ok" | "error" | "note"; text: string };
}): ReactNode {
  const [result, setResult] = useState<ReplayResult | null>(null);
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const title = props.side === "legacy" ? "Legacy" : "Unsaid";
  const onReplay = async (): Promise<void> => {
    if (props.captured === undefined) return;
    setStatus({ kind: "busy", text: "Sending the captured body again…" });
    setResult(null);
    try {
      setResult(await replay(props.captured));
      setStatus({ kind: "idle" });
    } catch {
      setStatus({ kind: "error", text: "Could not reach the server." });
    }
  };
  const v = result === null ? null : props.explain(result);
  return (
    <div className={`lab-side ${props.side}`} data-testid={`replay-${props.side}`}>
      <h3>{title}</h3>
      {props.captured === undefined ? (
        <p className="note">No successful {title} login captured yet. Log in above first.</p>
      ) : (
        <>
          <p className="note">
            Captured: <code>POST {props.captured.path}</code>
          </p>
          <pre data-testid="replay-captured">{props.captured.body}</pre>
        </>
      )}
      <button type="button" onClick={() => void onReplay()} disabled={props.captured === undefined || status.kind === "busy"}>
        Replay {title} login
      </button>
      <StatusLine status={status} />
      {result !== null && v !== null && (
        <div data-testid="replay-result" data-status={result.status}>
          <p>
            <code>
              → {result.status} {result.body}
            </code>
          </p>
          <p className={`wire-verdict ${v.cls}`} data-testid="replay-verdict">
            {v.text}
          </p>
        </div>
      )}
    </div>
  );
}

function explainLegacyReplay(r: ReplayResult): { cls: "ok" | "error" | "note"; text: string } {
  if (r.status === 200) {
    return {
      cls: "error",
      text: "Accepted: logged in again. The captured body is the password itself, so whoever recorded it can log in now, tomorrow, and until the password is changed.",
    };
  }
  return { cls: "note", text: "Not accepted this time (busy, or the account changed). The captured body still holds the password." };
}

function explainUnsaidReplay(r: ReplayResult): { cls: "ok" | "error" | "note"; text: string } {
  if (r.status === 401) {
    return {
      cls: "ok",
      text:
        "Rejected with the same 401 as a wrong password. Replay of a captured login: ✅ single-use challenge. The captured " +
        "message (a Schnorr proof, or OPAQUE's final key-exchange message) answers one challenge, and the server consumed " +
        "that challenge at the first login. Replay is not the only risk of a recording, " +
        "though: in Mode 1/2 every captured login is a guessing oracle, as good as a DB record (see the breach panel); in Mode 3 it is not.",
    };
  }
  return { cls: "error", text: `Unexpected answer ${r.status}: a replayed proof must be rejected.` };
}

/** Panel 2: resend a captured login on both sides. */
export function ReplayPanel(): ReactNode {
  const records = useSyncExternalStore(subscribeWire, wireRecords);
  const legacy = lastLogin(records, new Set([LEGACY_LOGIN]));
  const unsaid = lastLogin(records, UNSAID_FINISH);
  return (
    <section className="lab-panel" aria-label="Replay">
      <h2>Replay a captured login</h2>
      <p className="note">
        Someone who can read request bodies (a TLS-terminating proxy, a request log) records a login and sends it again.
        The buttons below resend the last successful login body the inspector captured on each side, unchanged.
      </p>
      <div className="lab-columns">
        <ReplaySide side="legacy" captured={legacy} explain={explainLegacyReplay} />
        <ReplaySide side="unsaid" captured={unsaid} explain={explainUnsaidReplay} />
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// Panel 3: breach + dictionary attack
// ---------------------------------------------------------------------------------------------

/** Display names of the three record kinds. */
const SYSTEM_TITLE: Readonly<Record<CrackSystem, string>> = {
  bcrypt: "Legacy (bcrypt)",
  "schnorr-v1": "Unsaid Mode 1 (Schnorr)",
  "opaque-v1": "Unsaid Mode 3 (OPAQUE)",
};

/** What the dump holds per record, and what a guess costs. */
const SYSTEM_RECORD: Readonly<Record<CrackSystem, string>> = {
  bcrypt: "bcrypt hash (cost and salt inside). One guess = one bcrypt.",
  "schnorr-v1": "salt, KDF parameters, public key X. One guess = Argon2id + key derivation, compared with X.",
  "opaque-v1": "OPAQUE record (envelope, client public key, masking key). A guess cannot be tested without the server's OPRF key.",
};

/** The explanation per record kind, worded after SPEC §2.2. */
export const BREACH_EXPLANATION: Readonly<Record<CrackSystem, string>> = {
  bcrypt:
    "Offline guessing works: every guess costs one bcrypt, and a password from the wordlist falls. " +
    "This site did not even need a breach: it receives the password itself at every login.",
  "schnorr-v1":
    "⚠️ DB breach only: offline guessing possible (like a strong hash). Every guess costs one Argon2id and a key " +
    "derivation, then a comparison with the stored public key, so weak passwords fall at a rate similar to bcrypt. " +
    "Mode 1/2 breach resistance is comparable to a well-parameterised Argon2id hash. Use Mode 3 for breach resistance.",
  "opaque-v1":
    "✅ DB breach only: offline guessing impossible without ServerSetup. Testing a guess needs the server's OPRF key, " +
    "which comes from the OPAQUE ServerSetup, a server secret that is not in the database. ⚠️ If the database and the " +
    "server secrets are both stolen, offline guessing is possible again (no precomputation).",
};

const SYSTEMS: readonly CrackSystem[] = ["bcrypt", "schnorr-v1", "opaque-v1"];

/** One row of the results table. */
interface Row {
  id: number;
  system: CrackSystem;
  username: string;
  tried: number;
  ms: number;
  outcome: CrackOutcome | null;
  /** The wordlist entry that matched. */
  word: string | null;
}

/**
 * The dump grouped for reading: legacy, then Schnorr, then OPAQUE, each by username. The worker
 * gets this same dump, so its target ids match {@link rowsOf}.
 */
function sortDump(d: Dump): Dump {
  const byName = (a: { username: string }, b: { username: string }): number => a.username.localeCompare(b.username);
  return {
    legacy: [...d.legacy].sort(byName),
    unsaid: [...d.unsaid].sort((a, b) => (a.mode === b.mode ? byName(a, b) : a.mode === "schnorr-v1" ? -1 : 1)),
  };
}

/** The targets of a dump, as `crack-core`'s `targetsOf` numbers them (kept here: no worker import). */
function rowsOf(dump: Dump): Row[] {
  const base = { tried: 0, ms: 0, outcome: null, word: null };
  let id = 0;
  return [
    ...dump.legacy.map((r): Row => ({ ...base, id: id++, system: "bcrypt", username: r.username })),
    ...dump.unsaid.map((r): Row => ({ ...base, id: id++, system: r.mode, username: r.username })),
  ];
}

/**
 * Registers three victims on each record kind with the same passwords: two from the wordlist and
 * one random (never shown, dropped after use). Sequential: the legacy site runs at most two
 * bcrypts at once, and each Unsaid registration runs one Argon2id in the client's worker.
 */
async function addVictims(onStep: (text: string) => void): Promise<string> {
  const tag = randomHex(3);
  const passwords = [...WEAK_VICTIM_PASSWORDS, randomHex(16)];
  for (const [i, password] of passwords.entries()) {
    const n = i + 1;
    onStep(`Victim ${n} of ${passwords.length}: legacy…`);
    const status = await legacyPost("register", `victim-${tag}-bcrypt-${n}`, password);
    if (status !== 200) throw new Error("legacy");
    for (const mode of ["schnorr-v1", "opaque-v1"] as const) {
      onStep(`Victim ${n} of ${passwords.length}: ${mode === "schnorr-v1" ? "Schnorr" : "OPAQUE"}…`);
      await clientFor(mode).register({
        username: `victim-${tag}-${mode === "schnorr-v1" ? "schnorr" : "opaque"}-${n}`,
        email: labEmail(),
        password,
      });
    }
  }
  return tag;
}

function outcomeText(row: Row): string {
  switch (row.outcome) {
    case null:
      return row.tried === 0 ? "waiting" : "guessing…";
    case "cracked":
      return `cracked: "${row.word ?? ""}"`;
    case "not_found":
      return "not in the wordlist";
    case "not_attackable":
      return "cannot test a guess (no ServerSetup)";
    case "error":
      return "record not usable";
  }
}

function ms(n: number): string {
  return n < 1000 ? `${Math.round(n)} ms` : `${(n / 1000).toFixed(1)} s`;
}

/** Panel 3: dump the lab's records and run a dictionary attack on them. */
export function BreachPanel(): ReactNode {
  const [victims, setVictims] = useState<Status>({ kind: "idle" });
  const [dumpStatus, setDumpStatus] = useState<Status>({ kind: "idle" });
  const [dump, setDump] = useState<Dump | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [running, setRunning] = useState(false);
  const [finished, setFinished] = useState(false);
  const worker = useRef<Worker | null>(null);

  const stop = (): void => {
    worker.current?.terminate();
    worker.current = null;
    setRunning(false);
  };
  useEffect(() => stop, []);

  const onVictims = async (): Promise<void> => {
    setVictims({ kind: "busy", text: "Registering victims…" });
    try {
      const tag = await addVictims((text) => setVictims({ kind: "busy", text }));
      setVictims({
        kind: "ok",
        text: `Registered victim-${tag}-*: on each side, #1 and #2 use "${WEAK_VICTIM_PASSWORDS[0]}" and "${WEAK_VICTIM_PASSWORDS[1]}" (both in the wordlist), #3 a random 32-character password.`,
      });
    } catch (e) {
      setVictims({ kind: "error", text: e instanceof Error && e.message === "legacy" ? "The legacy site refused a victim." : describeUnsaid(e) });
    }
  };

  const onDump = async (): Promise<void> => {
    stop();
    setDumpStatus({ kind: "busy", text: "Dumping the database…" });
    try {
      const res = await fetch(`${BREACH_BASE}/dump`, { method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error" });
      if (!res.ok) throw new Error("dump");
      const d = sortDump(parseDump(await res.json()));
      setDump(d);
      setRows(rowsOf(d));
      setFinished(false);
      setDumpStatus({ kind: "ok", text: `Dumped ${d.legacy.length} legacy and ${d.unsaid.length} Unsaid records.` });
    } catch {
      setDumpStatus({ kind: "error", text: "The dump failed." });
    }
  };

  const onCrack = (): void => {
    if (dump === null) return;
    stop();
    setRows(rowsOf(dump));
    setFinished(false);
    setRunning(true);
    const w = new Worker(new URL("./crack.worker.ts", import.meta.url), { type: "module", name: "crack" });
    worker.current = w;
    w.addEventListener("message", (event: MessageEvent) => {
      const e = event.data as CrackEvent | { kind: "done" } | { kind: "error" };
      if (e.kind === "done" || e.kind === "error") {
        w.terminate();
        if (worker.current === w) worker.current = null;
        setRunning(false);
        setFinished(e.kind === "done");
        return;
      }
      setRows((prev) =>
        prev.map((r) =>
          r.id !== e.id
            ? r
            : e.kind === "progress"
              ? { ...r, tried: e.tried, ms: e.ms }
              : { ...r, tried: e.tried, ms: e.ms, outcome: e.outcome, word: e.word },
        ),
      );
    });
    w.postMessage({ dump });
  };

  return (
    <section className="lab-panel" aria-label="Breach and dictionary attack">
      <h2>Breach + dictionary attack</h2>
      <p className="note">
        An attacker steals the user database, but not the server's secrets (<code>server_secret</code>, the OPAQUE{" "}
        <code>ServerSetup</code>; they are kept outside the database). The cracker then tries a wordlist of{" "}
        {WORDLIST.length} common passwords against every record, in a Web Worker in this page. Only accounts made in this
        lab are dumped.
      </p>
      <p className="note" data-testid="breach-policy-note">
        The register page would refuse the weak victims&apos; passwords: they are under 15 characters and on
        common-password blocklists (SPEC §12.1). The lab registers them anyway, because that check runs in the browser and any client can
        skip it, as accounts created before a policy existed did. A ZK policy proof lets an honest client show the server
        that it checked, without revealing the password. A modified client can still prove a different, compliant
        password than the one it registers (SPEC §12.4), so the proof catches client bugs and makes the policy auditable;
        it cannot force the policy on a client that cheats. A breach is where such passwords hurt.
      </p>

      <div className="buttons">
        <button type="button" onClick={() => void onVictims()} disabled={victims.kind === "busy"}>
          Add victim accounts
        </button>
        <button type="button" onClick={() => void onDump()} disabled={dumpStatus.kind === "busy" || running}>
          Dump DB
        </button>
        <button type="button" onClick={onCrack} disabled={dump === null || running}>
          Run dictionary attack
        </button>
        <button type="button" onClick={stop} disabled={!running}>
          Stop
        </button>
      </div>
      <div data-testid="breach-victims">
        <StatusLine status={victims} />
      </div>
      <div data-testid="breach-dump">
        <StatusLine status={dumpStatus} />
      </div>
      {dump !== null && (
        <details>
          <summary>What the attacker has (the dump)</summary>
          <pre data-testid="breach-dump-json">{JSON.stringify(dump, null, 2)}</pre>
        </details>
      )}

      {rows.length > 0 && (
        <table className="breach-table" data-testid="breach-results">
          <thead>
            <tr>
              <th>Record</th>
              <th>Account</th>
              <th>Guesses</th>
              <th>Time</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} data-testid="breach-row" data-system={r.system} data-username={r.username} data-outcome={r.outcome ?? ""}>
                <td>{SYSTEM_TITLE[r.system]}</td>
                <td>
                  <code>{r.username}</code>
                </td>
                <td>{r.tried}</td>
                <td>{r.outcome === "not_attackable" ? "–" : ms(r.ms)}</td>
                <td className={r.outcome === "cracked" ? "error" : r.outcome === "not_attackable" ? "ok" : undefined}>{outcomeText(r)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {rows.length > 0 && (
        <div className="breach-summary" data-testid="breach-summary">
          {SYSTEMS.map((system) => {
            const mine = rows.filter((r) => r.system === system);
            const cracked = mine.filter((r) => r.outcome === "cracked").length;
            const tried = mine.reduce((s, r) => s + r.tried, 0);
            const time = mine.reduce((s, r) => s + r.ms, 0);
            return (
              <div key={system} className="lab-side" data-testid="breach-explanation" data-system={system}>
                <h3>{SYSTEM_TITLE[system]}</h3>
                <p>
                  <strong data-testid="breach-cracked">
                    {cracked} of {mine.length} cracked
                  </strong>
                  {system !== "opaque-v1" && tried > 0 && <span className="note"> · {ms(time / tried)} per guess</span>}
                </p>
                <p className="note">The dump holds: {SYSTEM_RECORD[system]}</p>
                <p>{BREACH_EXPLANATION[system]}</p>
              </div>
            );
          })}
        </div>
      )}
      {finished && (
        <p data-testid="breach-conclusion">
          Weak passwords fall for bcrypt and Schnorr at similar rates; OPAQUE records cannot be attacked without{" "}
          <code>ServerSetup</code>.
        </p>
      )}
    </section>
  );
}
