/**
 * `/bench`: times the client's side of one login on this device (SPEC §17), for Mode 1, Mode 3
 * and bcrypt wrap (S21), and prints a row for `docs/benchmarks.md`. Nothing is sent to the
 * server (Mode 3's server answers from inside the page, untimed).
 */

import { useEffect, useRef, useState, type ReactNode } from "react";
import { DEFAULT_KDF } from "@unsaid/client";

import { BENCH_MODES, PHASES, benchMode, loadWasm, runOnce, type BenchMode, type BenchSample } from "./bench-core";
import { ms, summarizeSamples, type BenchSummary, type Summary } from "./stats";

type Thread = "worker" | "main";

type State =
  | { kind: "idle" }
  | { kind: "running"; done: number }
  | { kind: "done"; mode: BenchMode; thread: Thread; samples: BenchSample[]; wasmLoadMs: number }
  | { kind: "error" };

/** Runs the benchmark in a Web Worker, like `@unsaid/client` does. */
function runInWorker(mode: BenchMode, runs: number, signal: AbortSignal, onSample: (s: BenchSample) => void): Promise<number> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./bench.worker.ts", import.meta.url), { type: "module", name: "bench" });
    signal.addEventListener("abort", () => {
      worker.terminate();
      reject(signal.reason);
    }, { once: true });
    let wasmLoadMs = 0;
    worker.addEventListener("message", (event: MessageEvent) => {
      const m = event.data as { kind: string; wasmLoadMs?: number; sample?: BenchSample };
      if (m.kind === "loaded") wasmLoadMs = m.wasmLoadMs ?? 0;
      else if (m.kind === "sample" && m.sample !== undefined) onSample(m.sample);
      else if (m.kind === "done") {
        worker.terminate();
        resolve(wasmLoadMs);
      } else {
        worker.terminate();
        reject(new Error("bench worker failed"));
      }
    });
    worker.addEventListener("error", () => {
      worker.terminate();
      reject(new Error("bench worker failed"));
    });
    worker.postMessage({ runs, mode });
  });
}

/** Runs the benchmark on the main thread (blocks the page between paints). */
async function runOnMain(mode: BenchMode, runs: number, signal: AbortSignal, onSample: (s: BenchSample) => void): Promise<number> {
  const wasmLoadMs = await loadWasm();
  signal.throwIfAborted();
  runOnce(mode);
  for (let i = 0; i < runs; i++) {
    await new Promise((r) => setTimeout(r, 0));
    signal.throwIfAborted();
    onSample(runOnce(mode));
  }
  return wasmLoadMs;
}

interface Env {
  readonly userAgent: string;
  readonly hardwareConcurrency: number;
  readonly deviceMemoryGiB: number | null;
}

function environment(): Env {
  const nav = navigator as Navigator & { deviceMemory?: number };
  return {
    userAgent: nav.userAgent,
    hardwareConcurrency: nav.hardwareConcurrency,
    deviceMemoryGiB: typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
  };
}

function range(s: Summary): string {
  return `${ms(s.median)} (${ms(s.min)}–${ms(s.max)})`;
}

/** A `docs/benchmarks.md` table row; the device name is for the person running it to fill in. */
function markdownRow(summary: BenchSummary, mode: BenchMode, thread: Thread, runs: number, env: Env): string {
  const date = new Date().toISOString().slice(0, 10);
  return `| ${date} | <device> | ${env.userAgent} | ${mode} | ${thread} | ${runs} | ${ms(summary.kdf.median)} | ${ms(
    summary.proof.median,
  )} | ${range(summary.total)} |`;
}

/** The `/bench` page. */
export function Bench(): ReactNode {
  const [runs, setRuns] = useState(5);
  const [thread, setThread] = useState<Thread>("worker");
  const [mode, setMode] = useState<BenchMode>("schnorr-v1");
  const [state, setState] = useState<State>({ kind: "idle" });

  const job = useRef<AbortController | null>(null);
  const running = state.kind === "running";
  useEffect(() => () => job.current?.abort(), []);

  const start = async (): Promise<void> => {
    if (job.current && !job.current.signal.aborted) return;
    const controller = new AbortController();
    const { signal } = controller;
    job.current = controller;
    const samples: BenchSample[] = [];
    setState({ kind: "running", done: 0 });
    const onSample = (s: BenchSample): void => {
      if (signal.aborted) return;
      samples.push(s);
      setState({ kind: "running", done: samples.length });
    };
    try {
      const run = thread === "worker" ? runInWorker : runOnMain;
      const wasmLoadMs = await run(mode, runs, signal, onSample);
      if (signal.aborted) return;
      setState({ kind: "done", mode, thread, samples, wasmLoadMs });
    } catch {
      if (!signal.aborted) setState({ kind: "error" });
    } finally {
      if (job.current === controller) job.current = null;
    }
  };

  const env = environment();
  const kdf = `argon2id m=${DEFAULT_KDF.m_kib} KiB, t=${DEFAULT_KDF.t}, p=${DEFAULT_KDF.p}`;
  const summary = state.kind === "done" ? summarizeSamples(state.samples) : null;

  return (
    <section>
      <h1>Benchmark</h1>
      <p className="note">
        Times what the client does on every login, in WASM: Argon2id ({kdf}, <code>kdf_v1</code>) plus the Schnorr
        proof (Mode 1), the OPAQUE login with the same Argon2id as its key-stretching function (Mode 3), or bcrypt
        then Argon2id then the proof (bcrypt wrap). One untimed warm-up run first. Targets (SPEC §17): ≤ 400 ms
        desktop, ≤ 1.5 s mid-range Android.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void start();
        }}
      >
        <label>
          Runs
          <input
            disabled={running}
            name="runs"
            type="number"
            min={1}
            max={50}
            value={runs}
            onChange={(e) => setRuns(Math.min(50, Math.max(1, Number(e.target.value) || 1)))}
          />
        </label>
        <label>
          Mode
          <select disabled={running} name="mode" value={mode} onChange={(e) => setMode(benchMode(e.target.value))}>
            {BENCH_MODES.map((m) => (
              <option key={m} value={m}>
                {PHASES[m].title}
              </option>
            ))}
          </select>
        </label>
        <label>
          Thread
          <select disabled={running} name="thread" value={thread} onChange={(e) => setThread(e.target.value === "main" ? "main" : "worker")}>
            <option value="worker">Web Worker (as the client)</option>
            <option value="main">Main thread</option>
          </select>
        </label>
        <button type="submit" disabled={running}>
          Run
        </button>
        {running && (
          <button type="button" onClick={() => { job.current?.abort(); setState({ kind: "idle" }); }}>
            Cancel
          </button>
        )}
      </form>

      {state.kind === "running" && (
        <p className="note" data-testid="bench-progress">
          Running… {state.done}/{runs}
        </p>
      )}
      {state.kind === "error" && <p className="error">The benchmark failed.</p>}
      {state.kind === "done" && summary !== null && (
        <div data-testid="bench-result">
          <h2>{PHASES[state.mode].title} · {state.thread} · {state.samples.length} runs</h2>
          <table>
            <thead>
              <tr>
                <th>Phase</th>
                <th>Median</th>
                <th>Min</th>
                <th>Max</th>
              </tr>
            </thead>
            <tbody>
              {(["kdf", "proof", "total"] as const).map((k) => (
                <tr key={k}>
                  <td>{k === "total" ? "Total" : PHASES[state.mode][k]}</td>
                  <td>{ms(summary[k].median)}</td>
                  <td>{ms(summary[k].min)}</td>
                  <td>{ms(summary[k].max)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="note">
            WASM load: {ms(state.wasmLoadMs)} · {env.hardwareConcurrency} logical cores
            {env.deviceMemoryGiB === null ? "" : ` · ~${env.deviceMemoryGiB} GiB memory`}
          </p>
          <p>Row for docs/benchmarks.md:</p>
          <pre data-testid="bench-row">{markdownRow(summary, state.mode, state.thread, state.samples.length, env)}</pre>
          <pre data-testid="bench-json">
            {JSON.stringify({ mode: state.mode, thread: state.thread, kdf: DEFAULT_KDF, wasmLoadMs: state.wasmLoadMs, summary, samples: state.samples, env })}
          </pre>
        </div>
      )}
    </section>
  );
}
