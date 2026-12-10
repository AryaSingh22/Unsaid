// Reports the size of @unsaid/client as a browser app would ship it (S10 "bundle size reported"),
// each part minified and gzipped:
// - the main-thread bundle (index.ts),
// - the Web Worker bundle (worker.ts, with the wasm-bindgen glue): its entry chunk and every
//   chunk it loads statically,
// - the policy prover chunk(s) (`policy-prover.ts`: NoirJS + bb.js), which the worker loads with
//   a dynamic `import()` on the first ZK policy proof only (SPEC §12.3, D-083). esbuild
//   `splitting` keeps them out of the worker row, as a bundler that honours the dynamic import
//   (Vite, in the demo) ships them (S33c),
// - the .wasm file.
// The prover's assets (`policy.json`, `tree.bin`, `policy.crs`) are fetched at proof time and
// are not part of the bundle. Exits non-zero if the gzipped .wasm exceeds the SPEC §17 budget
// (300 KB), like the CI wasm job ("no circuits": the prover is not counted against it).
// Sizes come from GNU `gzip -9`, the tool CI's wasm job and the recorded sizes use (D-099): deflate
// implementations differ by a few KB at this size (Node's zlib gave 307,264 B where gzip gives
// 303,183 B for the same .wasm). Without `gzip` on PATH the report falls back to zlib, says so,
// and only warns about the budget, which CI's wasm job gates with gzip.

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const WASM_BUDGET = 300 * 1024;

/**
 * Bundles `entry` with code splitting. Returns the bytes of the entry chunk plus the chunks it
 * imports statically (what loads with it), and the bytes of every chunk only reachable through a
 * dynamic `import()` (what loads later), each as one concatenation.
 */
async function bundle(entry) {
  const result = await build({
    entryPoints: [`${root}src/${entry}`],
    bundle: true,
    splitting: true,
    minify: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    outdir: `${root}.bundle-size`,
    write: false,
    metafile: true,
    logLevel: "warning",
  });
  const files = new Map(result.outputFiles.map((f) => [f.path.replace(/\\/g, "/"), f.contents]));
  const outputs = result.metafile.outputs;
  // Metafile paths are relative to the working directory (this package, under pnpm --filter).
  // pathToFileURL, not `file:///${root}`: on POSIX that gives four slashes and matches nothing.
  const key = (path) => fileURLToPath(new URL(path, pathToFileURL(root))).replace(/\\/g, "/");
  const entryOut = Object.keys(outputs).find((o) => outputs[o].entryPoint !== undefined);
  if (entryOut === undefined) throw new Error(`no entry chunk for ${entry}`);
  // The entry and its static imports, transitively.
  const eager = new Set();
  const visit = (out) => {
    if (eager.has(out)) return;
    eager.add(out);
    for (const imp of outputs[out].imports) if (imp.kind === "import-statement") visit(imp.path);
  };
  visit(entryOut);
  const js = Object.keys(outputs).filter((o) => o.endsWith(".js"));
  const lazy = js.filter((o) => !eager.has(o));
  const concat = (outs) => Buffer.concat(outs.map((o) => files.get(key(o)) ?? missing(o)));
  return { eager: concat([...eager]), eagerCount: eager.size, lazy: concat(lazy), lazyCount: lazy.length };
}

function missing(out) {
  throw new Error(`esbuild reported ${out} but wrote no such file`);
}

const main = await bundle("index.ts");
const worker = await bundle("worker.ts");
if (main.lazyCount !== 0) throw new Error("index.ts has lazily imported chunks this report does not show");
if (worker.lazyCount === 0) throw new Error("worker.ts has no lazily imported prover chunk: is policy-prover inlined?");

const chunks = (n) => (n === 1 ? "" : `, ${n} chunks`);
const rows = [
  [`main thread (index.ts${chunks(main.eagerCount)})`, main.eager],
  [`worker (worker.ts + wasm glue${chunks(worker.eagerCount)})`, worker.eager],
  [`policy prover (lazy${chunks(worker.lazyCount)})`, worker.lazy],
  ["unsaid_wasm_bg.wasm", readFileSync(fileURLToPath(import.meta.resolve("@unsaid/wasm/web/unsaid_wasm_bg.wasm")))],
];

/** `gzip -9` size of `bytes`, or `undefined` if GNU gzip cannot run here. */
function gnuGzipSize(bytes) {
  const r = spawnSync("gzip", ["-9c"], { input: bytes, maxBuffer: 1 << 30 });
  return r.status === 0 && r.stdout !== null ? r.stdout.length : undefined;
}
const useGnu = gnuGzipSize(Buffer.from("probe")) !== undefined;
const gzSize = (bytes) => (useGnu ? gnuGzipSize(bytes) : undefined) ?? gzipSync(bytes, { level: 9 }).length;

const kb = (n) => `${(n / 1024).toFixed(1).padStart(9)} KiB`;
const width = 44;
const gzLabel = useGnu ? "gzip -9" : "zlib -9";
console.log(`${"@unsaid/client".padEnd(width)}${"minified".padStart(13)}${gzLabel.padStart(14)}`);
let eagerTotal = 0;
let wasmGz = 0;
for (const [name, bytes] of rows) {
  const gz = gzSize(bytes);
  if (!name.startsWith("policy prover")) eagerTotal += gz;
  if (name.endsWith(".wasm")) wasmGz = gz;
  console.log(`${name.padEnd(width)}${kb(bytes.length)}${kb(gz).padStart(14)}   (${gz} B gz)`);
}
console.log(`${"total without the prover (gzip)".padEnd(width)}${"".padStart(13)}${kb(eagerTotal).padStart(14)}`);
if (!useGnu) {
  console.warn("note: GNU gzip not found; sizes are Node zlib -9, a few KB above gzip -9 at this size (D-099)");
}
if (wasmGz > WASM_BUDGET) {
  if (useGnu) {
    console.error(`error: gzipped .wasm ${wasmGz} B exceeds the SPEC §17 budget of ${WASM_BUDGET} B`);
    process.exit(1);
  }
  console.warn(`warning: .wasm ${wasmGz} B by zlib is over ${WASM_BUDGET} B; the budget is gated with gzip -9 (CI wasm job)`);
}
