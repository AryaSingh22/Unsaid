// Reports the size of @unsaid/client as a browser app would ship it (S10 "bundle size reported"):
// the main-thread bundle (index.ts), the Web Worker bundle (worker.ts, with the wasm-bindgen
// glue) and the .wasm file, each minified and gzipped. Exits non-zero if the gzipped .wasm
// exceeds the SPEC §17 budget (300 KB), like the CI wasm job.

import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const WASM_BUDGET = 300 * 1024;

async function bundle(entry) {
  const result = await build({
    entryPoints: [`${root}src/${entry}`],
    bundle: true,
    minify: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    write: false,
    logLevel: "warning",
  });
  return result.outputFiles[0].contents;
}

const rows = [
  ["main thread (index.ts)", await bundle("index.ts")],
  ["worker (worker.ts + wasm glue)", await bundle("worker.ts")],
  ["unsaid_wasm_bg.wasm", readFileSync(fileURLToPath(import.meta.resolve("unsaid-wasm/unsaid_wasm_bg.wasm")))],
];

const kb = (n) => `${(n / 1024).toFixed(1).padStart(7)} KiB`;
console.log(`${"@unsaid/client".padEnd(32)}${"minified".padStart(11)}${"gzip -9".padStart(12)}`);
let total = 0;
let wasmGz = 0;
for (const [name, bytes] of rows) {
  const gz = gzipSync(bytes, { level: 9 }).length;
  total += gz;
  if (name.endsWith(".wasm")) wasmGz = gz;
  console.log(`${name.padEnd(32)}${kb(bytes.length)}${kb(gz).padStart(12)}   (${gz} B gz)`);
}
console.log(`${"total (gzip)".padEnd(32)}${"".padStart(11)}${kb(total).padStart(12)}`);
if (wasmGz > WASM_BUDGET) {
  console.error(`error: gzipped .wasm ${wasmGz} B exceeds the SPEC §17 budget of ${WASM_BUDGET} B`);
  process.exit(1);
}
