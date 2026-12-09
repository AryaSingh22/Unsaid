#!/usr/bin/env node
// CI check for CLAUDE.md rule 7 / SPEC §14 (D-072): a release WASM build must not contain the
// attack lab's `insecure-demo` feature (every proof reuses one fixed nonce, so two logins reveal
// the secret key).
//
// For each wasm-pack output directory given, it fails if
//   1. the .wasm export section has an export whose name contains "insecure"
//      (`insecureDemoRecoverKey`, `insecureDemoWarning`, or anything added later),
//   2. the .wasm bytes contain the build's marker string (UNSAID-INSECURE-DEMO-BUILD, the start
//      of `insecureDemoWarning`'s text) or the fixed nonce's bytes, or
//   3. the JS glue or the TypeScript declarations mention `insecureDemo` / `insecure_demo`.
// unsaid-core's compile guards (debug assertions + `--cfg unsaid_insecure_demo`) stop a release
// *compile*; this check looks at the artifacts themselves, whatever produced them.
//
// With `--dist`, the directories are a bundler's output (e.g. `apps/demo/dist/assets`, R5 I4,
// D-074) instead of wasm-pack output: only rules 1 and 2 apply, to every .wasm file in them,
// because the app's own JS names the feature in its text (the lab's panel and banner).
//
// Usage: node tools/check-release-wasm.mjs [--dist] <dir> [<dir> ...]
// Exit status 0 if every directory is clean, 1 otherwise (and 2 for a usage error).

import { readdirSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";

const MARKERS = ["UNSAID-INSECURE-DEMO-BUILD", "unsaid insecure-demo: fixed r !!"];
const GLUE_PATTERN = /insecure[_-]?demo/i;
const EXPORT_PATTERN = /insecure/i;

/** Reads an unsigned LEB128 integer at `pos`; returns [value, next position]. */
function uleb(bytes, pos) {
  let value = 0;
  let shift = 0;
  for (;;) {
    if (pos >= bytes.length) throw new Error("truncated LEB128");
    const b = bytes[pos++];
    value += (b & 0x7f) * 2 ** shift;
    if ((b & 0x80) === 0) return [value, pos];
    shift += 7;
    if (shift > 35) throw new Error("LEB128 too long");
  }
}

/** The names in a WebAssembly module's export section (section id 7). */
export function exportNames(bytes) {
  const magic = [0x00, 0x61, 0x73, 0x6d];
  if (bytes.length < 8 || magic.some((b, i) => bytes[i] !== b)) throw new Error("not a WebAssembly module");
  const names = [];
  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    let size;
    [size, pos] = uleb(bytes, pos);
    const end = pos + size;
    if (end > bytes.length) throw new Error("truncated section");
    if (id === 7) {
      let count;
      let p = pos;
      [count, p] = uleb(bytes, p);
      for (let i = 0; i < count; i++) {
        let len;
        [len, p] = uleb(bytes, p);
        names.push(Buffer.from(bytes.subarray(p, p + len)).toString("utf8"));
        p += len + 1; // name, then the export kind byte
        [, p] = uleb(bytes, p); // the index
      }
    }
    pos = end;
  }
  return names;
}

/**
 * What is wrong with one wasm-pack output directory, or with a bundler's output directory when
 * `dist` is set (only the .wasm files are checked then). Empty: clean.
 */
export function findings(dir, dist = false) {
  const out = [];
  const files = readdirSync(dir);
  const wasm = files.filter((f) => extname(f) === ".wasm");
  if (wasm.length === 0) out.push(`${dir}: no .wasm file (not a ${dist ? "bundler" : "wasm-pack"} output directory?)`);
  for (const f of wasm) {
    const bytes = readFileSync(join(dir, f));
    for (const name of exportNames(bytes)) {
      if (EXPORT_PATTERN.test(name)) out.push(`${join(dir, f)}: export "${name}"`);
    }
    for (const marker of MARKERS) {
      if (bytes.includes(Buffer.from(marker, "latin1"))) out.push(`${join(dir, f)}: contains the marker "${marker}"`);
    }
  }
  if (dist) return out;
  for (const f of files.filter((f) => [".js", ".ts", ".mjs", ".cjs"].includes(extname(f)))) {
    const text = readFileSync(join(dir, f), "utf8");
    const m = GLUE_PATTERN.exec(text);
    if (m !== null) out.push(`${join(dir, f)}: mentions "${m[0]}"`);
  }
  return out;
}

const args = process.argv.slice(2);
const dist = args[0] === "--dist";
const dirs = dist ? args.slice(1) : args;
if (dirs.length === 0 || dirs.some((d) => d.startsWith("--"))) {
  process.stderr.write("usage: node tools/check-release-wasm.mjs [--dist] <dir> [<dir> ...]\n");
  process.exit(2);
}
const all = dirs.flatMap((d) => findings(d, dist));
if (all.length > 0) {
  process.stderr.write(`insecure-demo found in a release WASM build (CLAUDE.md rule 7, D-072):\n${all.map((l) => `  ${l}\n`).join("")}`);
  process.exit(1);
}
process.stdout.write(`release WASM clean of insecure-demo: ${dirs.join(", ")}\n`);
