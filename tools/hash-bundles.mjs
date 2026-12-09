#!/usr/bin/env node
// SHA-256 hashes and SRI strings for release bundles (SPEC §13.1, S25, D-076).
//
//   node tools/hash-bundles.mjs [--out <dir>] <file-or-dir>...
//
// Every file under the given paths, sorted by path (forward slashes, relative to the current
// directory), is hashed with SHA-256 (hex) and SHA-384 (SRI, `sha384-<base64>`). Without --out,
// SHA256SUMS lines go to stdout. With --out, the directory receives
//   SHA256SUMS      `sha256sum -c` format
//   integrity.json  { "<path>": { "bytes": n, "sha256": "<hex>", "integrity": "sha384-<b64>" } }
// Both are byte-for-byte stable for the same input, so two builds compare with `diff`.

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

function usage(message) {
  process.stderr.write(`hash-bundles: ${message}\nusage: node tools/hash-bundles.mjs [--out <dir>] <file-or-dir>...\n`);
  process.exit(2);
}

const args = process.argv.slice(2);
let outDir;
const inputs = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out") {
    outDir = args[++i];
    if (outDir === undefined) usage("--out needs a directory");
  } else if (args[i].startsWith("--")) {
    usage(`unknown option ${args[i]}`);
  } else {
    inputs.push(args[i]);
  }
}
if (inputs.length === 0) usage("no input paths");

/** Lists the regular files under `path` (itself if it is one). Symlinks are refused. */
function walk(path, files) {
  const st = statSync(path, { throwIfNoEntry: false });
  if (st === undefined) usage(`${path} does not exist`);
  if (st.isDirectory()) {
    for (const name of readdirSync(path)) walk(join(path, name), files);
  } else if (st.isFile()) {
    files.push(path);
  } else {
    usage(`${path} is not a regular file or directory`);
  }
}

const files = [];
for (const input of inputs) walk(input, files);
const entries = files
  .map((file) => ({ file, name: relative(process.cwd(), file).split(sep).join("/") }))
  .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
if (new Set(entries.map((e) => e.name)).size !== entries.length) usage("a file is listed twice");

const integrity = {};
let sums = "";
for (const { file, name } of entries) {
  if (/[\n\\]/.test(name)) usage(`${name}: newline or backslash in a file name`);
  const bytes = readFileSync(file);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const sri = `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
  integrity[name] = { bytes: bytes.length, sha256, integrity: sri };
  sums += `${sha256}  ${name}\n`;
}

if (outDir === undefined) {
  process.stdout.write(sums);
} else {
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "SHA256SUMS"), sums);
  writeFileSync(join(outDir, "integrity.json"), `${JSON.stringify(integrity, null, 2)}\n`);
  process.stderr.write(`hash-bundles: ${entries.length} files → ${join(outDir, "SHA256SUMS")}, integrity.json\n`);
}
