#!/usr/bin/env node
// CI check for SPEC §10.6 / CLAUDE.md rule 3: fails on *obvious* logging of secrets.
//
// It finds logging calls in source files (TS/JS: `console.*(`, `process.stdout/stderr.write(`,
// `log(`, `emit(`, `logger.*(`; Rust: `println!` and friends, `dbg!`, `write!`/`writeln!` (into a
// logger or formatter), `panic!`, `log::`/`tracing::` macros) and fails if the call's text
// names a forbidden value: password / pw_bytes, secret keys, `server_secret`, KDF output, any
// token, OPAQUE `ServerSetup`, or (Rust) a bare `x`, `r`, `s` argument. It is a grep, not a
// proof: the runtime tests in packages/server check the real log output too.
//
// Usage: node tools/check-log-fields.mjs [root ...]   (default: the repo's source trees)
// Only files below a `src/` directory are scanned. A line containing `log-check: allow` is
// skipped (justify it in the same comment).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_ROOTS = ["crates", "packages", "apps", "tools", "extension"].map((d) => join(repo, d));
const SKIP_DIRS = new Set(["node_modules", "target", "pkg", "dist", ".git", "coverage"]);
const JS_EXT = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"]);
const RS_EXT = new Set([".rs"]);

const JS_SINKS =
  /\b(?:console\.(?:log|info|warn|error|debug|trace)|process\.(?:stdout|stderr)\.write|logger\.\w+|log|emit)\s*\(/g;
const RS_SINKS =
  /\b(?:(?:log|tracing)::\w+!|(?:println|print|eprintln|eprint|dbg|write|writeln|panic|trace|debug|info|warn|error)!)\s*\(/g;

const FORBIDDEN = [
  ["password", /pass(?:word|wd)/i],
  ["pw_bytes", /pw_?bytes/i],
  ["secret key", /secret_?key/i],
  ["server_secret", /server_?secret/i],
  ["secret bytes", /expose_bytes|expose_secret/i],
  ["KDF output", /kdf_?output|kdf_?out\b/i],
  ["token", /token/i],
  ["OPAQUE ServerSetup", /server_?setup/i],
];
const RS_SCALARS = [
  ["bare x/r/s (format arg)", /\{\s*(?:x|r|s)\s*(?::[^}]*)?\}/],
  ["bare x/r/s (argument)", /[,(]\s*&?\s*(?:x|r|s)(?:\.\w+\(\))?\s*[,)]/],
];

function* walk(dir) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) yield* walk(p);
    } else if (e.isFile()) {
      yield p;
    }
  }
}

/** The text of the call starting at `open` (the `(`), parens balanced, at most 2 000 chars. */
function callText(src, open) {
  let depth = 0;
  const end = Math.min(src.length, open + 2000);
  for (let i = open; i < end; i++) {
    const ch = src[i];
    if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return src.slice(open, i + 1);
  }
  return src.slice(open, end);
}

function lineOf(src, index) {
  return src.slice(0, index).split("\n").length;
}

export function scanFile(path) {
  const ext = extname(path);
  const isRs = RS_EXT.has(ext);
  if (!isRs && !JS_EXT.has(ext)) return [];
  const src = readFileSync(path, "utf8");
  const lines = src.split("\n");
  const sinks = new RegExp(isRs ? RS_SINKS : JS_SINKS);
  const rules = isRs ? [...FORBIDDEN, ...RS_SCALARS] : FORBIDDEN;
  const found = [];
  for (const m of src.matchAll(sinks)) {
    const line = lineOf(src, m.index);
    const open = m.index + m[0].length - 1;
    const text = callText(src, open);
    const lastLine = line + text.split("\n").length - 1;
    const allowed = lines.slice(line - 1, lastLine).some((l) => l.includes("log-check: allow"));
    if (allowed) continue;
    for (const [name, re] of rules) {
      if (re.test(text)) {
        found.push({ path, line, rule: name, call: m[0].trim() });
        break;
      }
    }
  }
  return found;
}

export function scan(roots) {
  const found = [];
  for (const root of roots) {
    for (const p of walk(root)) {
      if (!relative(root, p).split(sep).includes("src") && !p.split(sep).includes("src")) continue;
      found.push(...scanFile(p));
    }
  }
  return found;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const roots = args.length > 0 ? args.map((a) => resolve(a)) : DEFAULT_ROOTS;
  const found = scan(roots);
  for (const f of found) {
    console.error(`${relative(process.cwd(), f.path)}:${f.line}: ${f.rule} in ${f.call}…`);
  }
  if (found.length > 0) {
    console.error(`check-log-fields: ${found.length} possible secret(s) in log calls (SPEC §10.6)`);
    process.exit(1);
  }
  console.log(`check-log-fields: ok (${roots.map((r) => relative(repo, r) || ".").join(", ")})`);
}
