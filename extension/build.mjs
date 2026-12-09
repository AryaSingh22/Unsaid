#!/usr/bin/env node
// Builds the unpacked extension into extension/dist (SPEC §13.3, S27, D-078):
//   service-worker.js (ES module), content-script.js (classic script), unsaid_wasm_bg.wasm (the
//   release web build), manifest.json.
//
// The content script runs only on the origins in UNSAID_EXTENSION_MATCHES (comma-separated
// Chrome match patterns). The default is the demo's own origins (`http://localhost/*` and
// `http://127.0.0.1/*`, any port: the attack lab's phishing frame lives on 127.0.0.1). A
// deployment builds its own copy with its site's origins, which is all the access the extension
// asks for (no host permissions; `storage` for the OPAQUE pins).
//
// The packaged WASM must pass tools/check-release-wasm.mjs (CLAUDE.md rule 7): an insecure-demo
// build never reaches the extension.

import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const dist = join(here, "dist");
const wasmDir = join(repo, "crates", "unsaid-wasm", "pkg", "web");

const DEFAULT_MATCHES = ["http://localhost/*", "http://127.0.0.1/*"];
const matches = (process.env["UNSAID_EXTENSION_MATCHES"] ?? DEFAULT_MATCHES.join(","))
  .split(",")
  .map((m) => m.trim())
  .filter((m) => m.length > 0);
if (matches.length === 0) throw new Error("UNSAID_EXTENSION_MATCHES names no origin");
for (const m of matches) {
  if (!/^https?:\/\/[^/*]+(:\d+)?\/\*$/.test(m)) {
    throw new Error(`UNSAID_EXTENSION_MATCHES: ${m} is not an http(s) host pattern like https://example.com/*`);
  }
}

const release = spawnSync(process.execPath, [join(repo, "tools", "check-release-wasm.mjs"), wasmDir], { stdio: "inherit" });
if (release.status !== 0) throw new Error("the web WASM build is not a release build (check-release-wasm)");

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

const common = { bundle: true, target: "chrome116", legalComments: "none", logLevel: "warning", charset: "utf8" };
await build({ ...common, entryPoints: [join(here, "src", "service-worker.ts")], format: "esm", outfile: join(dist, "service-worker.js") });
await build({ ...common, entryPoints: [join(here, "src", "content-script.ts")], format: "iife", outfile: join(dist, "content-script.js") });
copyFileSync(join(wasmDir, "unsaid_wasm_bg.wasm"), join(dist, "unsaid_wasm_bg.wasm"));

const manifest = JSON.parse(readFileSync(join(here, "manifest.json"), "utf8"));
manifest.content_scripts[0].matches = matches;
writeFileSync(join(dist, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);

process.stdout.write(`extension: built ${dist} for ${matches.join(", ")}\n`);
