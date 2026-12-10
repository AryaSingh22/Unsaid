#!/usr/bin/env node
// Release notes for a tagged version (S35a, D-096; SPEC §13.1 "each release publishes SHA-256
// hashes and SRI strings for the bundles"). Reads what tools/release-build.sh all wrote to
// target/release-hashes (SHA256SUMS + integrity.json, from tools/hash-bundles.mjs) and the
// version's CHANGELOG.md section, and prints Markdown to stdout.
//
//   node tools/release-notes.mjs --version 0.1.0 --commit <sha> \
//     --hashes target/release-hashes --changelog CHANGELOG.md [--tarballs target/release-assets]
//
// With --tarballs DIR it also packs each bundle directory into DIR as a deterministic .tar.gz
// (sorted names, fixed mtime from SOURCE_DATE_EPOCH or 0, numeric owner 0, gzip -n) and lists
// their SHA-256. Needs GNU tar and gzip (the Linux release runner and WSL have both).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

/** The bundle directories release-build.sh hashes, in the order the notes list them. */
const BUNDLES = [
  { dir: "crates/unsaid-wasm/pkg/web", asset: "unsaid-wasm-web", title: "WASM bindings, web target" },
  { dir: "crates/unsaid-wasm/pkg/node", asset: "unsaid-wasm-node", title: "WASM bindings, Node target" },
  { dir: "apps/demo/dist", asset: "unsaid-demo-dist", title: "Demo and attack lab (lab only, throwaway passwords, never a real login)" },
  { dir: "extension/dist", asset: "unsaid-extension", title: "Browser extension (MV3)" },
];

function fail(message) {
  process.stderr.write(`release-notes: ${message}\n`);
  process.exit(1);
}

function parseArgs(argv) {
  const known = new Set(["--version", "--commit", "--hashes", "--changelog", "--tarballs"]);
  const args = {};
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!known.has(key)) fail(`unknown argument ${key}`);
    if (value === undefined || value.startsWith("--")) fail(`${key} needs a value`);
    args[key.slice(2)] = value;
  }
  for (const required of ["version", "commit", "hashes", "changelog"]) {
    if (!args[required]) fail(`--${required} is required`);
  }
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(args.version)) fail(`bad version ${args.version}`);
  if (!/^[0-9a-f]{40}$/.test(args.commit)) fail("--commit must be a full 40-hex commit id");
  return args;
}

/** The body of `## [version] ...` up to the next `## ` heading, without the heading. */
function changelogSection(path, version) {
  const lines = readFileSync(path, "utf8").split("\n");
  const heading = `## [${version}]`;
  const start = lines.findIndex((line) => line.startsWith(heading));
  if (start < 0) fail(`${path} has no "${heading}" section`);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => line.startsWith("## ") || /^\[[^\]]+\]: /.test(line));
  return { heading: lines[start].slice(3), body: (end < 0 ? rest : rest.slice(0, end)).join("\n").trim() };
}

function readHashes(dir) {
  const integrityPath = join(dir, "integrity.json");
  const sumsPath = join(dir, "SHA256SUMS");
  if (!existsSync(integrityPath) || !existsSync(sumsPath)) {
    fail(`${dir} lacks integrity.json or SHA256SUMS; run bash tools/release-build.sh all first`);
  }
  const integrity = JSON.parse(readFileSync(integrityPath, "utf8"));
  const sums = readFileSync(sumsPath, "utf8").trim().split("\n");
  // The two files come from one run of hash-bundles.mjs; refuse notes from a mixed directory.
  for (const line of sums) {
    const match = /^([0-9a-f]{64}) {2}(.+)$/.exec(line);
    if (!match) fail(`bad SHA256SUMS line: ${line}`);
    if (integrity[match[2]]?.sha256 !== match[1]) fail(`SHA256SUMS and integrity.json disagree on ${match[2]}`);
  }
  if (sums.length !== Object.keys(integrity).length) fail("SHA256SUMS and integrity.json list different files");
  return integrity;
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function packTarballs(outDir, version) {
  mkdirSync(outDir, { recursive: true });
  const mtime = `@${process.env.SOURCE_DATE_EPOCH ?? "0"}`;
  const packed = [];
  for (const bundle of BUNDLES) {
    if (!existsSync(bundle.dir)) fail(`${bundle.dir} is missing; run bash tools/release-build.sh all first`);
    const file = join(outDir, `${bundle.asset}-v${version}.tar.gz`);
    const tar = execFileSync(
      "tar",
      ["--sort=name", `--mtime=${mtime}`, "--owner=0", "--group=0", "--numeric-owner",
        "--format=gnu", "-cf", "-", "-C", bundle.dir, "."],
      { maxBuffer: 1 << 30, env: { ...process.env, LC_ALL: "C", TZ: "UTC" } },
    );
    writeFileSync(file, execFileSync("gzip", ["-9n"], { input: tar, maxBuffer: 1 << 30 }));
    packed.push({ ...bundle, file: `${bundle.asset}-v${version}.tar.gz`, sha256: sha256File(file) });
  }
  return packed;
}

/** Which bundle a hashed path belongs to; hash-bundles.mjs names files by their repo path. */
function bundleOf(path) {
  return BUNDLES.find((b) => path === b.dir || path.startsWith(`${b.dir}/`));
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const { heading, body } = changelogSection(args.changelog, args.version);
  const integrity = readHashes(args.hashes);
  const tarballs = args.tarballs ? packTarballs(resolve(args.tarballs), args.version) : [];
  const tag = `v${args.version}`;
  const paths = Object.keys(integrity).sort();
  const unknown = paths.filter((p) => !bundleOf(p));
  if (unknown.length) fail(`hashed files outside the known bundles: ${unknown.join(", ")}`);

  const out = [];
  out.push(`# Unsaid ${tag}`, "");
  out.push(`Built from commit \`${args.commit}\` by \`tools/release-build.sh all\`. ${paths.length} files.`, "");
  out.push(`## Changes (${heading})`, "", body, "");

  out.push("## Verify this release", "");
  out.push("1. The tag is signed: `git fetch --tags && git tag -v " + tag + "` (docs/release.md).");
  out.push("2. Rebuild from the tag and compare: `git switch --detach " + tag +
    " && bash tools/release-build.sh all && diff target/release-hashes/SHA256SUMS SHA256SUMS`," +
    " with `SHA256SUMS` from this release. Both must be identical (docs/reproducible-builds.md).");
  out.push("3. Pages that load the WASM or the bundles from your own origin should pin them with the" +
    " `integrity` values below (Subresource Integrity, SHA-384).", "");

  if (tarballs.length) {
    out.push("## Release assets", "", "| Asset | Contents | SHA-256 |", "|---|---|---|");
    for (const t of tarballs) out.push(`| \`${t.file}\` | ${t.title} (\`${t.dir}\`) | \`${t.sha256}\` |`);
    out.push("", "Each archive is packed deterministically (sorted names, fixed mtime, numeric owner 0," +
      " `gzip -n`); `SHA256SUMS` and `integrity.json` cover every file inside them.", "");
  }

  out.push("## Bundle hashes and SRI", "");
  for (const bundle of BUNDLES) {
    const files = paths.filter((p) => bundleOf(p) === bundle);
    if (!files.length) continue;
    out.push(`### ${bundle.title}`, "", `\`${bundle.dir}\`, ${files.length} files.`, "");
    out.push("<details><summary>SHA-256 and SRI per file</summary>", "");
    out.push("| File | Bytes | SHA-256 | SRI |", "|---|---:|---|---|");
    for (const p of files) {
      const entry = integrity[p];
      out.push(`| \`${p.slice(bundle.dir.length + 1)}\` | ${entry.bytes} | \`${entry.sha256}\` | \`${entry.integrity}\` |`);
    }
    out.push("", "</details>", "");
  }
  process.stdout.write(`${out.join("\n").trimEnd()}\n`);
}

main();
