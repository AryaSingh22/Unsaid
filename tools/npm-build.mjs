// npm build of one workspace package (S35b, D-097). Run from the package directory, by its
// `build` and `prepack` scripts, so `pnpm pack` / `pnpm publish` always ship a fresh build:
//
//   1. dist/ is removed and rebuilt with `tsc -p tsconfig.build.json` (JS + .d.ts, src only).
//   2. @unsaid/client: the worker URL `new URL("./worker.ts", import.meta.url)` becomes
//      `./worker.js` (exactly one, so bundlers still emit the worker as its own chunk).
//   3. Checks on dist/: every relative import ends in `.js` and its file exists; no import of
//      the old `unsaid-wasm` link names; every bare import is a Node builtin, the package itself,
//      or one of its dependencies / peerDependencies (never a devDependency); every
//      publishConfig.exports target exists.
//   4. Package assets: @unsaid/blocklist's out/tree.bin must match root.json's treeSha256;
//      @unsaid/policy-circuit's artifacts must be present.
//   5. LICENSE-MIT and LICENSE-APACHE are copied from the repository root.
//
// Prints file names, counts and hashes only.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { builtinModules, createRequire } from "node:module";
import { copyFileSync, existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const PKG = process.cwd();
const manifest = JSON.parse(readFileSync(join(PKG, "package.json"), "utf8"));
const NAME = manifest.name;
const DIST = join(PKG, "dist");

function fail(msg) {
  console.error(`npm-build ${NAME}: ${msg}`);
  process.exit(1);
}

// 1. tsc
rmSync(DIST, { recursive: true, force: true });
const require = createRequire(join(PKG, "package.json"));
const tsPkg = require.resolve("typescript/package.json");
const tsc = join(dirname(tsPkg), JSON.parse(readFileSync(tsPkg, "utf8")).bin.tsc);
const res = spawnSync(process.execPath, [tsc, "-p", "tsconfig.build.json"], { cwd: PKG, stdio: "inherit" });
if (res.status !== 0) fail(`tsc failed (exit ${res.status ?? "signal"})`);

/** Every .js file under dist/, relative paths. */
function jsFiles(dir = DIST) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return jsFiles(p);
    return e.name.endsWith(".js") || e.name.endsWith(".d.ts") ? [p] : [];
  });
}

// 2. the client's worker URL
if (NAME === "@unsaid/client") {
  const file = join(DIST, "client.js");
  const src = readFileSync(file, "utf8");
  const from = 'new URL("./worker.ts", import.meta.url)';
  const count = src.split(from).length - 1;
  if (count !== 1) fail(`expected one ${from} in dist/client.js, found ${count}`);
  writeFileSync(file, src.replace(from, 'new URL("./worker.js", import.meta.url)'));
  if (!existsSync(join(DIST, "worker.js"))) fail("dist/worker.js is missing");
}

// 3. imports
const allowed = new Set([NAME, ...Object.keys(manifest.dependencies ?? {}), ...Object.keys(manifest.peerDependencies ?? {})]);
const builtins = new Set(builtinModules);
// Static `from "x"`, side-effect `import "x"`, dynamic `import("x")`, and the worker URL.
const SPEC = /(\bfrom\s*|\bimport\s*\(?\s*|new URL\(\s*)["']([^"']+)["']/g;
let files = 0;
let imports = 0;
for (const file of jsFiles()) {
  files++;
  const text = readFileSync(file, "utf8");
  for (const m of text.matchAll(SPEC)) {
    const spec = m[2];
    imports++;
    const where = `${relative(PKG, file)}: "${spec}"`;
    if (m[1].startsWith("new URL")) {
      // An asset or the worker, by URL: the file or directory must ship in the package.
      if (spec.startsWith(".") && !existsSync(resolve(dirname(file), spec))) fail(`URL of a missing file: ${where}`);
      continue;
    }
    if (spec.startsWith(".")) {
      const isDts = file.endsWith(".d.ts");
      if (!spec.endsWith(".js")) fail(`relative import without .js: ${where}`);
      const target = resolve(dirname(file), isDts ? spec.replace(/\.js$/, ".d.ts") : spec);
      if (!existsSync(target)) fail(`relative import of a missing file: ${where}`);
      continue;
    }
    if (spec.startsWith("node:") || builtins.has(spec)) continue;
    const pkg = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0];
    if (pkg === "unsaid-wasm" || pkg === "unsaid-wasm-node") fail(`import of the workspace link ${where}`);
    if (!allowed.has(pkg)) fail(`import of ${pkg}, which is not a dependency or peerDependency: ${where}`);
  }
}

// publishConfig.exports targets
function targets(e) {
  if (typeof e === "string") return [e];
  return Object.values(e ?? {}).flatMap(targets);
}
const exportsMap = manifest.publishConfig?.exports;
if (exportsMap === undefined) fail("no publishConfig.exports");
for (const t of targets(exportsMap)) {
  if (!existsSync(join(PKG, t))) fail(`publishConfig.exports target ${t} does not exist`);
}

// 4. assets
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
if (NAME === "@unsaid/blocklist") {
  const want = JSON.parse(readFileSync(join(PKG, "root.json"), "utf8")).treeSha256;
  const tree = join(PKG, "out", "tree.bin");
  if (!existsSync(tree)) fail("out/tree.bin is missing: pnpm --filter @unsaid/blocklist build-list");
  const have = sha256(tree);
  if (have !== want) fail(`out/tree.bin SHA-256 ${have} differs from root.json treeSha256 ${want}`);
  console.log(`npm-build ${NAME}: out/tree.bin matches root.json (${have})`);
}
if (NAME === "@unsaid/policy-circuit") {
  for (const f of ["policy.json", "policy.vk", "policy.crs"]) {
    if (!existsSync(join(PKG, "artifacts", f))) fail(`artifacts/${f} is missing`);
  }
}

// 5. licenses
for (const f of ["LICENSE-MIT", "LICENSE-APACHE"]) copyFileSync(join(REPO, f), join(PKG, f));

console.log(`npm-build ${NAME}: dist/ ok (${files} files, ${imports} imports checked)`);
