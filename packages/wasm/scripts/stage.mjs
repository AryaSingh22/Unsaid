// Puts the wasm-pack output (crates/unsaid-wasm/pkg/{web,node}, gitignored) where @unsaid/wasm
// exports it (S35b, D-097).
//
//   node scripts/stage.mjs link   packages/wasm/{web,node} become links to pkg/{web,node}, so the
//                                 workspace always sees the latest wasm-pack build. Run by the root
//                                 postinstall and by postpack. A link may dangle until wasm-pack runs.
//   node scripts/stage.mjs copy   real copies of exactly the files the package ships, after
//                                 tools/check-release-wasm.mjs passes on the source (CLAUDE.md
//                                 rule 7). Run by prepack: pnpm pack does not follow links, and
//                                 wasm-pack's own `.gitignore` ("*") would empty the tarball.
//
// Prints file names and sizes only.

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readlinkSync, rmSync, symlinkSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REPO = resolve(PKG, "..", "..");
const SOURCE = join(REPO, "crates", "unsaid-wasm", "pkg");
const TARGETS = ["web", "node"];
// What each target ships; must match "files" in package.json.
const FILES = ["package.json", "unsaid_wasm.js", "unsaid_wasm.d.ts", "unsaid_wasm_bg.wasm", "unsaid_wasm_bg.wasm.d.ts"];
const LICENSES = ["LICENSE-MIT", "LICENSE-APACHE"];

function fail(msg) {
  console.error(`@unsaid/wasm stage: ${msg}`);
  process.exit(1);
}

/** lstat, or undefined if nothing is there (not even a dangling link). */
function lstatOrUndefined(path) {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}

function link() {
  for (const t of TARGETS) {
    const dest = join(PKG, t);
    const src = join(SOURCE, t);
    const st = lstatOrUndefined(dest);
    if (st?.isSymbolicLink() && resolve(dirname(dest), readlinkSync(dest)) === src) continue;
    if (st !== undefined) rmSync(dest, { recursive: true, force: true });
    if (process.platform === "win32") {
      // A junction needs no privilege; it takes an absolute target.
      symlinkSync(src, dest, "junction");
    } else {
      symlinkSync(relative(PKG, src), dest, "dir");
    }
  }
  const built = TARGETS.filter((t) => existsSync(join(SOURCE, t, "unsaid_wasm_bg.wasm")));
  const missing = TARGETS.filter((t) => !built.includes(t));
  console.log(
    `@unsaid/wasm: linked ${TARGETS.join(", ")} to crates/unsaid-wasm/pkg` +
      (missing.length === 0 ? "" : ` (not built yet: ${missing.join(", ")}; run wasm-pack)`),
  );
}

function copy() {
  for (const t of TARGETS) {
    for (const f of FILES) {
      if (!existsSync(join(SOURCE, t, f))) fail(`crates/unsaid-wasm/pkg/${t}/${f} is missing: build with tools/release-build.sh wasm`);
    }
  }
  // Rule 7: only a release build ships. The same check the release workflow runs on these dirs.
  const check = spawnSync(
    process.execPath,
    [join(REPO, "tools", "check-release-wasm.mjs"), ...TARGETS.map((t) => join(SOURCE, t))],
    { cwd: REPO, stdio: "inherit" },
  );
  if (check.status !== 0) fail("tools/check-release-wasm.mjs refused the wasm-pack output");

  for (const t of TARGETS) {
    const dest = join(PKG, t);
    rmSync(dest, { recursive: true, force: true });
    mkdirSync(dest);
    for (const f of FILES) {
      copyFileSync(join(SOURCE, t, f), join(dest, f));
      console.log(`@unsaid/wasm: ${t}/${f} (${lstatSync(join(dest, f)).size} bytes)`);
    }
  }
  for (const f of LICENSES) copyFileSync(join(REPO, f), join(PKG, f));
}

const mode = process.argv[2];
if (mode === "link") link();
else if (mode === "copy") copy();
else fail("usage: node scripts/stage.mjs link | copy");
