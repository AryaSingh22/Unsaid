// npm package smoke test (S35b, D-097):
//
//   node tools/npm-smoke/run.mjs [--keep]
//
//   1. `pnpm pack` each published package (its prepack builds it), into a new temporary
//      directory outside the workspace;
//   2. a clean app there depends on the seven tarballs (npm `overrides` pin every transitive
//      @unsaid/* and passport-unsaid to its tarball, so nothing comes from the registry) plus the
//      third-party packages an app brings itself, and `npm install --ignore-scripts` (our packages
//      need no install scripts);
//   3. consumer.ts must typecheck against the shipped .d.ts (tsc, NodeNext, skipLibCheck off for
//      our packages' declarations);
//   4. smoke.mjs registers (with a ZK policy proof), verifies, logs in and reaches a Passport route
//      with the installed packages, and renders the React hook.
//
// The temporary directory is removed unless --keep. Needs network access to the npm registry for
// the third-party packages, and a MongoDB binary (mongodb-memory-server downloads one).

import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "..", "..");
const keep = process.argv.includes("--keep");

/** The published packages, in dependency order (directory → name). */
const PACKAGES = [
  ["packages/wasm", "@unsaid/wasm"],
  ["tools/blocklist", "@unsaid/blocklist"],
  ["circuits/policy-js", "@unsaid/policy-circuit"],
  ["packages/client", "@unsaid/client"],
  ["packages/server", "@unsaid/server"],
  ["packages/react", "@unsaid/react"],
  ["packages/passport", "passport-unsaid"],
];

/** Runs a command; throws if it fails or outlives `timeout` ms (default 15 minutes). */
function run(cmd, args, cwd, timeout = 15 * 60_000) {
  console.log(`$ ${cmd} ${args.join(" ")}   (in ${cwd})`);
  // pnpm, npm and npx are .cmd shims on Windows, which only a shell runs: quote paths for it.
  const win = process.platform === "win32";
  const argv = win ? args.map((a) => (/[\s"]/.test(a) ? `"${a}"` : a)) : args;
  const res = spawnSync(cmd, argv, { cwd, stdio: "inherit", shell: win, timeout });
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args[0]} failed (${res.error?.code ?? `exit ${res.status ?? "signal"}`})`);
  }
}

const manifest = (dir) => JSON.parse(readFileSync(join(REPO, dir, "package.json"), "utf8"));

const tmp = mkdtempSync(join(tmpdir(), "unsaid-npm-smoke-"));
if (!relative(REPO, tmp).startsWith("..")) {
  console.error(`npm-smoke: ${tmp} is inside the workspace`);
  process.exit(1);
}
const tarballs = join(tmp, "tarballs");
const app = join(tmp, "app");
mkdirSync(tarballs);
mkdirSync(app);
let ok = false;
try {
  // 1. pack
  const files = {};
  for (const [dir, name] of PACKAGES) {
    const before = new Set(readdirSync(tarballs));
    run("pnpm", ["pack", "--pack-destination", tarballs], join(REPO, dir));
    const added = readdirSync(tarballs).filter((f) => !before.has(f));
    if (added.length !== 1) throw new Error(`pnpm pack of ${name} wrote ${added.length} files`);
    files[name] = `file:../tarballs/${added[0]}`;
  }

  // 2. a clean app: our tarballs + what an app installs itself, at the workspace's ranges
  const server = manifest("packages/server");
  const passport = manifest("packages/passport");
  const react = manifest("packages/react");
  const pkg = {
    name: "unsaid-npm-smoke",
    private: true,
    type: "module",
    dependencies: {
      ...files,
      express: server.dependencies.express,
      mongodb: server.dependencies.mongodb,
      "mongodb-memory-server": server.devDependencies["mongodb-memory-server"],
      passport: passport.devDependencies.passport,
      react: react.devDependencies.react,
      "react-dom": react.devDependencies["react-dom"],
    },
    devDependencies: {
      "@types/express": server.devDependencies["@types/express"],
      "@types/node": server.devDependencies["@types/node"],
      "@types/react": react.devDependencies["@types/react"],
      typescript: server.devDependencies.typescript,
    },
    overrides: files,
  };
  writeFileSync(join(app, "package.json"), JSON.stringify(pkg, null, 2) + "\n");
  for (const f of ["smoke.mjs", "consumer.ts", "tsconfig.json"]) copyFileSync(join(HERE, f), join(app, f));
  run("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund"], app);

  // 3. types, 4. behaviour
  run("npx", ["tsc", "-p", "tsconfig.json"], app);
  console.log("ok  consumer.ts typechecks against the installed .d.ts");
  run("node", ["smoke.mjs"], app);
  ok = true;
} catch (e) {
  console.error(`npm-smoke: FAILED: ${e instanceof Error ? e.message : String(e)}`);
} finally {
  if (keep || !ok) console.log(`npm-smoke: kept ${tmp}`);
  else rmSync(tmp, { recursive: true, force: true });
}
if (!ok) process.exit(1);
console.log("npm-smoke: passed");
