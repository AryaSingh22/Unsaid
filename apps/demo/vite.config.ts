import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

/**
 * The attack lab's insecure-demo WASM (nonce reuse, D-072) enters a build or the dev server only
 * with `UNSAID_LAB_INSECURE_DEMO=1` (owner ruling on R5 I4, D-074). Without it, the module that
 * finds it is replaced by an empty stand-in, so it cannot ship by accident.
 */
const insecureDemo = process.env["UNSAID_LAB_INSECURE_DEMO"] === "1";
if (!["1", "0", undefined].includes(process.env["UNSAID_LAB_INSECURE_DEMO"])) {
  throw new Error("UNSAID_LAB_INSECURE_DEMO must be 1 or 0");
}
/**
 * Subresource Integrity for the production build (SPEC §13.1, S25, D-076): after Vite has written
 * `dist/`, every `<script src>` and every `<link rel="stylesheet" | "modulepreload">` in
 * `index.html` gets `integrity="sha384-…"` of the file as written, so a browser refuses a changed
 * copy (CDN, cache, asset host). Only same-origin build assets are allowed; anything else, a tag
 * that already has an `integrity`, or an `index.html` with nothing to pin stops the build.
 * The Web Workers and the `.wasm` are loaded from inside the pinned entry script, which SRI
 * attributes cannot reach; their hashes are in the release manifest (tools/hash-bundles.mjs).
 * The `unsaid-wasm` `.wasm` is pinned from the entry script instead (`wasmPin` below, D-091);
 * the workers are not.
 */
function subresourceIntegrity(): Plugin {
  let outDir = "";
  let base = "/";
  return {
    name: "unsaid:sri",
    apply: "build",
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir);
      base = config.base;
    },
    writeBundle: {
      order: "post",
      sequential: true,
      handler() {
        const htmlPath = resolve(outDir, "index.html");
        const html = readFileSync(htmlPath, "utf8");
        let pinned = 0;
        const out = html.replace(/<(script|link)\b[^>]*>/g, (tag, kind: string) => {
          if (kind === "link" && !/\srel="(stylesheet|modulepreload)"/.test(tag)) return tag;
          const url = /\s(?:src|href)="([^"]*)"/.exec(tag)?.[1];
          if (url === undefined) {
            if (kind === "link") throw new Error(`SRI: <link> without href: ${tag}`);
            return tag; // an inline script: nothing to fetch
          }
          if (/\sintegrity=/.test(tag)) throw new Error(`SRI: already has integrity: ${tag}`);
          if (!url.startsWith(base) || url.startsWith("//") || /[?#]/.test(url)) {
            throw new Error(`SRI: not a same-origin build asset: ${url}`);
          }
          const file = resolve(outDir, url.slice(base.length));
          if (!file.startsWith(outDir + sep)) throw new Error(`SRI: outside ${outDir}: ${url}`);
          const digest = createHash("sha384").update(readFileSync(file)).digest("base64");
          pinned++;
          return tag.replace(/\s*\/?>$/, ` integrity="sha384-${digest}">`);
        });
        if (pinned === 0) throw new Error("SRI: index.html references no script or stylesheet");
        writeFileSync(htmlPath, out);
      },
    },
  };
}

/** The virtual module that gives the demo's clients their `.wasm` pin (S33b, D-091). */
const WASM_PIN_ID = "virtual:unsaid-wasm-pin";
const WASM_SPECIFIER = "unsaid-wasm/unsaid_wasm_bg.wasm";

/**
 * `import { unsaidWasm } from "virtual:unsaid-wasm-pin"` gives `{ url, integrity }` for
 * `@unsaid/client`'s `wasm` option: the URL Vite serves the `unsaid-wasm` `.wasm` at, and the
 * sha384 SRI hash of that same file, computed when the module is built. The module ends up in
 * the entry script, which `index.html` pins with SRI, so the HTML's hashes cover the entry
 * script and the entry script's covers the `.wasm`. The client fetches it with
 * `fetch(url, { integrity })`, and the browser refuses any other bytes.
 */
function wasmPin(): Plugin {
  return {
    name: "unsaid:wasm-pin",
    resolveId(id) {
      return id === WASM_PIN_ID ? `\0${WASM_PIN_ID}` : undefined;
    },
    async load(id) {
      if (id !== `\0${WASM_PIN_ID}`) return undefined;
      const resolved = await this.resolve(WASM_SPECIFIER, resolve(repoRoot, "apps/demo/index.html"));
      if (resolved === null || resolved.external) throw new Error(`wasm pin: cannot resolve ${WASM_SPECIFIER}`);
      const file = resolved.id.replace(/[?#].*$/, "");
      this.addWatchFile(file);
      const integrity = `sha384-${createHash("sha384").update(readFileSync(file)).digest("base64")}`;
      return [
        `import url from ${JSON.stringify(`${WASM_SPECIFIER}?url`)};`,
        `export const unsaidWasm = Object.freeze({ url, integrity: ${JSON.stringify(integrity)} });`,
      ].join("\n");
    },
  };
}

const insecureGlobOff =fileURLToPath(new URL("./src/web/insecure-glob.off.ts", import.meta.url));

export default defineConfig({
  plugins: [react(), wasmPin(), subresourceIntegrity()],
  resolve: {
    alias: insecureDemo ? [] : [{ find: /^\.\/insecure-glob$/, replacement: insecureGlobOff }],
  },
  // `@unsaid/client` and the WASM build are linked from outside this folder.
  server: { fs: { allow: [repoRoot] } },
  // Pre-bundling would break `new URL("./worker.ts", import.meta.url)` in `@unsaid/client` and
  // the `.wasm` URL in the wasm-bindgen glue, so both are served as they are.
  // `bcryptjs` is imported only by the lab's cracker worker (S23), and bb.js and NoirJS only by
  // the client's lazily imported policy prover (S33c), which the dependency scan does not reach:
  // found at run time, they would make Vite reload the page mid-attack or mid-registration.
  optimizeDeps: {
    exclude: ["unsaid-wasm", "@unsaid/client"],
    include: [
      "bcryptjs",
      "@unsaid/policy-circuit > @aztec-foundation/bb.js",
      "@unsaid/policy-circuit > @noir-lang/noir_js",
    ],
  },
  worker: { format: "es" },
  build: { target: "es2022" },
});
