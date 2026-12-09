/**
 * The policy proof's assets (SPEC §12.3, S33c): the compiled circuit `policy.json`, the
 * blocklist tree file `tree.bin` and the proof system's CRS `policy.crs`, served from the demo's
 * own origin under {@link POLICY_BASE}, so a registration contacts no third party (D-086).
 *
 * The files are read and checked once, at startup, and served from memory, so the bytes checked
 * are the bytes served:
 * - `DEMO_POLICY.blocklistRoot` (compiled into the page) must equal the committed root
 *   (`tools/blocklist/root.json`, which the server's verifier also uses by default);
 * - `tree.bin` must exist and match `root.json`'s `treeSha256`. It is gitignored: a fresh clone
 *   builds it with `pnpm --filter @unsaid/blocklist build-list`.
 *
 * `policy.crs` is not checked here: the client checks it against the SHA-256 pinned in
 * `@unsaid/policy-circuit` before bb.js sees it, and the server's verifier checks its own read of
 * the same file the same way. `policy.json` needs no pin: the server verifies with its committed
 * verification key, so a different circuit only makes the proof fail.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { Router, type Request, type Response } from "express";
import { BLOCKLIST_ROOT, BLOCKLIST_TREE_SHA256 } from "@unsaid/policy-circuit/blocklist";

import { DEMO_POLICY, POLICY_BASE } from "../shared/config.js";

const repoRoot = fileURLToPath(new URL("../../../../", import.meta.url));

/** Where the three files live in the repository. */
export interface PolicyFiles {
  readonly circuit: string;
  readonly tree: string;
  readonly crs: string;
}

/** The committed artifacts and the locally built tree file. */
export const REPO_POLICY_FILES: PolicyFiles = Object.freeze({
  circuit: `${repoRoot}circuits/policy-js/artifacts/policy.json`,
  tree: `${repoRoot}tools/blocklist/out/tree.bin`,
  crs: `${repoRoot}circuits/policy-js/artifacts/policy.crs`,
});

/** What the files are checked against. */
export interface PolicyPins {
  /** The root the page proves against (`0x` + 64 hex digits). */
  readonly blocklistRoot: string;
  /** The committed root, from `root.json`. */
  readonly committedRoot: bigint;
  /** SHA-256 (hex) of `tree.bin`, from `root.json`. */
  readonly treeSha256: string;
}

/** The demo's own pins. */
export const DEMO_POLICY_PINS: PolicyPins = Object.freeze({
  blocklistRoot: DEMO_POLICY.blocklistRoot,
  committedRoot: BLOCKLIST_ROOT,
  treeSha256: BLOCKLIST_TREE_SHA256,
});

/** A file, or a check, that keeps the demo from starting. The message names the fix. */
export class PolicyAssetError extends Error {
  override name = "PolicyAssetError";
}

/** One served file. */
interface Asset {
  readonly type: string;
  readonly bytes: Buffer;
  /** Strong validator: the file's SHA-256. */
  readonly etag: string;
}

/** The checked files, by served path. */
export type PolicyAssets = ReadonlyMap<string, Asset>;

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function read(path: string, what: string, fix: string): Buffer {
  try {
    return readFileSync(path);
  } catch {
    throw new PolicyAssetError(`policy proof: cannot read ${what} (${path}); ${fix}`);
  }
}

/** Reads and checks the three files. Throws {@link PolicyAssetError} on any problem. */
export function loadPolicyAssets(files: PolicyFiles = REPO_POLICY_FILES, pins: PolicyPins = DEMO_POLICY_PINS): PolicyAssets {
  const committed = `0x${pins.committedRoot.toString(16).padStart(64, "0")}`;
  if (pins.blocklistRoot !== committed) {
    throw new PolicyAssetError(
      `policy proof: DEMO_POLICY.blocklistRoot (${pins.blocklistRoot}) is not the committed root ${committed} (tools/blocklist/root.json)`,
    );
  }
  const command = "`pnpm --filter @unsaid/blocklist build-list` (needs cargo)";
  const tree = read(files.tree, "the blocklist tree file", `build it with ${command}`);
  const treeSha = sha256(tree);
  if (treeSha !== pins.treeSha256) {
    throw new PolicyAssetError(
      `policy proof: ${files.tree} does not match root.json's treeSha256 (got ${treeSha}); rebuild it with ${command}`,
    );
  }
  const committedFile = "it is committed: restore it with git";
  const circuit = read(files.circuit, "the compiled circuit", committedFile);
  const crs = read(files.crs, "the CRS", committedFile);
  const asset = (type: string, bytes: Buffer, sha = sha256(bytes)): Asset => ({ type, bytes, etag: `"${sha}"` });
  return new Map([
    [`${POLICY_BASE}/policy.json`, asset("application/json", circuit)],
    [`${POLICY_BASE}/tree.bin`, asset("application/octet-stream", tree, treeSha)],
    [`${POLICY_BASE}/policy.crs`, asset("application/octet-stream", crs)],
  ]);
}

/**
 * Serves `assets` on `GET` (and `HEAD`) at their paths. `Cache-Control: no-cache` with the
 * SHA-256 as `ETag`: a browser asks again on every load and gets `304` while the file is the
 * same, so a rebuilt tree is never served stale. Anything else falls through.
 */
export function policyAssetsRouter(assets: PolicyAssets): Router {
  const router = Router();
  router.get(/.*/, (req: Request, res: Response, next) => {
    const asset = assets.get(req.path);
    if (asset === undefined) {
      next();
      return;
    }
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("ETag", asset.etag);
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    if (req.headers["if-none-match"] === asset.etag) {
      res.status(304).end();
      return;
    }
    res.setHeader("Content-Type", asset.type);
    res.status(200).end(asset.bytes);
  });
  return router;
}
