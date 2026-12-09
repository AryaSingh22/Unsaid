/**
 * The policy proof's assets (S33c): the demo starts only with the committed root and a tree file
 * that matches `root.json`, and serves the checked bytes from its own origin.
 * Needs `tools/blocklist/out/tree.bin` (`pnpm --filter @unsaid/blocklist build-list`), as
 * `pnpm -r test` already does.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";

import express from "express";

import { DEMO_POLICY } from "../shared/config.js";
import { DEMO_POLICY_PINS, loadPolicyAssets, PolicyAssetError, policyAssetsRouter, REPO_POLICY_FILES } from "./policy-assets.js";

const scratch = mkdtempSync(join(tmpdir(), "unsaid-demo-policy-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

describe("loadPolicyAssets", () => {
  it("loads the committed artifacts and the built tree; the page's root is the committed one", () => {
    const assets = loadPolicyAssets();
    assert.deepEqual([...assets.keys()], [DEMO_POLICY.circuitUrl, DEMO_POLICY.treeUrl, DEMO_POLICY.crsUrl]);
    const tree = assets.get(DEMO_POLICY.treeUrl);
    assert.equal(tree?.etag, `"${DEMO_POLICY_PINS.treeSha256}"`);
    assert.equal(DEMO_POLICY.blocklistRoot, `0x${DEMO_POLICY_PINS.committedRoot.toString(16).padStart(64, "0")}`);
  });

  it("refuses a page root that is not the committed one", () => {
    const pins = { ...DEMO_POLICY_PINS, blocklistRoot: `0x${"1".repeat(64)}` };
    assert.throws(() => loadPolicyAssets(REPO_POLICY_FILES, pins), (e: unknown) => {
      return e instanceof PolicyAssetError && e.message.includes("not the committed root");
    });
  });

  it("refuses a missing tree file and names the command that builds it", () => {
    const files = { ...REPO_POLICY_FILES, tree: join(scratch, "missing.bin") };
    assert.throws(() => loadPolicyAssets(files), (e: unknown) => {
      return e instanceof PolicyAssetError && e.message.includes("pnpm --filter @unsaid/blocklist build-list");
    });
  });

  it("refuses a tree file with one byte changed", () => {
    const bytes = readFileSync(REPO_POLICY_FILES.tree);
    bytes.writeUInt8(bytes.readUInt8(bytes.length - 1) ^ 1, bytes.length - 1);
    const tampered = join(scratch, "tree.bin");
    writeFileSync(tampered, bytes);
    assert.throws(() => loadPolicyAssets({ ...REPO_POLICY_FILES, tree: tampered }), (e: unknown) => {
      return e instanceof PolicyAssetError && e.message.includes("does not match root.json's treeSha256");
    });
  });
});

describe("policyAssetsRouter", () => {
  it("serves the checked bytes with an ETag, answers 304 on a match, and passes other paths on", async () => {
    const assets = loadPolicyAssets();
    const app = express();
    app.use(policyAssetsRouter(assets));
    app.use((_req, res) => {
      res.status(404).end();
    });
    const server = createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      for (const url of [DEMO_POLICY.circuitUrl, DEMO_POLICY.treeUrl, DEMO_POLICY.crsUrl]) {
        const res = await fetch(base + url);
        assert.equal(res.status, 200, url);
        const body = Buffer.from(await res.arrayBuffer());
        assert.ok(body.equals(assets.get(url)?.bytes ?? Buffer.alloc(0)), url);
        const sha = createHash("sha256").update(body).digest("hex");
        assert.equal(res.headers.get("etag"), `"${sha}"`);
        assert.equal(res.headers.get("cache-control"), "no-cache");
        assert.equal(res.headers.get("x-content-type-options"), "nosniff");
        const again = await fetch(base + url, { headers: { "If-None-Match": `"${sha}"` } });
        assert.equal(again.status, 304);
      }
      assert.equal((await fetch(`${base}${DEMO_POLICY.circuitUrl}`)).headers.get("content-type"), "application/json");
      assert.equal((await fetch(`${base}/policy/other.bin`)).status, 404);
      assert.equal((await fetch(`${base}/policy/policy.json`, { method: "POST" })).status, 404);
    } finally {
      server.close();
    }
  });
});
