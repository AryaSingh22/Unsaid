// Test page only: exposes the prover to Playwright. Never logs the password.
import circuitJson from '../artifacts/policy.json' with { type: 'json' };
import treeUrl from '../../../tools/blocklist/out/tree.bin?url';
import crsUrl from '../artifacts/policy.crs?url';
import { BLOCKLIST_ROOT, BlocklistTree, PolicyCrs, PolicyProofError, provePolicy, type CompiledCircuit } from '../src/index.js';

/** What `window.policyLab.prove` returns to the test. */
export interface BrowserProveResult {
  ok: boolean;
  reason?: string;
  proof?: number[];
  publicInputs?: string[];
  ms?: number;
  threads: number;
  crossOriginIsolated: boolean;
}

declare global {
  interface Window {
    policyLab: {
      prove(password: string, minLen: number, regBindingHex: string, threads: number): Promise<BrowserProveResult>;
    };
  }
}

const circuit = circuitJson as unknown as CompiledCircuit;
let tree: Promise<BlocklistTree> | undefined;

/** Downloads the whole tree file once (D-083); nothing fetched depends on the password. */
function loadTree(): Promise<BlocklistTree> {
  tree ??= fetch(treeUrl)
    .then((r) => r.arrayBuffer())
    .then((b) => BlocklistTree.load(new Uint8Array(b), BLOCKLIST_ROOT));
  return tree;
}

let crs: Promise<PolicyCrs> | undefined;

/** The pinned CRS, served same-origin and checked against its SHA-256 (D-086): no CDN request. */
function loadCrs(): Promise<PolicyCrs> {
  crs ??= fetch(crsUrl)
    .then((r) => r.arrayBuffer())
    .then((b) => PolicyCrs.load(new Uint8Array(b)));
  return crs;
}

window.policyLab = {
  async prove(password, minLen, regBindingHex, threads) {
    const pw = new TextEncoder().encode(password);
    const base = { threads, crossOriginIsolated: self.crossOriginIsolated };
    const t0 = performance.now();
    try {
      const pub = { minLen, blocklistRoot: BLOCKLIST_ROOT, regBinding: BigInt(regBindingHex) };
      const p = await provePolicy(circuit, await loadTree(), pw, pub, { crs: await loadCrs(), threads });
      return { ...base, ok: true, proof: Array.from(p.proof), publicInputs: p.publicInputs, ms: performance.now() - t0 };
    } catch (e) {
      return { ...base, ok: false, reason: e instanceof PolicyProofError ? e.reason : 'error' };
    } finally {
      pw.fill(0);
    }
  },
};
document.getElementById('status')!.textContent = 'ready';
