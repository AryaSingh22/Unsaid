// Test page only: exposes the prover to Playwright. Never logs the password.
import circuitJson from '../artifacts/policy.json' with { type: 'json' };
import { PolicyProofError, proveLength, type CompiledCircuit } from '../src/index.js';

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

window.policyLab = {
  async prove(password, minLen, regBindingHex, threads) {
    const pw = new TextEncoder().encode(password);
    const base = { threads, crossOriginIsolated: self.crossOriginIsolated };
    const t0 = performance.now();
    try {
      const p = await proveLength(circuit, pw, { minLen, regBinding: BigInt(regBindingHex) }, { threads });
      return { ...base, ok: true, proof: Array.from(p.proof), publicInputs: p.publicInputs, ms: performance.now() - t0 };
    } catch (e) {
      return { ...base, ok: false, reason: e instanceof PolicyProofError ? e.reason : 'error' };
    } finally {
      pw.fill(0);
    }
  },
};
document.getElementById('status')!.textContent = 'ready';
