import { expect, test } from '@playwright/test';
import { BLOCKLIST_ROOT, PolicyVerifier } from '../src/node.js';

const minLen = 15;
const blocklistRoot = BLOCKLIST_ROOT;
const regBinding = 0x0123456789abcdefn;
const regBindingHex = '0x' + regBinding.toString(16);

/** Requests to Aztec's CRS hosts: none, the page serves the pinned CRS itself (R7 I4, D-086). */
let cdnRequests: string[] = [];

test.beforeEach(async ({ page }) => {
  cdnRequests = [];
  await page.context().route(/^https?:\/\/crs\.aztec-(cdn\.foundation|labs\.com)\//, (route) => {
    cdnRequests.push(route.request().url());
    return route.abort();
  });
  await page.goto('/');
  await expect(page.locator('#status')).toHaveText('ready');
});

test.afterEach(() => {
  expect(cdnRequests).toEqual([]);
});

for (const threads of [1, 4]) {
  test(`browser proof (${threads} thread(s)) is verified by the Node verifier`, async ({ page }) => {
    const prove = () =>
      page.evaluate(
        ([m, b, t]) => window.policyLab.prove('correct horse battery staple', m, b, t),
        [minLen, regBindingHex, threads] as const,
      );
    // The first run is cold (same-origin CRS fetch, WASM compile); the second shows steady-state proving.
    const cold = await prove();
    const r = await prove();
    expect(cold.ok, cold.reason).toBe(true);
    expect(r.ok, r.reason).toBe(true);
    expect(r.crossOriginIsolated).toBe(true);
    const proof = Uint8Array.from(r.proof ?? []);
    console.log(
      `browser proving time, ${threads} thread(s): cold ${Math.round(cold.ms ?? 0)} ms, ` +
        `warm ${Math.round(r.ms ?? 0)} ms (proof ${proof.length} bytes)`,
    );

    const verifier = await PolicyVerifier.create();
    try {
      expect(await verifier.verify(proof, { minLen, blocklistRoot, regBinding })).toBe(true);
      expect(await verifier.verify(proof, { minLen, blocklistRoot, regBinding: regBinding + 1n })).toBe(false);
      expect(await verifier.verify(proof, { minLen: minLen + 1, blocklistRoot, regBinding })).toBe(false);
    } finally {
      await verifier.destroy();
    }
  });
}

test('the browser cannot prove a short password', async ({ page }) => {
  const r = await page.evaluate(([b]) => window.policyLab.prove('Xq9!vRt~zK4', 15, b, 1), [regBindingHex] as const);
  expect(r).toMatchObject({ ok: false, reason: 'password is shorter than min_len' });
});

test('the browser cannot prove a blocklisted password', async ({ page }) => {
  const r = await page.evaluate(([b]) => window.policyLab.prove('password', 8, b, 1), [regBindingHex] as const);
  expect(r).toMatchObject({ ok: false, reason: 'password is on the blocklist' });
});
