import { defineConfig } from 'vite';

// Test page for the browser half of S28 (e2e/browser-proof.spec.ts). Cross-origin isolation
// gives bb.js SharedArrayBuffer, so it can prove with more than one thread.
const isolation = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
};

export default defineConfig({
  root: 'web',
  server: { port: 5181, strictPort: true, headers: isolation, fs: { allow: ['..', '../../..'] } },
  optimizeDeps: { exclude: ['@aztec-foundation/bb.js', '@noir-lang/noir_js', '@noir-lang/acvm_js', '@noir-lang/noirc_abi'] },
});
