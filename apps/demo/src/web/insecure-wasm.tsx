/**
 * The attack lab's `insecure-demo` WebAssembly build (SPEC §14 panel 4, D-072): the same bindings
 * as `unsaid-wasm`, but every proof reuses one fixed nonce, and `insecureDemoRecoverKey` turns two
 * such logins into the victim's key.
 *
 * It is built only by `crates/unsaid-wasm/scripts/build-insecure-demo.sh` into
 * `crates/unsaid-wasm/pkg/insecure-demo/`, never by the release build, and it enters the demo only
 * when Vite runs with `UNSAID_LAB_INSECURE_DEMO=1` (`insecure-glob.ts`; without the opt-in,
 * `vite.config.ts` swaps in `insecure-glob.off.ts`, D-074). Without either, the demo builds and runs
 * without it (the nonce-reuse panel then explains what is missing). Nothing but the nonce-reuse
 * panel loads it; every other page keeps using the release build through `@unsaid/client`.
 *
 * While it is part of the page, `App` shows a red banner on every page ({@link InsecureDemoBanner}).
 */

import type { ReactNode } from "react";

import { INSECURE_DEMO_OPTED_IN, insecureDemoModules } from "./insecure-glob";

/** A key pair handle: `x` stays in WASM, only `X` has a getter. */
export interface InsecureKeyPair {
  readonly publicKey: string;
  free(): void;
}

/** A proof `(R, s)`, both base64url. */
export interface InsecureProof {
  readonly commitment: string;
  readonly response: string;
  free(): void;
}

/** A normalized password handle. */
export interface InsecureNormalizedPassword {
  free(): void;
}

/** The exports of the insecure-demo build that the lab uses (the rest match `unsaid-wasm`). */
export interface InsecureWasm {
  default: () => Promise<unknown>;
  normalizePassword(password: string): InsecureNormalizedPassword;
  normalizeUsername(username: string): string;
  deriveKeypair(password: InsecureNormalizedPassword, realm: string, username: string, salt: string, kdf: string): InsecureKeyPair;
  prove(
    key: InsecureKeyPair,
    purpose: "login",
    newRecord: undefined,
    realm: string,
    username: string,
    mode: string,
    clientBinding: undefined,
    challengeId: string,
    nonce: string,
  ): InsecureProof;
  insecureDemoRecoverKey(realm: string, username: string, mode: string, first: string, second: string, publicKey: string): InsecureKeyPair;
  insecureDemoWarning(): string;
}

/** The start of `insecureDemoWarning()`: proof that the loaded module really is the insecure build. */
export const INSECURE_DEMO_MARKER = "UNSAID-INSECURE-DEMO-BUILD";

const loader = Object.values(insecureDemoModules)[0];

/** Whether this page was built with `UNSAID_LAB_INSECURE_DEMO=1` (D-074). */
export { INSECURE_DEMO_OPTED_IN };

/** The opt-in a build needs to include the insecure-demo WASM, for the panel's text and the docs. */
export const INSECURE_DEMO_OPT_IN = "UNSAID_LAB_INSECURE_DEMO=1";

/** Whether the insecure-demo build was found when this page was built. */
export const INSECURE_DEMO_BUILT = loader !== undefined;

/** How to build it, for the panel's text and the docs. */
export const INSECURE_DEMO_BUILD_COMMAND = "bash crates/unsaid-wasm/scripts/build-insecure-demo.sh";

let loading: Promise<InsecureWasm> | undefined;

/** Loads and initializes the insecure-demo build; rejects if it is missing or is not that build. */
export function loadInsecureWasm(): Promise<InsecureWasm> {
  if (loader === undefined) return Promise.reject(new Error("insecure-demo build not found"));
  loading ??= loader().then(async (m) => {
    const w = m as InsecureWasm;
    await w.default();
    if (!w.insecureDemoWarning().startsWith(INSECURE_DEMO_MARKER)) throw new Error("not the insecure-demo build");
    return w;
  });
  return loading;
}

/**
 * The red banner shown on every page while the insecure-demo build is part of this page: visitors
 * first (their login is not the broken one), then operators (R5 M2).
 */
export function InsecureDemoBanner(): ReactNode {
  if (!INSECURE_DEMO_BUILT) return null;
  return (
    <p className="insecure-banner" role="alert" data-testid="insecure-banner">
      ⚠️ INSECURE DEMO BUILD INCLUDED. Logins on this site use the normal client: only the attack lab's nonce-reuse
      panel uses a deliberately broken build, which reuses one fixed Schnorr nonce so that any two of its logins reveal
      the secret key. Operators: never deploy this build outside a lab (docs/demo.md).
    </p>
  );
}
