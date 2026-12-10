/**
 * The password-policy prover the Web Worker hands to the engine (SPEC §12.3, D-083). Loaded with
 * a dynamic `import()` on the first proof only, so pages that never prove do not load NoirJS or
 * bb.js.
 *
 * The circuit and the whole blocklist tree file are fetched once per URL and cached for the
 * worker's lifetime. Nothing fetched depends on the password: the neighbours and paths are looked
 * up locally. The tree file is checked against the configured root (`BlocklistTree`), and the
 * server verifies with its own pinned key, so a wrong file can only make proving fail. The CRS
 * is checked against the SHA-256 pinned in `@unsaid/policy-circuit` (D-086) before bb.js sees
 * it, so bb.js never downloads one from Aztec's CDN.
 */

import {
  BlocklistTree,
  BlocklistTreeError,
  PolicyCrs,
  PolicyInputError,
  PolicyProofError,
  provePolicy,
  type CompiledCircuit,
} from "@unsaid/policy-circuit";
import { EngineError, type PolicyProveRequest, type PolicyProver } from "./engine.js";

/** Loads an asset's bytes by URL (the worker: `fetch`; tests: files). Rejects on any failure. */
export type AssetLoader = (url: string) => Promise<Uint8Array>;

/** Default loader: same-origin-or-CORS `fetch`, which must answer 200. */
export const fetchAsset: AssetLoader = async (url) => {
  const res = await fetch(url, { credentials: "same-origin", redirect: "error" });
  if (res.status !== 200) throw new Error("asset fetch failed");
  return new Uint8Array(await res.arrayBuffer());
};

const HEX_FIELD = /^0x[0-9a-f]{64}$/;

/** Builds a {@link PolicyProver} over `load`. */
export function createPolicyProver(load: AssetLoader = fetchAsset): PolicyProver {
  const circuits = new Map<string, Promise<CompiledCircuit>>();
  const trees = new Map<string, Promise<BlocklistTree>>();
  const crsFiles = new Map<string, Promise<PolicyCrs>>();

  /** Caches a load; a failed one is forgotten, so the next proof tries again. */
  function cached<T>(map: Map<string, Promise<T>>, key: string, make: () => Promise<T>): Promise<T> {
    let p = map.get(key);
    if (p === undefined) {
      p = make();
      map.set(key, p);
      p.catch(() => map.delete(key));
    }
    return p;
  }

  return async (password: Uint8Array, req: PolicyProveRequest): Promise<Uint8Array> => {
    if (!HEX_FIELD.test(req.blocklistRoot) || !HEX_FIELD.test(req.regBinding)) {
      throw new EngineError({ code: "internal_error" });
    }
    const root = BigInt(req.blocklistRoot);
    let circuit: CompiledCircuit;
    let tree: BlocklistTree;
    let crs: PolicyCrs;
    try {
      [circuit, tree, crs] = await Promise.all([
        cached(circuits, req.circuitUrl, async () => {
          const text = new TextDecoder().decode(await load(req.circuitUrl));
          return JSON.parse(text) as CompiledCircuit;
        }),
        cached(trees, `${req.blocklistRoot} ${req.treeUrl}`, async () => BlocklistTree.load(await load(req.treeUrl), root)),
        cached(crsFiles, req.crsUrl, async () => PolicyCrs.load(await load(req.crsUrl))),
      ]);
    } catch {
      throw new EngineError({ code: "policy_unavailable" });
    }
    try {
      const pub = { minLen: req.minLen, blocklistRoot: root, regBinding: BigInt(req.regBinding) };
      const options = req.threads === undefined ? { crs } : { crs, threads: req.threads };
      return (await provePolicy(circuit, tree, password, pub, options)).proof;
    } catch (e) {
      if (e instanceof PolicyProofError) {
        if (e.reason === "password is shorter than min_len") {
          throw new EngineError({ code: "password_too_short", field: "password" });
        }
        if (e.reason === "password is on the blocklist") {
          throw new EngineError({ code: "password_blocklisted", field: "password" });
        }
      }
      if (e instanceof BlocklistTreeError) {
        trees.delete(`${req.blocklistRoot} ${req.treeUrl}`);
        throw new EngineError({ code: "policy_unavailable" });
      }
      if (e instanceof PolicyInputError) throw new EngineError({ code: "internal_error" });
      throw new EngineError({ code: "internal_error" });
    }
  };
}
