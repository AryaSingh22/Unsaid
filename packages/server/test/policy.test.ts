// End-to-end registration with a required password-policy proof (SPEC §9.1, §12.3, S30, D-083):
// a real proof from the policy circuit (NoirJS + bb.js, the prover the client's worker runs),
// verified by the router with the committed verification key.

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  BLOCKLIST_ROOT,
  BlocklistTree,
  PolicyProofError,
  loadPolicyCircuit,
  loadPolicyCrs,
  PolicyCrsError,
  PolicyVerifier,
  provePolicy,
  registrationBinding,
  type CompiledCircuit,
  type PolicyCrs,
} from "@unsaid/policy-circuit/node";

import { unsaidRouter, type UnsaidRouterOptions } from "../src/index.js";
import {
  KDF,
  ORIGIN,
  PASSWORD,
  RESET_URL,
  SALT,
  SECRET,
  VERIFY_URL,
  harness as baseHarness,
  key,
  startMongo,
  stopMongo,
  type Harness,
} from "./harness.js";

const TREE_FILE = fileURLToPath(new URL("../../../tools/blocklist/out/tree.bin", import.meta.url));
const MIN_LENGTH = 15;
const enc = new TextEncoder();

let circuit: CompiledCircuit;
let crs: PolicyCrs;
let tree: BlocklistTree;
/** Requests to Aztec's CRS hosts during the suite: none, the CRS is vendored (R7 I4, D-086). */
const cdnRequests: string[] = [];
const realFetch = globalThis.fetch;
/** Routers started by a test; closed after it (each holds a Barretenberg instance, D-083). */
let routers: Harness[] = [];

async function harness(opts: Partial<UnsaidRouterOptions> = {}): Promise<Harness> {
  const h = await baseHarness(opts);
  routers.push(h);
  return h;
}

beforeAll(async () => {
  await startMongo();
  if (!existsSync(TREE_FILE)) throw new Error("tools/blocklist/out/tree.bin missing: run `pnpm --filter @unsaid/blocklist build-list`");
  // The CDN is blocked for the whole suite: proving and verifying must not need it.
  globalThis.fetch = (input: string | URL | Request, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    if (/^https?:\/\/crs\.aztec-(cdn\.foundation|labs\.com)\//.test(url)) {
      cdnRequests.push(url);
      return Promise.reject(new Error("CRS CDN blocked in this suite"));
    }
    return realFetch(input, init);
  };
  circuit = await loadPolicyCircuit();
  crs = await loadPolicyCrs();
  tree = await BlocklistTree.load(new Uint8Array(readFileSync(TREE_FILE)), BLOCKLIST_ROOT);
});
afterEach(async () => {
  // Release the verifiers, and drop the databases: fewer files keeps mongod's shutdown under
  // mongodb-memory-server's 10 s kill timeout when the whole workspace tests in parallel.
  await Promise.all(routers.map(async (h) => {
    await h.unsaid.close();
    await h.flushMail();
    await h.db.dropDatabase();
  }));
  routers = [];
});
afterAll(async () => {
  globalThis.fetch = realFetch;
  expect(cdnRequests).toEqual([]);
  tree.destroy();
  await stopMongo();
});

/** A register body as the client builds it (`PASSWORD` is ASCII, so it is its own OpaqueString). */
function body(username: string, password = PASSWORD): Record<string, unknown> {
  return {
    username,
    email: `${username}@example.com`,
    salt: SALT,
    kdf: KDF,
    public_key: key(password, username, SALT).publicKey,
  };
}

/** `body` with a policy proof bound to it (as `@unsaid/client` does, D-083). */
async function withProof(b: Record<string, unknown>, password = PASSWORD, minLen = MIN_LENGTH) {
  const regBinding = await registrationBinding(b);
  // One bb.js thread: the default (every core) competes with mongod and the other suites.
  const { proof } = await provePolicy(
    circuit,
    tree,
    enc.encode(password),
    { minLen, blocklistRoot: BLOCKLIST_ROOT, regBinding },
    { crs, threads: 1 },
  );
  return { ...b, policy_proof: Buffer.from(proof).toString("base64url") };
}

describe("register with policy.requireProof (SPEC §9.1, §12.3)", () => {
  it("accepts a valid proof: 202, a pending record, the verification mail", { timeout: 120_000 }, async () => {
    const h = await harness({ policy: { requireProof: true, minLength: MIN_LENGTH } });
    const r = await h.post("/register", await withProof(body("alice")));
    expect(r.status).toBe(202);
    expect(r.text).toBe('{"status":"check_email"}');
    const rec = await h.db.collection("unsaid_users").findOne({ username: "alice" });
    expect(rec?.["status"]).toBe("pending_verification");
    expect(rec).not.toHaveProperty("policy_proof");
    expect((await h.flushMail()).at(-1)).toMatchObject({ kind: "verify_email", username: "alice" });
    // The account then verifies and logs in as usual.
    await h.activate("alice");
    expect((await h.login("alice", PASSWORD)).status).toBe(200);
  });

  it("refuses a missing, replayed, mismatched or forged proof with 400 and stores nothing", { timeout: 180_000 }, async () => {
    const h = await harness({ policy: { requireProof: true, minLength: MIN_LENGTH } });
    const good = await withProof(body("bob"));
    const proof = good["policy_proof"] as string;
    const bytes = Buffer.from(proof, "base64url");
    const flipped = Buffer.from(bytes);
    flipped[200] = (flipped[200] ?? 0) ^ 1;
    const weaker = await withProof(body("bob"), PASSWORD, MIN_LENGTH - 1);
    for (const [why, bad] of [
      ["no proof", body("bob")],
      // The proof is bound to its body (reg_binding): any other field value breaks it.
      ["replayed onto another username", { ...body("carol"), policy_proof: proof }],
      ["replayed onto another email", { ...good, email: "mallory@example.com" }],
      ["replayed onto another key", { ...good, public_key: key("another long passphrase", "bob", SALT).publicKey }],
      ["made for a weaker min_len", weaker],
      ["tampered", { ...good, policy_proof: flipped.toString("base64url") }],
      ["truncated", { ...good, policy_proof: bytes.subarray(0, -32).toString("base64url") }],
      ["not base64url", { ...good, policy_proof: `${proof}=` }],
      ["null", { ...good, policy_proof: null }],
    ] as const) {
      const r = await h.post("/register", bad);
      expect(r.status, why).toBe(400);
      expect(r.text, why).toBe('{"error":"invalid_request"}');
    }
    expect(await h.db.collection("unsaid_users").countDocuments()).toBe(0);
    expect(await h.flushMail()).toHaveLength(0);
    const reasons = h.logs.filter((e) => e.event === "register").map((e) => e.reason);
    expect(reasons).toContain("policy proof missing");
    expect(reasons).toContain("policy proof rejected");
    // The proof's bytes never reach the log (it is public, but has no business there).
    expect(JSON.stringify(h.logs)).not.toContain(proof.slice(0, 40));
    // The untouched body still registers.
    expect((await h.post("/register", good)).status).toBe(202);
  });

  it("refuses a proof against another blocklist root", { timeout: 120_000 }, async () => {
    const other = "0x" + (BLOCKLIST_ROOT + 1n).toString(16).padStart(64, "0");
    const h = await harness({ policy: { requireProof: true, minLength: MIN_LENGTH, blocklistRoot: other } });
    expect((await h.post("/register", await withProof(body("dave")))).status).toBe(400);
  });

  it("after close() the verifier is gone: register is a 500, never a 202", { timeout: 120_000 }, async () => {
    const h = await harness({ policy: { requireProof: true, minLength: MIN_LENGTH } });
    const good = await withProof(body("ivan"));
    await h.unsaid.close();
    await h.unsaid.close();
    expect((await h.post("/register", good)).status).toBe(500);
    expect(await h.db.collection("unsaid_users").countDocuments()).toBe(0);
  });

  it("a verifier that fails to start is logged once (class only) and every register is a 500 (R7 M4)", { timeout: 120_000 }, async () => {
    const good = await withProof(body("judy"));
    const spy = vi.spyOn(PolicyVerifier, "create").mockRejectedValue(new PolicyCrsError("SHA-256 does not match the pin"));
    try {
      const h = await harness({ policy: { requireProof: true, minLength: MIN_LENGTH } });
      expect((await h.post("/register", good)).status).toBe(500);
      expect((await h.post("/register", good)).status).toBe(500);
      const starts = h.logs.filter((e) => e.event === "policy_verifier");
      expect(starts).toHaveLength(1);
      expect(starts[0]).toMatchObject({
        result: "internal_error",
        ip: "unknown",
        reason: "policy verifier failed to start: PolicyCrsError",
      });
      expect(JSON.stringify(h.logs)).not.toContain("SHA-256");
      expect(await h.db.collection("unsaid_users").countDocuments()).toBe(0);
    } finally {
      spy.mockRestore();
    }
  });

  it("a blocklisted or short password cannot produce a proof at all", async () => {
    for (const [pw, reason] of [
      ["password", "password is on the blocklist"],
      ["Xq9!vRt~zK4", "password is shorter than min_len"],
    ] as const) {
      const b = body("erin", pw);
      await expect(withProof(b, pw)).rejects.toSatisfy(
        (e: unknown) => e instanceof PolicyProofError && e.reason === reason,
      );
    }
  });

  it("without requireProof a proof is optional and ignored", { timeout: 120_000 }, async () => {
    const h = await harness({ policy: { minLength: MIN_LENGTH } });
    expect((await h.post("/register", body("frank"))).status).toBe(202);
    expect((await h.post("/register", { ...body("grace"), policy_proof: "AAAA" })).status).toBe(202);
    const plain = await harness();
    expect((await plain.post("/register", { ...body("heidi"), policy_proof: "AAAA" })).status).toBe(202);
  });

  it("checks the policy option at startup", () => {
    const base = {
      realm: "example.com",
      expectedOrigin: ORIGIN,
      serverSecret: SECRET,
      stores: {} as never,
      mail: { verifyUrl: VERIFY_URL, resetUrl: RESET_URL, send: async () => undefined },
    };
    for (const [policy, message] of [
      [{ requireProof: "yes" }, /policy.requireProof must be a boolean/],
      [{ minLength: 257 }, /policy.minLength/],
      [{ minLength: 1.5 }, /policy.minLength/],
      [{ blocklistRoot: "0x1234" }, /policy.blocklistRoot/],
      [{ blocklistRoot: "0x" + "f".repeat(64) }, /not a BN254 field element/],
      [{ requireProofs: true }, /unknown option policy.requireProofs/],
    ] as const) {
      expect(() => unsaidRouter({ ...base, policy } as never)).toThrow(message);
    }
  });
});
