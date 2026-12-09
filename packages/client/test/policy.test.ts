// `register` with a password-policy proof (SPEC §12.3, S30, D-083): the engine holds the ticket,
// the in-worker prover gets the normalized bytes, and the server-side verifier accepts the proof
// for the body that was posted.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { BLOCKLIST_ROOT, PolicyVerifier, registrationBinding } from "@unsaid/policy-circuit/node";

import { createEngine, type PolicyProver } from "../src/engine";
import { createUnsaidClient, UnsaidClientError, type UnsaidClient, type UnsaidPolicyConfig } from "../src/index";
import { createPolicyProver } from "../src/policy-prover";
import { FakeWorker, MockServer, REALM, wasm } from "./harness";

const CIRCUIT = fileURLToPath(new URL("../../../circuits/policy-js/artifacts/policy.json", import.meta.url));
const TREE = fileURLToPath(new URL("../../../tools/blocklist/out/tree.bin", import.meta.url));
const CRS = fileURLToPath(new URL("../../../circuits/policy-js/artifacts/policy.crs", import.meta.url));
const ROOT_HEX = "0x" + BLOCKLIST_ROOT.toString(16).padStart(64, "0");
const POLICY: UnsaidPolicyConfig = {
  minLength: 15,
  blocklistRoot: ROOT_HEX,
  circuitUrl: "https://example.com/assets/policy.json",
  treeUrl: "https://example.com/assets/tree.bin",
  crsUrl: "https://example.com/assets/policy.crs",
};

/** Serves the three assets from the repository, as the worker's `fetch` would. */
const files = (url: string): Promise<Uint8Array> => {
  const path = url.endsWith("/policy.json")
    ? CIRCUIT
    : url.endsWith("/tree.bin")
      ? TREE
      : url.endsWith("/policy.crs")
        ? CRS
        : undefined;
  if (path === undefined) return Promise.reject(new Error("404"));
  return Promise.resolve(new Uint8Array(readFileSync(path)));
};
/** One prover for every test, so the tree is loaded once (as in a long-lived worker). */
const prover = createPolicyProver(files);

let verifier: PolicyVerifier;
let open: UnsaidClient[] = [];

beforeAll(async () => {
  verifier = await PolicyVerifier.create();
});
afterAll(async () => {
  await verifier.destroy();
});
afterEach(() => {
  for (const c of open) c.close();
  open = [];
});

function setup(policyProver: PolicyProver = prover, policy: UnsaidPolicyConfig | null = POLICY) {
  const server = new MockServer();
  const worker = new FakeWorker(createEngine(wasm, { policyProver }));
  const client = createUnsaidClient({
    realm: REALM,
    fetch: server.fetch,
    worker: () => worker,
    ...(policy === null ? {} : { policy }),
  });
  open.push(client);
  return { server, worker, client };
}

async function rejection(p: Promise<unknown>): Promise<UnsaidClientError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(UnsaidClientError);
    return e as UnsaidClientError;
  }
  throw new Error("expected a rejection");
}

describe("register with a policy proof", () => {
  it("sends a proof the server verifies for exactly the posted body", { timeout: 120_000 }, async () => {
    const { server, worker, client } = setup();
    await client.register({ username: "Alice", email: "alice@example.com", password: "correct horse battery staple" });
    const [body] = server.bodies("/register");
    expect(body).toBeDefined();
    const sent = body as Record<string, unknown>;
    expect(Object.keys(sent).sort()).toEqual(["email", "kdf", "policy_proof", "public_key", "salt", "username"]);
    const proof = new Uint8Array(Buffer.from(sent["policy_proof"] as string, "base64url"));
    const pub = { minLen: 15, blocklistRoot: BLOCKLIST_ROOT, regBinding: await registrationBinding(sent) };
    expect(await verifier.verify(proof, pub)).toBe(true);
    // Bound to this body: another username or key does not verify.
    const other = await registrationBinding({ ...sent, username: "mallory" });
    expect(await verifier.verify(proof, { ...pub, regBinding: other })).toBe(false);
    expect(worker.engine.held).toBe(0);
    // The password never crossed the channel except in `prepare`.
    const ops = worker.received.map((m) => (m as { op: string }).op);
    expect(ops).toEqual(["normalizeEmail", "prepare", "register", "policyProve"]);
  });

  it("refuses a blocklisted or short password before anything is posted", { timeout: 60_000 }, async () => {
    const { server, worker, client } = setup();
    for (const [password, code] of [
      ["password", "password_blocklisted"],
      ["iloveyou", "password_blocklisted"],
      ["Xq9!vRt~zK4", "password_too_short"],
    ] as const) {
      const e = await rejection(client.register({ username: "bob", email: "bob@example.com", password }));
      expect(e.code, password).toBe(code);
      expect(e.field).toBe("password");
    }
    expect(server.bodies("/register")).toHaveLength(0);
    expect(worker.engine.held).toBe(0);
  });

  it("hands the prover the OpaqueString bytes and overwrites them afterwards", async () => {
    let seen: Uint8Array | undefined;
    let copy: number[] = [];
    const spy: PolicyProver = async (pw) => {
      seen = pw;
      copy = Array.from(pw);
      return new Uint8Array([1, 2, 3]);
    };
    const { server, worker, client } = setup(spy);
    // U+00A0 maps to U+0020 (SPEC §5); "ü" stays one code point.
    await client.register({ username: "carol", email: "carol@example.com", password: "grüne Wiese im Sommerwind" });
    expect(new TextDecoder().decode(Uint8Array.from(copy))).toBe("grüne Wiese im Sommerwind");
    expect(seen?.every((b) => b === 0)).toBe(true);
    expect(server.bodies("/register")[0]?.["policy_proof"]).toBe("AQID");
    expect(worker.engine.held).toBe(0);
  });

  it("a tree that does not match the root, or a missing asset, is policy_unavailable", { timeout: 60_000 }, async () => {
    const wrongRoot = { ...POLICY, blocklistRoot: "0x" + (BLOCKLIST_ROOT + 1n).toString(16).padStart(64, "0") };
    const a = setup(createPolicyProver(files), wrongRoot);
    const e1 = await rejection(a.client.register({ username: "dave", email: "d@example.com", password: "correct horse battery staple" }));
    expect(e1.code).toBe("policy_unavailable");
    const b = setup(createPolicyProver(files), { ...POLICY, treeUrl: "https://example.com/missing.bin" });
    const e2 = await rejection(b.client.register({ username: "dave", email: "d@example.com", password: "correct horse battery staple" }));
    expect(e2.code).toBe("policy_unavailable");
    expect(a.server.bodies("/register")).toHaveLength(0);
    expect(b.server.bodies("/register")).toHaveLength(0);
    expect(a.worker.engine.held + b.worker.engine.held).toBe(0);
  });

  it("a CRS file that is not the pinned one is policy_unavailable (D-086)", { timeout: 60_000 }, async () => {
    const tampered = async (url: string): Promise<Uint8Array> => {
      const bytes = await files(url);
      if (url.endsWith("/policy.crs")) bytes[7] = (bytes[7] ?? 0) ^ 1;
      return bytes;
    };
    const c = setup(createPolicyProver(tampered));
    const e = await rejection(c.client.register({ username: "dave", email: "d@example.com", password: "correct horse battery staple" }));
    expect(e.code).toBe("policy_unavailable");
    expect(c.server.bodies("/register")).toHaveLength(0);
    expect(c.worker.engine.held).toBe(0);
  });

  it("policyProof: false sends no proof; true without a policy is invalid_config", async () => {
    const { server, client } = setup();
    await client.register({ username: "erin", email: "e@example.com", password: "correct horse battery staple", policyProof: false });
    expect(server.bodies("/register")[0]).not.toHaveProperty("policy_proof");
    const bare = setup(prover, null);
    const e = await rejection(
      bare.client.register({ username: "erin", email: "e@example.com", password: "correct horse battery staple", policyProof: true }),
    );
    expect(e.code).toBe("invalid_config");
    expect(bare.server.bodies("/register")).toHaveLength(0);
  });

  it("refuses a malformed policy option, and a proof for OPAQUE registration", async () => {
    for (const policy of [
      { ...POLICY, minLength: 257 },
      { ...POLICY, minLength: -1 },
      { ...POLICY, blocklistRoot: "0x12" },
      { ...POLICY, blocklistRoot: ROOT_HEX.toUpperCase() },
      { ...POLICY, threads: 0 },
      { ...POLICY, treeUrl: 1 },
      { ...POLICY, crsUrl: undefined },
    ]) {
      expect(() => createUnsaidClient({ realm: REALM, policy: policy as UnsaidPolicyConfig }), JSON.stringify(policy)).toThrow(
        UnsaidClientError,
      );
    }
    const server = new MockServer();
    const worker = new FakeWorker(createEngine(wasm, { policyProver: prover }));
    const client = createUnsaidClient({ realm: REALM, fetch: server.fetch, worker: () => worker, mode: "opaque-v1", policy: POLICY });
    open.push(client);
    const e = await rejection(
      client.register({ username: "frank", email: "f@example.com", password: "correct horse battery staple", policyProof: true }),
    );
    expect(e.code).toBe("invalid_config");
  });

  it("the engine refuses policyProve without a held register, and a held ticket elsewhere", async () => {
    const engine = createEngine(wasm, { policyProver: prover });
    const req = { minLen: 15, blocklistRoot: ROOT_HEX, regBinding: "0x" + "1".padStart(64, "0"), circuitUrl: "", treeUrl: "", crsUrl: "" };
    const t1 = engine.prepare("gina", "correct horse battery staple").ticket;
    await expect(engine.policyProve(t1, req)).rejects.toMatchObject({ failure: { code: "internal_error" } });
    expect(engine.held).toBe(0);
    const t2 = engine.prepare("gina", "correct horse battery staple").ticket;
    engine.register(t2, REALM, "AAAAAAAAAAAAAAAAAAAAAA", JSON.stringify({ alg: "argon2id", m_kib: 19456, t: 2, p: 1 }), true);
    expect(engine.holds(t2)).toBe(true);
    // A held registration is only for `policyProve` (or `discard`).
    expect(() => engine.register(t2, REALM, "AAAAAAAAAAAAAAAAAAAAAA", "{}")).toThrow();
    expect(engine.held).toBe(0);
    const noProver = createEngine(wasm);
    const t3 = noProver.prepare("gina", "correct horse battery staple").ticket;
    noProver.register(t3, REALM, "AAAAAAAAAAAAAAAAAAAAAA", JSON.stringify({ alg: "argon2id", m_kib: 19456, t: 2, p: 1 }), true);
    await expect(noProver.policyProve(t3, req)).rejects.toMatchObject({ failure: { code: "internal_error" } });
    expect(noProver.held).toBe(0);
  });
});
