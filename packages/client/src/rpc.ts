/**
 * Message protocol between the main thread and the Web Worker that runs the {@link Engine}.
 *
 * Requests carry an `id`; the worker answers each with `{ id, ok: true, value }` or
 * `{ id, ok: false, error: EngineFailure }`. Only `prepare`, `prepareChange` and
 * `screenPassword` (D-084) carry passwords, and `login` for a wrapped legacy record (`typed`,
 * SPEC §9.6); every other message and every answer holds public values only (`policyProve`
 * answers the public proof, D-083; `screenPassword` a length, the 5-hex-digit range prefix the
 * Pwned Passwords API is sent anyway, or a yes/no).
 */

import { UnsaidClientError } from "./errors.js";
import {
  EngineError,
  type Engine,
  type EngineFailure,
  type LoginChallenge,
  type NewRecordWire,
  type PasswordScreen,
  type PolicyProveRequest,
  type Prepared,
  type ProofResult,
  type ScreenRequest,
  type UpgradeChallenge,
  type UpgradeResult,
} from "./engine.js";

/** Each operation's arguments and result. */
export interface EngineOps {
  prepare: { args: { username: string; password: string }; result: Prepared };
  normalizeEmail: { args: { email: string }; result: string };
  screenPassword: {
    args: { password: string; field: "password" | "newPassword"; request?: ScreenRequest };
    result: PasswordScreen;
  };
  register: {
    args: { ticket: number; realm: string; salt: string; kdf: string; hold?: boolean };
    result: { publicKey: string };
  };
  policyProve: { args: { ticket: number; request: PolicyProveRequest }; result: { proof: string } };
  login: {
    args: { ticket: number; challenge: LoginChallenge; hold?: boolean; typed?: string };
    result: ProofResult;
  };
  upgrade: {
    args: { ticket: number; salt: string; kdf: string; challenge: UpgradeChallenge };
    result: UpgradeResult;
  };
  prepareChange: { args: { username: string; oldPassword: string; newPassword: string }; result: Prepared };
  deriveNew: { args: { ticket: number; realm: string; salt: string; kdf: string }; result: { publicKey: string } };
  change: { args: { ticket: number; challenge: LoginChallenge; next: NewRecordWire }; result: ProofResult };
  opaqueRegisterStart: { args: { ticket: number }; result: { message: string } };
  opaqueRegisterFinish: { args: { ticket: number; realm: string; response: string }; result: { upload: string } };
  opaqueLoginStart: { args: { ticket: number }; result: { message: string } };
  opaqueLoginFinish: { args: { ticket: number; realm: string; response: string }; result: { finalization: string } };
  opaqueChangeStart: { args: { ticket: number }; result: { request: string; registrationRequest: string } };
  opaqueChangeFinish: {
    args: { ticket: number; realm: string; response: string; registrationResponse: string };
    result: { finalization: string; upload: string };
  };
  discard: { args: { ticket: number }; result: null };
}

/** An operation name. */
export type EngineOp = keyof EngineOps;

/** A request to the engine. */
export type EngineRequest = { [K in EngineOp]: { id: number; op: K; args: EngineOps[K]["args"] } }[EngineOp];

/** The engine's answer to one request. */
export type EngineResponse =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; error: EngineFailure };

type Request = EngineRequest;
type Response = EngineResponse;

/** The worker's side of the channel: `self` inside a Web Worker, or a `MessagePort`. */
export interface EngineEndpoint {
  /** Sends an answer. */
  postMessage(message: unknown): void;
  /** Receives requests. */
  addEventListener(type: "message", listener: (event: MessageEvent) => void): void;
}

/**
 * The main thread's view of the worker. A DOM `Worker` satisfies it; tests may pass anything
 * with the same three members.
 */
export interface WorkerLike {
  /** Sends a request (structured clone). */
  postMessage(message: unknown): void;
  /** `message` delivers answers; `error` and `messageerror` mean the worker is unusable. */
  addEventListener(type: "message" | "error" | "messageerror", listener: (event: Event) => void): void;
  /** Stops the worker; its WASM memory, with any handle still in it, goes away with it. */
  terminate(): void;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Where the default worker fetches the `unsaid-wasm` `.wasm`, and the Subresource Integrity hash
 * it must match (S33b, D-091; the `wasm` client option).
 */
export interface WasmSource {
  /** Absolute URL of the `.wasm`. */
  readonly url: string;
  /** One SRI hash, `sha256-…`, `sha384-…` or `sha512-…` (base64). */
  readonly integrity: string;
}

/**
 * The main thread's first message to the default worker, before any engine request:
 * `{loadWasm: {url, integrity}}` pins the `.wasm`, `{loadWasm: null}` loads it unpinned.
 */
export interface LoadWasmMessage {
  readonly loadWasm: WasmSource | null;
}

/** Lengths of the base64 digest of each SRI algorithm the `wasm` option accepts. */
const SRI_DIGEST_LENGTH: Readonly<Record<string, number>> = { sha256: 44, sha384: 64, sha512: 88 };

/** Whether `s` is exactly one well-formed SRI hash (`sha384-` + 64 base64 characters, …). */
export function isSriHash(s: unknown): s is string {
  if (typeof s !== "string") return false;
  const m = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/.exec(s);
  return m !== null && m[2]?.length === SRI_DIGEST_LENGTH[m[1] ?? ""];
}

function isWasmSource(v: unknown): v is WasmSource {
  if (!isObject(v) || Object.keys(v).length !== 2 || typeof v["url"] !== "string" || !isSriHash(v["integrity"])) {
    return false;
  }
  try {
    const url = new URL(v["url"]);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

/**
 * Worker side: how to load the `.wasm`, decided by the first message `endpoint` receives.
 * `{loadWasm: {url, integrity}}` resolves with that source. `{loadWasm: null}`, or an engine
 * request arriving first (a worker started by a custom `worker` factory, which sends no
 * `loadWasm`), resolves `null`: load it the default way, unpinned. A malformed `loadWasm`
 * rejects, so the engine never loads and every request answers `worker_error` (fail closed).
 */
export function wasmSourceFrom(endpoint: EngineEndpoint): Promise<WasmSource | null> {
  return new Promise((resolve, reject) => {
    let decided = false;
    endpoint.addEventListener("message", (event) => {
      if (decided) return;
      decided = true;
      const data: unknown = event.data;
      if (!isObject(data) || !Object.hasOwn(data, "loadWasm")) return resolve(null);
      const source = data["loadWasm"];
      if (Object.keys(data).length !== 1) return reject(new Error("worker_error"));
      if (source === null) return resolve(null);
      return isWasmSource(source) ? resolve({ url: source.url, integrity: source.integrity }) : reject(new Error("worker_error"));
    });
  });
}

/**
 * Fetches the pinned `.wasm`: `fetch(url, { integrity })`, so the browser refuses any other bytes
 * (the promise rejects and the engine does not load). Same-origin credentials, no redirects.
 */
export function fetchWasm(
  source: WasmSource,
  doFetch: (url: string, init: RequestInit) => Promise<globalThis.Response> = (url, init) => fetch(url, init),
): Promise<globalThis.Response> {
  return doFetch(source.url, { integrity: source.integrity, credentials: "same-origin", redirect: "error" });
}

function run(engine: Engine, req: Request): unknown {
  switch (req.op) {
    case "prepare":
      return engine.prepare(req.args.username, req.args.password);
    case "normalizeEmail":
      return engine.normalizeEmail(req.args.email);
    case "register":
      return engine.register(req.args.ticket, req.args.realm, req.args.salt, req.args.kdf, req.args.hold === true);
    case "policyProve":
    case "screenPassword":
      // Asynchronous: only `answerRequestAsync` (the worker) runs them.
      throw new EngineError({ code: "internal_error" });
    case "login":
      return engine.login(req.args.ticket, req.args.challenge, req.args.hold === true, req.args.typed);
    case "upgrade":
      return engine.upgrade(req.args.ticket, req.args.salt, req.args.kdf, req.args.challenge);
    case "prepareChange":
      return engine.prepareChange(req.args.username, req.args.oldPassword, req.args.newPassword);
    case "deriveNew":
      return engine.deriveNew(req.args.ticket, req.args.realm, req.args.salt, req.args.kdf);
    case "change":
      return engine.change(req.args.ticket, req.args.challenge, req.args.next);
    case "opaqueRegisterStart":
      return engine.opaqueRegisterStart(req.args.ticket);
    case "opaqueRegisterFinish":
      return engine.opaqueRegisterFinish(req.args.ticket, req.args.realm, req.args.response);
    case "opaqueLoginStart":
      return engine.opaqueLoginStart(req.args.ticket);
    case "opaqueLoginFinish":
      return engine.opaqueLoginFinish(req.args.ticket, req.args.realm, req.args.response);
    case "opaqueChangeStart":
      return engine.opaqueChangeStart(req.args.ticket);
    case "opaqueChangeFinish":
      return engine.opaqueChangeFinish(
        req.args.ticket,
        req.args.realm,
        req.args.response,
        req.args.registrationResponse,
      );
    case "discard":
      engine.discard(req.args.ticket);
      return null;
  }
}

/** Runs one request on `engine` and returns its answer; never throws. */
export function answerRequest(engine: Engine, req: EngineRequest): EngineResponse {
  try {
    return { id: req.id, ok: true, value: run(engine, req) };
  } catch (e) {
    return { id: req.id, ok: false, error: e instanceof EngineError ? e.failure : { code: "internal_error" } };
  }
}

/**
 * {@link answerRequest}, plus the asynchronous operations, `policyProve` (D-083) and
 * `screenPassword` (D-084). Never rejects.
 */
export async function answerRequestAsync(engine: Engine, req: EngineRequest): Promise<EngineResponse> {
  try {
    if (req.op === "policyProve") {
      return { id: req.id, ok: true, value: await engine.policyProve(req.args.ticket, req.args.request) };
    }
    if (req.op === "screenPassword") {
      const field = req.args.field === "newPassword" ? "newPassword" : "password";
      return { id: req.id, ok: true, value: await engine.screenPassword(req.args.password, field, req.args.request ?? {}) };
    }
    return answerRequest(engine, req);
  } catch (e) {
    return { id: req.id, ok: false, error: e instanceof EngineError ? e.failure : { code: "internal_error" } };
  }
}

/**
 * Worker side: answers requests from `endpoint` with `engine` once it is ready. If the engine
 * fails to load (e.g. the `.wasm` file could not be fetched), every request answers
 * `worker_error`. Requests are handled in arrival order (a `policyProve` answers when its proof
 * is done; the client never sends another request for that ticket meanwhile).
 */
export function serveEngine(engine: Promise<Engine>, endpoint: EngineEndpoint): void {
  const ready: Promise<Engine | undefined> = engine.catch(() => undefined);
  endpoint.addEventListener("message", (event) => {
    const data: unknown = event.data;
    if (!isObject(data) || typeof data["id"] !== "number" || typeof data["op"] !== "string" || !isObject(data["args"])) {
      return; // Not ours; the main thread only sends well-formed requests.
    }
    const req = data as unknown as Request;
    void ready.then(async (loaded) => {
      const res: Response =
        loaded === undefined
          ? { id: req.id, ok: false, error: { code: "worker_error" } }
          : await answerRequestAsync(loaded, req);
      endpoint.postMessage(res);
    });
  });
}

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

/**
 * Main-thread side: a lazily started worker. If it crashes, pending calls reject with
 * `worker_error` and the next call starts a new worker.
 */
export class WorkerEngine {
  readonly #factory: () => WorkerLike;
  readonly #pending = new Map<number, Pending>();
  #worker: WorkerLike | undefined;
  #nextId = 1;

  /** `factory` creates the worker on first use. */
  constructor(factory: () => WorkerLike) {
    this.#factory = factory;
  }

  /**
   * Runs `op` in the worker. Rejects with {@link EngineError} (the engine's own failure, for
   * the caller to map) or {@link UnsaidClientError} `worker_error`.
   */
  call<K extends EngineOp>(op: K, args: EngineOps[K]["args"]): Promise<EngineOps[K]["result"]> {
    let worker: WorkerLike;
    try {
      worker = this.#start();
    } catch (e) {
      return Promise.reject(e instanceof UnsaidClientError ? e : new UnsaidClientError("worker_error"));
    }
    const id = this.#nextId++;
    return new Promise<EngineOps[K]["result"]>((resolve, reject) => {
      this.#pending.set(id, { resolve: resolve as (value: unknown) => void, reject });
      try {
        worker.postMessage({ id, op, args });
      } catch {
        this.#pending.delete(id);
        reject(new UnsaidClientError("worker_error"));
      }
    });
  }

  /** Terminates the worker and rejects pending calls with `worker_error`. */
  close(): void {
    const worker = this.#worker;
    this.#worker = undefined;
    worker?.terminate();
    this.#failAll();
  }

  #start(): WorkerLike {
    if (this.#worker !== undefined) {
      return this.#worker;
    }
    let worker: WorkerLike;
    try {
      worker = this.#factory();
    } catch {
      throw new UnsaidClientError("worker_error");
    }
    worker.addEventListener("message", (event) => this.#onMessage((event as MessageEvent).data));
    const crash = (): void => {
      if (this.#worker === worker) {
        this.close();
      }
    };
    worker.addEventListener("error", crash);
    worker.addEventListener("messageerror", crash);
    this.#worker = worker;
    return worker;
  }

  #onMessage(data: unknown): void {
    if (!isObject(data) || typeof data["id"] !== "number") {
      return;
    }
    const pending = this.#pending.get(data["id"]);
    if (pending === undefined) {
      return;
    }
    this.#pending.delete(data["id"]);
    if (data["ok"] === true) {
      pending.resolve(data["value"]);
      return;
    }
    const error = data["error"];
    if (isObject(error) && typeof error["code"] === "string") {
      const field = error["field"];
      const code = error["code"];
      pending.reject(
        new EngineError(
          field === "username" || field === "password" || field === "newPassword" || field === "email"
            ? { code, field }
            : { code },
        ),
      );
    } else {
      pending.reject(new EngineError({ code: "internal_error" }));
    }
  }

  #failAll(): void {
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const p of pending) {
      p.reject(new UnsaidClientError("worker_error"));
    }
  }
}
