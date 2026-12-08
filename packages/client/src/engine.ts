/**
 * The secret-handling half of the client: normalization, Argon2id and the Schnorr proof
 * (SPEC §5, §6, §8.2), over the `unsaid-wasm` bindings (D-042). It runs inside the Web Worker
 * (`worker.ts`); tests run it with the nodejs build.
 *
 * A flow holds its secrets as WASM handles under a numeric *ticket*:
 * `prepare` normalizes the username and password and keeps the `NormalizedPassword` handle;
 * `register` or `login` consumes the ticket, and every handle is freed (zeroized) as soon as
 * the next step has used it — the password right after Argon2, the key right after proving.
 * `discard` drops an unused ticket. No secret ever leaves the engine: results are the public
 * key, or the public proof `(R, s)`.
 */

import type * as Wasm from "unsaid-wasm";

/** The `unsaid-wasm` exports the engine uses. The web and nodejs builds both provide them. */
export type WasmClientApi = Pick<
  typeof Wasm,
  "normalizeUsername" | "normalizeEmail" | "normalizePassword" | "deriveKeypair" | "prove"
>;

/** A failure inside the engine: a data-free code, plus the input it refers to, if any. */
export interface EngineFailure {
  /** An `UnsaidError` code from the bindings, or `internal_error`. */
  readonly code: string;
  /** Which input failed normalization. */
  readonly field?: EngineField;
}

/** The inputs a normalization failure can refer to. */
export type EngineField = "username" | "password" | "email";

/** Thrown by {@link Engine} methods. Carries only an {@link EngineFailure}. */
export class EngineError extends Error {
  /** The failure, safe to send to the main thread. */
  readonly failure: EngineFailure;

  /** Builds an error whose message is the code. */
  constructor(failure: EngineFailure) {
    super(failure.code);
    this.name = "EngineError";
    this.failure = failure;
  }
}

/** The result of `prepare`. */
export interface Prepared {
  /** Refers to the normalized password held by the engine. */
  readonly ticket: number;
  /** The normalized username (SPEC §7.1): sent on the wire and bound into the ticket. */
  readonly username: string;
}

/** What `login` needs from `login/start` (SPEC §8.4). All values are public. */
export interface LoginChallenge {
  /** The deployment's `REALM`, from the client's own configuration (SPEC §8.1). */
  readonly realm: string;
  /** base64url, 16 bytes. */
  readonly salt: string;
  /** KDF parameters as JSON; checked against the window before anything is derived. */
  readonly kdf: string;
  /** The record mode, e.g. `schnorr-v1`. */
  readonly mode: string;
  /** base64url, 16 bytes. */
  readonly challengeId: string;
  /** base64url, 32 bytes. */
  readonly nonce: string;
}

/** The public proof `(R, s)` (SPEC §8.4). */
export interface ProofResult {
  /** `R`, base64url. */
  readonly commitment: string;
  /** `s`, base64url. */
  readonly response: string;
}

/** The engine's operations. Every method throws {@link EngineError} on failure. */
export interface Engine {
  /**
   * Normalizes `username` then `password` (so a bad username never touches the password) and
   * stores the normalized password under a new ticket.
   */
  prepare(username: string, password: string): Prepared;
  /**
   * Normalizes an email address with the server's rule (SPEC §7, D-050), so a bad address is a
   * field error before any request (R2 M7). Throws with `field: "email"`.
   */
  normalizeEmail(email: string): string;
  /** Consumes `ticket`: derives the key pair for a new record and returns `X` (base64url). */
  register(ticket: number, realm: string, salt: string, kdf: string): { readonly publicKey: string };
  /** Consumes `ticket`: derives the key with the record's salt and KDF and proves (`login`). */
  login(ticket: number, challenge: LoginChallenge): ProofResult;
  /** Frees `ticket` if it is still held. Idempotent. */
  discard(ticket: number): void;
  /** How many tickets are held (for tests: must be 0 after every flow). */
  readonly held: number;
}

interface Held {
  readonly username: string;
  readonly password: Wasm.NormalizedPassword;
}

/** Runs `fn`, turning a thrown `UnsaidError` into an {@link EngineError}. */
function guard<T>(fn: () => T, field?: EngineField): T {
  try {
    return fn();
  } catch (e) {
    const code =
      e instanceof Error && e.name === "UnsaidError" && "code" in e && typeof e.code === "string"
        ? e.code
        : "internal_error";
    throw new EngineError(field === undefined ? { code } : { code, field });
  }
}

/** Builds an engine over the bindings. */
export function createEngine(wasm: WasmClientApi): Engine {
  const tickets = new Map<number, Held>();
  let nextTicket = 1;

  /** Removes and returns a ticket; the caller must free its password. */
  function take(ticket: number): Held {
    const held = tickets.get(ticket);
    if (held === undefined) {
      throw new EngineError({ code: "internal_error" });
    }
    tickets.delete(ticket);
    return held;
  }

  /** Derives the key pair and frees the password, whatever happens. */
  function derive(held: Held, realm: string, salt: string, kdf: string): Wasm.KeyPair {
    try {
      return guard(() => wasm.deriveKeypair(held.password, realm, held.username, salt, kdf));
    } finally {
      held.password.free();
    }
  }

  return {
    prepare(username, password) {
      const normalizedUsername = guard(() => wasm.normalizeUsername(username), "username");
      const normalizedPassword = guard(() => wasm.normalizePassword(password), "password");
      const ticket = nextTicket++;
      tickets.set(ticket, { username: normalizedUsername, password: normalizedPassword });
      return { ticket, username: normalizedUsername };
    },

    normalizeEmail(email) {
      return guard(() => wasm.normalizeEmail(email), "email");
    },

    register(ticket, realm, salt, kdf) {
      const key = derive(take(ticket), realm, salt, kdf);
      try {
        return { publicKey: key.publicKey };
      } finally {
        key.free();
      }
    },

    login(ticket, c) {
      const held = take(ticket);
      const key = derive(held, c.realm, c.salt, c.kdf);
      let proof: Wasm.Proof;
      try {
        proof = guard(() =>
          wasm.prove(key, "login", undefined, c.realm, held.username, c.mode, undefined, c.challengeId, c.nonce),
        );
      } finally {
        key.free();
      }
      try {
        return { commitment: proof.commitment, response: proof.response };
      } finally {
        proof.free();
      }
    },

    discard(ticket) {
      const held = tickets.get(ticket);
      if (held !== undefined) {
        tickets.delete(ticket);
        held.password.free();
      }
    },

    get held() {
      return tickets.size;
    },
  };
}
