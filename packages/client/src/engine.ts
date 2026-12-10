/**
 * The secret-handling half of the client: normalization, Argon2id and the Schnorr proof
 * (SPEC §5, §6, §8.2), over the `unsaid-wasm` bindings (D-042). It runs inside the Web Worker
 * (`worker.ts`); tests run it with the nodejs build.
 *
 * A flow holds its secrets as WASM handles under a numeric *ticket*:
 * `prepare` normalizes the username and password and keeps the `NormalizedPassword` handle;
 * `register` or `login` consumes the ticket, and every handle is freed (zeroized) as soon as
 * the next step has used it — the password right after Argon2, the key right after proving.
 * A password change (SPEC §9.3) holds two passwords under one ticket: `prepareChange`, then
 * `deriveNew` (the new key's `X'`; the new password is freed), then `change` (the old key's
 * proof, which consumes the ticket). A login that may be offered an upgrade (SPEC §9.5) holds
 * its ticket: `login` with `hold` keeps the password and the derived key until `login/finish`
 * answers; then `upgrade` derives the new key (freeing the password) and proves the old one
 * (freeing it), or `discard` drops both. `discard` drops any unused ticket. No secret ever leaves
 * the engine: results are public keys, or the public proof `(R, s)`.
 *
 * A registration with a password-policy proof (SPEC §12.3, D-083) holds its ticket: `register`
 * with `hold` returns `X` and keeps the password; `policyProve` then hands the normalized bytes
 * to the injected prover, which runs here too (inside the worker), and returns only the public
 * proof; the bytes are overwritten and the password freed whatever happens.
 *
 * OPAQUE (SPEC §11, D-063) holds its protocol state under the same ticket: `opaqueRegisterStart`
 * or `opaqueLoginStart` keeps the state next to the normalized password and returns the outgoing
 * message; `opaqueRegisterFinish` / `opaqueLoginFinish` consume the ticket (password and state
 * freed whatever happens) and return the public `upload` / `finalization`. `opaqueLoginFinish`
 * verifies the server (mutual authentication): a wrong password and a server that cannot prove
 * itself both fail with `invalid_credentials`, and nothing is returned to send. An OPAQUE password
 * change (D-064) runs both on one `prepareChange` ticket: `opaqueChangeStart` keeps a login state
 * for the current password and a registration state for the new one; `opaqueChangeFinish`
 * consumes the ticket and returns the `finalization` and the new `upload`.
 *
 * Screening a new password (SPEC §12.1–12.2, S31, D-084) needs no ticket: `screenPassword`
 * normalizes the password, counts its characters and, for the optional Have I Been Pwned check,
 * hashes it with SHA-1 and returns only the 5-hex-digit range prefix, or matches the hash against
 * a range answer the main thread fetched and returns only `breached`. The bytes and the digest are
 * overwritten and the password freed before it returns; no hash suffix ever leaves the engine.
 *
 * A wrapped legacy record (`schnorr-bcrypt-wrap-v1`, SPEC §9.6) is the one case where `login`
 * also receives the password *as typed*: its key is derived from `bcrypt(password as typed)`
 * (`deriveWrappedKeypair`, which keeps the digest inside WASM), while the ticket's normalized
 * password is held for the upgrade to `schnorr-v1`.
 */

import type * as Wasm from "@unsaid/wasm/web";
import { toBase64Url } from "./wire.js";

/** The `unsaid-wasm` exports the engine uses. The web and nodejs builds both provide them. */
export type WasmClientApi = Pick<
  typeof Wasm,
  | "normalizeUsername"
  | "normalizeEmail"
  | "normalizePassword"
  | "deriveKeypair"
  | "deriveWrappedKeypair"
  | "prove"
  | "opaqueRegisterStart"
  | "opaqueRegisterFinish"
  | "opaqueLoginStart"
  | "opaqueLoginFinish"
>;

/** A failure inside the engine: a data-free code, plus the input it refers to, if any. */
export interface EngineFailure {
  /** An `UnsaidError` code from the bindings, or `internal_error`. */
  readonly code: string;
  /** Which input failed normalization. */
  readonly field?: EngineField;
}

/** The inputs a normalization failure can refer to. */
export type EngineField = "username" | "password" | "newPassword" | "email";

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
  /** The old hash's bcrypt cost and salt (base64url, 16 bytes): wrap records only (SPEC §9.6). */
  readonly bcrypt?: { readonly cost: number; readonly salt: string };
}

/** The mode of a wrapped legacy record (SPEC §9.6). */
const WRAP_MODE = "schnorr-bcrypt-wrap-v1";

/** The `new` record a change proof authorizes (SPEC §8.1 `ACTION`, §9.3). All values public. */
export interface NewRecordWire {
  /** base64url, 16 bytes. */
  readonly salt: string;
  /** KDF parameters as JSON. */
  readonly kdf: string;
  /** `X'`, base64url. */
  readonly publicKey: string;
}

/** What `upgrade` needs from the `login/start` answer and the offer (SPEC §9.5). All public. */
export interface UpgradeChallenge {
  /** The deployment's `REALM`, from the client's own configuration (SPEC §8.1). */
  readonly realm: string;
  /** The *current* record's mode (from `login/start`): the proof is for that record. */
  readonly mode: string;
  /** The offer's `upgrade` challenge id, base64url, 16 bytes. */
  readonly challengeId: string;
  /** Its nonce, base64url, 32 bytes. */
  readonly nonce: string;
}

/** The result of `upgrade`: the new record's `X'` and the old key's `upgrade` proof. */
export interface UpgradeResult extends ProofResult {
  /** `X'`, base64url. */
  readonly publicKey: string;
}

/** The public proof `(R, s)` (SPEC §8.4). */
export interface ProofResult {
  /** `R`, base64url. */
  readonly commitment: string;
  /** `s`, base64url. */
  readonly response: string;
  /**
   * The `client-binding` the proof was made with (SPEC §8.1, §13.3), for the request's
   * `client_binding` field. Absent for `web-unbound` (plain web: the field is omitted).
   */
  readonly clientBinding?: string;
}

/** The public inputs and assets of a password-policy proof (SPEC §12.3, D-083). All public. */
export interface PolicyProveRequest {
  /** `min_len`, in characters (Unicode code points). */
  readonly minLen: number;
  /** `blocklist_root`, `0x` + 64 hex digits. */
  readonly blocklistRoot: string;
  /** `reg_binding` of the registration body, `0x` + 64 hex digits. */
  readonly regBinding: string;
  /** Absolute URL of the compiled circuit (`policy.json`). */
  readonly circuitUrl: string;
  /** Absolute URL of the blocklist tree file (`tree.bin`), downloaded whole. */
  readonly treeUrl: string;
  /** Absolute URL of the pinned CRS (`policy.crs`), checked against its SHA-256 (D-086). */
  readonly crsUrl: string;
  /** bb.js threads (more than 1 needs cross-origin isolation). */
  readonly threads?: number;
}

/** What {@link Engine.screenPassword} should do besides counting characters. */
export interface ScreenRequest {
  /** Also return the SHA-1 range prefix for the Pwned Passwords range API. */
  readonly prefix?: boolean;
  /** A Pwned Passwords range answer for this password's prefix: also return `breached`. */
  readonly range?: string;
}

/** The result of {@link Engine.screenPassword}. Holds no secret beyond what the caller asked for. */
export interface PasswordScreen {
  /** Characters (Unicode code points) of the OpaqueString form, as the policy circuit counts (D-083). */
  readonly length: number;
  /** With `prefix`: the first 5 hex digits (uppercase) of SHA-1 of the OpaqueString bytes. */
  readonly prefix?: string;
  /** With `range`: whether the range lists this password's hash with a count above 0. */
  readonly breached?: boolean;
}

/** The largest range answer {@link Engine.screenPassword} parses (real ones are about 40 KB padded). */
export const MAX_RANGE_LENGTH = 512 * 1024;

const HEX_UPPER = "0123456789ABCDEF";

/** Code points of valid UTF-8: every byte that is not a continuation byte starts one. */
function codePoints(bytes: Uint8Array): number {
  let n = 0;
  for (const b of bytes) n += (b & 0xc0) === 0x80 ? 0 : 1;
  return n;
}

/** The value of an uppercase hex digit's char code, or -1. Branches only on the (public) range text. */
function hexValue(c: number): number {
  if (c >= 48 && c <= 57) return c - 48;
  if (c >= 65 && c <= 70) return c - 55;
  return -1;
}

/**
 * Whether `range` (lines `SUFFIX:COUNT`, SUFFIX 35 uppercase hex digits) lists the hash `digest`
 * with a count above 0 (`Add-Padding` lines have count 0). Strict: anything malformed throws
 * `invalid_response`. Every line is compared in full and the results ORed together, so the time
 * does not depend on where (or whether) the hash matches.
 */
function rangeLists(range: string, digest: Uint8Array): boolean {
  if (range.length > MAX_RANGE_LENGTH) throw new EngineError({ code: "invalid_response" });
  let found = 0;
  for (const raw of range.split("\n")) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (line === "") continue;
    if (line.length < 37 || line.length > 48 || line.charCodeAt(35) !== 58) {
      throw new EngineError({ code: "invalid_response" });
    }
    const count = line.slice(36);
    if (!/^\d{1,12}$/.test(count)) throw new EngineError({ code: "invalid_response" });
    let diff = 0;
    for (let i = 0; i < 35; i++) {
      const v = hexValue(line.charCodeAt(i));
      if (v < 0) throw new EngineError({ code: "invalid_response" });
      // Nibble 5 + i of the digest (the first five are the prefix).
      const j = 5 + i;
      const byte = digest[j >> 1] ?? 0;
      const nibble = (j & 1) === 0 ? byte >> 4 : byte & 0x0f;
      diff |= v ^ nibble;
    }
    const listed = Number(count) > 0 ? 1 : 0;
    // 1 exactly when `diff` is 0 (it is at most 15), without a branch on the digest.
    found |= ((diff - 1) >>> 31) & listed;
  }
  return found === 1;
}

/**
 * Makes a policy proof from the normalized password bytes (D-083). Runs inside the engine host
 * (the Web Worker). Must not keep `password`: the engine overwrites it once this settles.
 * Rejects with an {@link EngineError} (`password_too_short`, `password_blocklisted`,
 * `policy_unavailable`) or anything else (`internal_error`).
 */
export type PolicyProver = (password: Uint8Array, request: PolicyProveRequest) => Promise<Uint8Array>;

/** Options of {@link createEngine}. */
export interface EngineOptions {
  /**
   * The `client-binding` of every proof (SPEC §13.3), e.g. `"origin:https://example.com"`.
   * Absent: `web-unbound`. Set only by an engine host that obtained the origin **from the
   * browser** (the extension's service worker, from `sender.origin`); never from page input,
   * which is why it is fixed when the engine is built and no request can change it.
   */
  readonly clientBinding?: string;
  /** The password-policy prover (D-083). Absent: `policyProve` fails with `internal_error`. */
  readonly policyProver?: PolicyProver;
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
  /**
   * Screens a new password (SPEC §12.1–12.2, D-084) without keeping it: normalizes it (a failure
   * is a field error for `field`), counts its characters and, as `request` asks, returns the SHA-1
   * range prefix or whether `request.range` lists its hash (`invalid_response` if the range is
   * malformed). The bytes and digest are overwritten and the password freed whatever happens.
   */
  screenPassword(password: string, field: "password" | "newPassword", request?: ScreenRequest): Promise<PasswordScreen>;
  /**
   * Derives the key pair for a new record and returns `X` (base64url). Consumes `ticket`, unless
   * `hold` is set: then, on success, the ticket keeps the password for `policyProve` (or
   * `discard`), and nothing else accepts it; on failure it is freed.
   */
  register(ticket: number, realm: string, salt: string, kdf: string, hold?: boolean): { readonly publicKey: string };
  /**
   * Consumes a ticket held by `register` (D-083): hands the normalized password bytes to the
   * policy prover, then overwrites them and frees the password, whatever happens. Returns the
   * proof, base64url. The only operation that is asynchronous.
   */
  policyProve(ticket: number, request: PolicyProveRequest): Promise<{ readonly proof: string }>;
  /**
   * Derives the key with the record's salt and KDF and proves (`login`). Consumes `ticket`,
   * unless `hold` is set: then, on success, the ticket keeps the password and the derived key
   * for `upgrade` (or `discard`); on failure it is freed.
   *
   * For a wrap record (`challenge.mode` is `schnorr-bcrypt-wrap-v1`), `typed` must be the
   * password as typed and `challenge.bcrypt` present: the key is derived from its bcrypt digest
   * (SPEC §9.6). `typed` is refused for any other mode (`internal_error`).
   */
  login(ticket: number, challenge: LoginChallenge, hold?: boolean, typed?: string): ProofResult;
  /**
   * Consumes a ticket held by `login` (SPEC §9.5): derives the new key pair from its password
   * (freed here) with a fresh `salt` and the offered `kdf`, then proves `upgrade` with the held
   * (old) key over the new record (`ACTION`), and frees that key. Returns `X'` and the proof.
   */
  upgrade(ticket: number, salt: string, kdf: string, challenge: UpgradeChallenge): UpgradeResult;
  /**
   * Normalizes `username`, then `oldPassword` (field `password`), then `newPassword` (field
   * `newPassword`), and stores both passwords under a new ticket (SPEC §9.3).
   */
  prepareChange(username: string, oldPassword: string, newPassword: string): Prepared;
  /**
   * Derives the new key pair from the ticket's new password (freed here, whatever happens) with
   * a fresh `salt` and the client's `kdf`, and returns `X'`. The ticket stays for `change`.
   */
  deriveNew(ticket: number, realm: string, salt: string, kdf: string): { readonly publicKey: string };
  /**
   * Consumes `ticket` (after `deriveNew`): derives the old key with the record's salt and KDF
   * and proves `change-password` with `next` as `ACTION`.
   */
  change(ticket: number, challenge: LoginChallenge, next: NewRecordWire): ProofResult;
  /**
   * Starts an OPAQUE registration with the ticket's password (SPEC §11): keeps the state under
   * the ticket and returns the `RegistrationRequest` (base64url).
   */
  opaqueRegisterStart(ticket: number): { readonly message: string };
  /**
   * Consumes a ticket after `opaqueRegisterStart`: finishes the registration with the server's
   * `response` and returns the `RegistrationUpload` (base64url).
   */
  opaqueRegisterFinish(ticket: number, realm: string, response: string): { readonly upload: string };
  /**
   * Starts an OPAQUE login with the ticket's password: keeps the state under the ticket and
   * returns the `CredentialRequest` (base64url).
   */
  opaqueLoginStart(ticket: number): { readonly message: string };
  /**
   * Consumes a ticket after `opaqueLoginStart`: opens the envelope in the server's `response`,
   * verifies the server, and returns the `CredentialFinalization` (base64url).
   */
  opaqueLoginFinish(ticket: number, realm: string, response: string): { readonly finalization: string };
  /**
   * An OPAQUE password change (SPEC §9.3, §11, D-064) on a `prepareChange` ticket: starts a login
   * with the current password and a registration with the new one, keeps both states under the
   * ticket, and returns the `CredentialRequest` and the `RegistrationRequest` (base64url).
   */
  opaqueChangeStart(ticket: number): { readonly request: string; readonly registrationRequest: string };
  /**
   * Consumes a ticket after `opaqueChangeStart` (everything freed whatever happens): finishes the
   * login with `response` first, which verifies the current password *and the server* (a failure
   * is `invalid_credentials`, and nothing is returned to send), then the registration with
   * `registrationResponse`. Returns the `CredentialFinalization` and the `RegistrationUpload`.
   */
  opaqueChangeFinish(
    ticket: number,
    realm: string,
    response: string,
    registrationResponse: string,
  ): { readonly finalization: string; readonly upload: string };
  /** Frees `ticket` if it is still held. Idempotent. */
  discard(ticket: number): void;
  /** Frees every held ticket (an engine host whose client went away, e.g. a closed extension port). */
  discardAll(): void;
  /** Whether `ticket` is still held. */
  holds(ticket: number): boolean;
  /** How many tickets are held (for tests: must be 0 after every flow). */
  readonly held: number;
}

interface Held {
  readonly username: string;
  readonly password: Wasm.NormalizedPassword;
  /** A change's new password, until `deriveNew` has used (and freed) it. */
  newPassword?: Wasm.NormalizedPassword | undefined;
  /** The key a held `login` derived, until `upgrade` has used (and freed) it. */
  oldKey?: Wasm.KeyPair | undefined;
  /** An OPAQUE registration in progress (SPEC §11). */
  opaqueRegistration?: Wasm.OpaqueRegistration | undefined;
  /** An OPAQUE login in progress (SPEC §11). */
  opaqueLogin?: Wasm.OpaqueLogin | undefined;
  /** Set by a held `register`: only `policyProve` (or `discard`) may use the ticket now. */
  awaitingProof?: true | undefined;
}

/** Frees every handle of a ticket. */
function release(held: Held): void {
  held.password.free();
  held.newPassword?.free();
  held.oldKey?.free();
  held.opaqueRegistration?.free();
  held.opaqueLogin?.free();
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
export function createEngine(wasm: WasmClientApi, options: EngineOptions = {}): Engine {
  const tickets = new Map<number, Held>();
  let nextTicket = 1;
  /** The fixed `client-binding` (`undefined` = `web-unbound`), and what results report of it. */
  const binding = options.clientBinding;
  const bindingOut: { readonly clientBinding?: string } = binding === undefined ? {} : { clientBinding: binding };

  /** Removes and returns a ticket; the caller must free its password. A change ticket whose
   * new password was never used, or a held login ticket, is not a valid input to
   * `register`/`login`/`change`: it is freed and refused. */
  function take(ticket: number): Held {
    const held = tickets.get(ticket);
    if (held === undefined) {
      throw new EngineError({ code: "internal_error" });
    }
    tickets.delete(ticket);
    if (
      held.newPassword !== undefined ||
      held.oldKey !== undefined ||
      held.opaqueRegistration !== undefined ||
      held.opaqueLogin !== undefined ||
      held.awaitingProof !== undefined
    ) {
      release(held);
      throw new EngineError({ code: "internal_error" });
    }
    return held;
  }

  /** A held ticket with no flow state yet, for an OPAQUE `start` (it stays held). */
  function fresh(ticket: number): Held {
    const held = tickets.get(ticket);
    if (
      held === undefined ||
      held.newPassword !== undefined ||
      held.oldKey !== undefined ||
      held.opaqueRegistration !== undefined ||
      held.opaqueLogin !== undefined ||
      held.awaitingProof !== undefined
    ) {
      throw new EngineError({ code: "internal_error" });
    }
    return held;
  }

  /** Removes and returns a ticket for an OPAQUE `finish`; the caller frees everything. */
  function takeOpaque(ticket: number): Held {
    const held = tickets.get(ticket);
    if (held === undefined) throw new EngineError({ code: "internal_error" });
    tickets.delete(ticket);
    return held;
  }

  /** Derives the key pair from `password` and frees it, whatever happens. */
  function deriveFrom(
    password: Wasm.NormalizedPassword,
    username: string,
    realm: string,
    salt: string,
    kdf: string,
  ): Wasm.KeyPair {
    try {
      return guard(() => wasm.deriveKeypair(password, realm, username, salt, kdf));
    } finally {
      password.free();
    }
  }

  /** Derives the key pair and frees the password, whatever happens. */
  function derive(held: Held, realm: string, salt: string, kdf: string): Wasm.KeyPair {
    return deriveFrom(held.password, held.username, realm, salt, kdf);
  }

  /** Proves with `key` and frees it, then returns the public `(R, s)`. */
  function proveWith(key: Wasm.KeyPair, run: (key: Wasm.KeyPair) => Wasm.Proof): ProofResult {
    let proof: Wasm.Proof;
    try {
      proof = guard(() => run(key));
    } finally {
      key.free();
    }
    try {
      return { commitment: proof.commitment, response: proof.response, ...bindingOut };
    } finally {
      proof.free();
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

    async screenPassword(password, field, request = {}) {
      if (request.range !== undefined && typeof request.range !== "string") {
        throw new EngineError({ code: "internal_error" });
      }
      const normalized = guard(() => wasm.normalizePassword(password), field);
      let bytes: Uint8Array | undefined;
      let digest: Uint8Array | undefined;
      try {
        bytes = guard(() => normalized.policyProverBytes());
        const length = codePoints(bytes);
        if (request.prefix !== true && request.range === undefined) return { length };
        try {
          // wasm-bindgen returns a fresh `Uint8Array` over its own (non-shared) `ArrayBuffer`.
          digest = new Uint8Array(await crypto.subtle.digest("SHA-1", bytes as Uint8Array<ArrayBuffer>));
        } catch {
          throw new EngineError({ code: "internal_error" });
        }
        const d = digest;
        const prefix = (i: number): string => HEX_UPPER[((d[i >> 1] ?? 0) >> ((i & 1) === 0 ? 4 : 0)) & 0x0f] ?? "";
        return {
          length,
          ...(request.prefix === true ? { prefix: [0, 1, 2, 3, 4].map(prefix).join("") } : {}),
          ...(request.range === undefined ? {} : { breached: rangeLists(request.range, d) }),
        };
      } finally {
        bytes?.fill(0);
        digest?.fill(0);
        normalized.free();
      }
    },

    register(ticket, realm, salt, kdf, hold = false) {
      if (!hold) {
        const key = derive(take(ticket), realm, salt, kdf);
        try {
          return { publicKey: key.publicKey };
        } finally {
          key.free();
        }
      }
      // Keep the password for the policy proof, which needs `X` first (it binds the body, D-083).
      const held = fresh(ticket);
      let key: Wasm.KeyPair;
      try {
        key = guard(() => wasm.deriveKeypair(held.password, realm, held.username, salt, kdf));
      } catch (e) {
        tickets.delete(ticket);
        release(held);
        throw e;
      }
      try {
        held.awaitingProof = true;
        return { publicKey: key.publicKey };
      } finally {
        key.free();
      }
    },

    async policyProve(ticket, request) {
      const held = tickets.get(ticket);
      if (held === undefined) throw new EngineError({ code: "internal_error" });
      tickets.delete(ticket);
      if (held.awaitingProof !== true || options.policyProver === undefined) {
        release(held);
        throw new EngineError({ code: "internal_error" });
      }
      let bytes: Uint8Array | undefined;
      try {
        bytes = guard(() => held.password.policyProverBytes());
        return { proof: toBase64Url(await options.policyProver(bytes, request)) };
      } catch (e) {
        throw e instanceof EngineError ? e : new EngineError({ code: "internal_error" });
      } finally {
        bytes?.fill(0);
        held.password.free();
      }
    },

    login(ticket, c, hold = false, typed) {
      const held = take(ticket);
      const wrap = c.mode === WRAP_MODE;
      const bcrypt = c.bcrypt;
      // A wrap login needs the typed password and the bcrypt parameters; nothing else takes them.
      if (wrap !== (typed !== undefined) || wrap !== (bcrypt !== undefined)) {
        held.password.free();
        throw new EngineError({ code: "internal_error" });
      }
      const run = (k: Wasm.KeyPair): Wasm.Proof =>
        wasm.prove(k, "login", undefined, c.realm, held.username, c.mode, binding, c.challengeId, c.nonce);
      /** The key the record holds: from the normalized password, or (wrap) from bcrypt of the typed one. */
      const deriveOld = (): Wasm.KeyPair =>
        typed !== undefined && bcrypt !== undefined
          ? guard(() =>
              wasm.deriveWrappedKeypair(typed, bcrypt.cost, bcrypt.salt, c.realm, held.username, c.salt, c.kdf),
            )
          : guard(() => wasm.deriveKeypair(held.password, c.realm, held.username, c.salt, c.kdf));
      if (!hold) {
        if (!wrap) return proveWith(derive(held, c.realm, c.salt, c.kdf), run);
        try {
          return proveWith(deriveOld(), run);
        } finally {
          held.password.free();
        }
      }
      // Keep the password for the new key and the derived key for the upgrade proof.
      let key: Wasm.KeyPair | undefined;
      let proof: Wasm.Proof | undefined;
      try {
        key = deriveOld();
        const k = key;
        proof = guard(() => run(k));
        const out = { commitment: proof.commitment, response: proof.response, ...bindingOut };
        tickets.set(ticket, { username: held.username, password: held.password, oldKey: key });
        return out;
      } catch (e) {
        key?.free();
        held.password.free();
        throw e;
      } finally {
        proof?.free();
      }
    },

    upgrade(ticket, salt, kdf, c) {
      const held = tickets.get(ticket);
      const oldKey = held?.oldKey;
      if (held === undefined || oldKey === undefined) {
        throw new EngineError({ code: "internal_error" });
      }
      tickets.delete(ticket);
      let publicKey: string;
      try {
        const next = deriveFrom(held.password, held.username, c.realm, salt, kdf);
        try {
          publicKey = next.publicKey;
        } finally {
          next.free();
        }
      } catch (e) {
        oldKey.free();
        throw e;
      }
      // The exact `{salt, kdf, public_key}` the request carries (SPEC §8.1 ACTION).
      const record = `{"salt":${JSON.stringify(salt)},"kdf":${kdf},"public_key":${JSON.stringify(publicKey)}}`;
      const proof = proveWith(oldKey, (k) =>
        wasm.prove(k, "upgrade", record, c.realm, held.username, c.mode, binding, c.challengeId, c.nonce),
      );
      return { publicKey, ...proof };
    },

    prepareChange(username, oldPassword, newPassword) {
      const normalizedUsername = guard(() => wasm.normalizeUsername(username), "username");
      const old = guard(() => wasm.normalizePassword(oldPassword), "password");
      let next: Wasm.NormalizedPassword;
      try {
        next = guard(() => wasm.normalizePassword(newPassword), "newPassword");
      } catch (e) {
        old.free();
        throw e;
      }
      const ticket = nextTicket++;
      tickets.set(ticket, { username: normalizedUsername, password: old, newPassword: next });
      return { ticket, username: normalizedUsername };
    },

    deriveNew(ticket, realm, salt, kdf) {
      const held = tickets.get(ticket);
      const next = held?.newPassword;
      if (
        held === undefined ||
        next === undefined ||
        held.opaqueLogin !== undefined ||
        held.opaqueRegistration !== undefined
      ) {
        throw new EngineError({ code: "internal_error" });
      }
      held.newPassword = undefined;
      const key = deriveFrom(next, held.username, realm, salt, kdf);
      try {
        return { publicKey: key.publicKey };
      } finally {
        key.free();
      }
    },

    change(ticket, c, next) {
      const held = take(ticket);
      const key = derive(held, c.realm, c.salt, c.kdf);
      // The exact `{salt, kdf, public_key}` the request carries (SPEC §8.1 ACTION).
      const record = `{"salt":${JSON.stringify(next.salt)},"kdf":${next.kdf},"public_key":${JSON.stringify(next.publicKey)}}`;
      return proveWith(key, (k) =>
        wasm.prove(k, "change-password", record, c.realm, held.username, c.mode, binding, c.challengeId, c.nonce),
      );
    },

    opaqueRegisterStart(ticket) {
      const held = fresh(ticket);
      const registration = guard(() => wasm.opaqueRegisterStart(held.password));
      held.opaqueRegistration = registration;
      return { message: registration.message };
    },

    opaqueRegisterFinish(ticket, realm, response) {
      const held = takeOpaque(ticket);
      const registration = held.opaqueRegistration;
      held.opaqueRegistration = undefined;
      try {
        if (registration === undefined) throw new EngineError({ code: "internal_error" });
        // Consumes `registration` (wasm-bindgen moves it into Rust), whatever happens.
        const upload = guard(() => wasm.opaqueRegisterFinish(registration, held.password, realm, held.username, response));
        return { upload };
      } finally {
        release(held);
      }
    },

    opaqueLoginStart(ticket) {
      const held = fresh(ticket);
      const login = guard(() => wasm.opaqueLoginStart(held.password));
      held.opaqueLogin = login;
      return { message: login.message };
    },

    opaqueLoginFinish(ticket, realm, response) {
      const held = takeOpaque(ticket);
      const login = held.opaqueLogin;
      held.opaqueLogin = undefined;
      try {
        if (login === undefined) throw new EngineError({ code: "internal_error" });
        // Consumes `login`; the session key is dropped (zeroized) inside WASM.
        const finalization = guard(() => wasm.opaqueLoginFinish(login, held.password, realm, held.username, response));
        return { finalization };
      } finally {
        release(held);
      }
    },

    opaqueChangeStart(ticket) {
      const held = tickets.get(ticket);
      const next = held?.newPassword;
      if (
        held === undefined ||
        next === undefined ||
        held.oldKey !== undefined ||
        held.opaqueLogin !== undefined ||
        held.opaqueRegistration !== undefined
      ) {
        throw new EngineError({ code: "internal_error" });
      }
      const login = guard(() => wasm.opaqueLoginStart(held.password));
      let registration: Wasm.OpaqueRegistration;
      try {
        registration = guard(() => wasm.opaqueRegisterStart(next));
      } catch (e) {
        login.free();
        throw e;
      }
      held.opaqueLogin = login;
      held.opaqueRegistration = registration;
      return { request: login.message, registrationRequest: registration.message };
    },

    opaqueChangeFinish(ticket, realm, response, registrationResponse) {
      const held = takeOpaque(ticket);
      const login = held.opaqueLogin;
      let registration = held.opaqueRegistration;
      const next = held.newPassword;
      held.opaqueLogin = undefined;
      held.opaqueRegistration = undefined;
      try {
        if (login === undefined || registration === undefined || next === undefined) {
          login?.free();
          throw new EngineError({ code: "internal_error" });
        }
        // The current password and the server first (consumes `login`): on failure nothing is
        // returned, and the new password's registration is dropped unfinished.
        const finalization = guard(() => wasm.opaqueLoginFinish(login, held.password, realm, held.username, response));
        const r = registration;
        registration = undefined;
        // Consumes `r` whatever happens.
        const upload = guard(() => wasm.opaqueRegisterFinish(r, next, realm, held.username, registrationResponse));
        return { finalization, upload };
      } finally {
        registration?.free();
        // Both passwords (`password`, `newPassword`) go here.
        release(held);
      }
    },

    discard(ticket) {
      const held = tickets.get(ticket);
      if (held !== undefined) {
        tickets.delete(ticket);
        release(held);
      }
    },

    discardAll() {
      for (const held of tickets.values()) release(held);
      tickets.clear();
    },

    holds(ticket) {
      return tickets.has(ticket);
    },

    get held() {
      return tickets.size;
    },
  };
}
