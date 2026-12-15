/**
 * `createUnsaidClient()` (SPEC §15.1): registration, login (with the record upgrade of SPEC §9.5
 * and the lazy bcrypt migration of SPEC §9.6), password change and password reset over the
 * SPEC §8.4 messages.
 *
 * The password goes to the Web Worker in the very first step (`prepare`), before any network
 * request, and the main thread keeps no reference to it afterwards — with one exception: `login`
 * holds the caller's string until `login/start` answers, because an imported `legacy-bcrypt`
 * account needs it sent for each legacy attempt, as typed, to `legacy/login` (SPEC §9.6, §2.4, D-054; only with the
 * `legacyLogin` option on, D-057), and a
 * wrapped one (`schnorr-bcrypt-wrap-v1`) needs it as typed in the worker, for bcrypt (D-055; it
 * never leaves the device). For every other account the reference is dropped unused. JavaScript strings cannot be wiped
 * (D-034 (b)): the caller's copy and the structured-clone copy live until garbage collection.
 * Inside the worker the password exists only as a WASM handle that is zeroized right after
 * Argon2 (SPEC §6).
 *
 * With the `passwordCheck` option, a new password is first screened in the worker
 * (SPEC §12.1–12.2, D-084): its length, and optionally Have I Been Pwned's range API, which is
 * sent only the first 5 hex digits of the password's SHA-1, with `Add-Padding: true`.
 */

import { registrationBinding } from "@unsaid/policy-circuit/binding";
import { EngineError, type PasswordScreen, type PolicyProveRequest, type Prepared } from "./engine.js";
import { UnsaidClientError, toErrorCode, type UnsaidErrorCode } from "./errors.js";
import type { PasswordIssue } from "./guidance.js";
import { isSriHash, WorkerEngine, type LoadWasmMessage, type WasmSource, type WorkerLike } from "./rpc.js";
import {
  LEGACY_MODE,
  OPAQUE_MODE,
  SUPPORTED_MODE,
  WRAP_MODE,
  decodeChangePassword,
  decodeCompleteReset,
  decodeLegacyLogin,
  decodeLegacyUpgradeOffer,
  decodeLoginFinish,
  decodeLoginStart,
  decodeOpaqueChangeStart,
  decodeOpaqueLoginFinish,
  decodeOpaqueLoginStart,
  decodeOpaqueRegisterStart,
  decodeRegister,
  decodeRequestReset,
  decodeUpgrade,
  decodeUpgradeOffer,
  isObject,
  toBase64Url,
  type ChangePasswordResult,
  type CompleteResetResult,
  type LoginResult,
  type RegisterResult,
  type RequestResetResult,
} from "./wire.js";

/** Argon2id parameters (SPEC §6). */
export interface KdfParams {
  /** Always `"argon2id"`. */
  readonly alg: "argon2id";
  /** Memory in KiB. */
  readonly m_kib: number;
  /** Iterations. */
  readonly t: number;
  /** Parallelism. */
  readonly p: number;
}

/** `kdf_v1`, the default for new records (SPEC §6): the OWASP baseline. */
export const DEFAULT_KDF: KdfParams = Object.freeze({ alg: "argon2id", m_kib: 19456, t: 2, p: 1 });

/** The record modes a client can register new accounts in (SPEC §3). */
export type UnsaidRecordMode = "schnorr-v1" | "opaque-v1";

/**
 * The server's password policy, for `register`'s ZK policy proof (SPEC §12.3, D-083). The values
 * must match the server's `policy` option, or the server refuses the proof (`invalid_request`).
 *
 * Known limitation (SPEC §12.4): the proof shows that the client knows *a* password that meets
 * the policy, not that it is the password behind the registered key `X` (Argon2id is too costly
 * to prove in a circuit). This client proves the password it registers; a modified client could
 * prove a compliant throwaway password and register a weak one. The proof catches honest-client
 * bugs and makes the policy auditable. It is not enforcement against a client that cheats.
 */
export interface UnsaidPolicyConfig {
  /**
   * Minimum length in characters (Unicode code points), the server's `policy.minLength`. At 15
   * the blocklist adds little (72 of its 100,000 entries are that long, R7 M1); it matters at 8.
   */
  readonly minLength: number;
  /** The blocklist root, `0x` + 64 lowercase hex digits (`tools/blocklist/root.json`). */
  readonly blocklistRoot: string;
  /** URL of the compiled circuit, `policy.json` (`circuits/policy-js/artifacts`). */
  readonly circuitUrl: string;
  /**
   * URL of the blocklist tree file, `tree.bin` (about 6.4 MB, `tools/blocklist`). Downloaded whole
   * on the first proof and cached by the worker: nothing fetched depends on the password.
   */
  readonly treeUrl: string;
  /**
   * URL of the proof system's CRS, `policy.crs` (about 1 MB, `circuits/policy-js/artifacts`).
   * Serve it from your own origin: the worker checks it against the SHA-256 pinned in the
   * client (D-086) and refuses any other file (`policy_unavailable`). bb.js never contacts
   * Aztec's CDN, so registering sends nothing to a third party.
   */
  readonly crsUrl: string;
  /** bb.js threads. Default 1; more needs a cross-origin isolated page. */
  readonly threads?: number;
}

/** The Pwned Passwords range API (SPEC §12.2); the 5 hex digits of the prefix are appended. */
export const HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/";

/**
 * Client-side checks of new passwords (SPEC §12.1–12.2, D-084): a UX layer, not enforcement. The
 * page runs them, so any client can skip them. The ZK policy proof (`policy`) lets an honest
 * client show the server that it checked, but a modified client can prove a different, compliant
 * password than the one it registers (SPEC §12.4): auditable, not tamper-proof.
 */
export interface UnsaidPasswordCheckConfig {
  /**
   * Minimum length in characters (Unicode code points of the normalized password, as the policy
   * circuit counts them). Default: no minimum. NIST SP 800-63B-4: 15 when the password is the
   * only factor, 8 with a second one. With a `policy`, use the same value as `policy.minLength`:
   * a short password is then refused at once, before the KDF and the proof's downloads.
   */
  readonly minLength?: number;
  /**
   * Opt-in Have I Been Pwned check (SPEC §12.2 "HIBP fallback"). `true` asks
   * {@link HIBP_RANGE_URL}; `{ rangeUrl }` asks a mirror of the same API. Only the first 5 hex
   * digits of SHA-1 of the normalized password are sent, with `Add-Padding: true`, no cookies and
   * no referrer; the answer is matched inside the worker. Sends a request to a third party (the
   * page's address goes with it): turn it on only where the deployment's privacy terms allow.
   * If the range cannot be fetched or does not parse, the check is skipped (fail-open, D-084).
   */
  readonly breached?: boolean | { readonly rangeUrl: string };
  /** Reports the opt-in check on submission, including an unavailable range service. */
  readonly onBreachCheck?: (outcome: PasswordCheckResult["breach"]) => void;
}

/** The result of {@link UnsaidClient.checkPassword}. */
export interface PasswordCheckResult {
  /** No issue found. */
  readonly ok: boolean;
  /** What is wrong: `too_short` and `breached` (blocklist screening is the policy proof's, in `register`). */
  readonly issues: readonly PasswordIssue[];
  /** The password's length in characters (code points of the normalized form). */
  readonly length: number;
  /** The minimum the length was checked against, if any. */
  readonly minLength: number | undefined;
  /**
   * The Have I Been Pwned outcome: `not_checked` (the check is off), `not_found`, `found`, or
   * `unavailable` (the range could not be fetched or matched; nothing was concluded).
   */
  readonly breach: "not_checked" | "not_found" | "found" | "unavailable";
}

/** Options of {@link createUnsaidClient}. */
export interface UnsaidClientOptions {
  /** The deployment's permanent `REALM` (SPEC §6, §8.1). Never taken from a server response. */
  readonly realm: string;
  /** Base URL of the Unsaid endpoints. Default `"/unsaid"`. */
  readonly baseUrl?: string;
  /** KDF parameters for new records. Default {@link DEFAULT_KDF}; must be inside the window. */
  readonly kdf?: KdfParams;
  /**
   * The mode `register` creates accounts in (SPEC §3, §11, D-063). Default `"schnorr-v1"`.
   * `"opaque-v1"` registers through `/opaque/register/*` (Mode 3: mutual authentication, and a
   * stolen database alone allows no offline guessing; the server needs `opaqueServerSetup`). It
   * only picks the mode of *new* records: `login` always follows the mode `login/start` answers,
   * so one client logs in Schnorr and OPAQUE accounts alike. `kdf` does not apply to OPAQUE
   * records, whose key-stretching parameters are fixed at `kdf_v1` (D-062). `completeReset`
   * preserves OPAQUE even with a default client. An explicitly OPAQUE client upgrades
   * Schnorr records on reset. Password changes preserve the current mode.
   */
  readonly mode?: UnsaidRecordMode;
  /** `fetch` credentials mode, so the session cookie is stored. Default `"same-origin"`. */
  readonly credentials?: RequestCredentials;
  /** The `fetch` to use. Default `globalThis.fetch`. */
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /**
   * Creates the Web Worker that runs Argon2 and the proof. Default: this package's own
   * `worker.ts` as a module worker. Override it only to load the worker from another URL.
   * Cannot be combined with `wasm`: a custom worker loads its own engine.
   */
  readonly worker?: () => WorkerLike;
  /**
   * Pins the `unsaid-wasm` `.wasm` the default worker loads (S33b, D-091): `url` (resolved
   * against the page) and `integrity`, one SRI hash (`sha384-…`; `sha256-` and `sha512-` are
   * accepted). The worker fetches it with `fetch(url, { integrity })`, so the browser refuses
   * any other bytes, and every operation then fails with `worker_error`. Without this option the
   * worker loads the `.wasm` from the URL its bundler gave it, unchecked.
   *
   * Put both values into the page's entry script at build time (hash the `.wasm` the build
   * ships), and pin that script with an SRI attribute in the HTML: then the HTML's hashes cover
   * the entry script, the entry script's covers the `.wasm`. What this does not cover: the
   * worker script itself is still loaded by URL, unpinned, and a changed worker can ignore the
   * option; and whoever serves the HTML can change every hash (`docs/reproducible-builds.md`).
   */
  readonly wasm?: { readonly url: string; readonly integrity: string };
  /**
   * Allow the lazy bcrypt migration's one-time legacy login (SPEC §9.6, D-057). Default `false`.
   *
   * A `legacy-bcrypt` answer from `login/start` makes the client send the password **as typed**
   * to `legacy/login`. Whoever answers `login/start` (a compromised server, or an active
   * TLS-terminating proxy rewriting one response) could otherwise make every honest client send
   * its plaintext password. With this option off, such an answer fails with `unsupported_mode`
   * before anything else is sent. Turn it on only while the deployment still has imported
   * `legacy-bcrypt` accounts; a client with it on trusts the server's mode answer (SPEC §2.4).
   * Wrapped accounts (`schnorr-bcrypt-wrap-v1`) never send the password and do not need it.
   */
  readonly legacyLogin?: boolean;
  /**
   * For OPAQUE-only deployments (SPEC §2.4, §11, R4 M4, D-069): refuse every account mode but
   * `opaque-v1`. Default `false`.
   *
   * `login` follows the mode `login/start` answers, and `changePassword` the mode of
   * `password/change/start`. Whoever can rewrite one of those answers (a compromised server, or
   * an active TLS-terminating proxy) could answer `schnorr-v1` for an OPAQUE account, and the
   * client would send a Schnorr proof: an offline guessing oracle for the password (SPEC §2.4),
   * exactly what OPAQUE exists to prevent. With this option on, any other mode answer fails with
   * `unsupported_mode` before the password is used or any proof is sent. New records are OPAQUE
   * (`mode` must be absent or `"opaque-v1"`), and `legacyLogin` must be off. The Unsaid browser
   * extension applies the same rule on its own for every account it has logged in with OPAQUE
   * (D-078). This helps only where the page code is trustworthy but the API answers are not
   * (for example a WEBCAT-verified page, whose JSON responses are not covered, D-077): whoever
   * can rewrite the page can also drop the option.
   */
  readonly opaqueOnly?: boolean;
  /**
   * The server's password policy (SPEC §12.3, D-083). With it, `register` (Schnorr mode) proves
   * in zero knowledge that the password has at least `minLength` characters and is not on the
   * blocklist, and sends the proof as `policy_proof`, which a server with
   * `policy.requireProof` requires. The proof runs in the Web Worker; NoirJS and bb.js are
   * loaded on the first proof only. Not used by OPAQUE registration, password changes or resets.
   * The proof does not bind the proven password to the registered key (SPEC §12.4, see
   * {@link UnsaidPolicyConfig}): it is auditable, not tamper-proof.
   *
   * Extension mode has no prover (D-083 (4)): with the Unsaid extension engaged, `register` with
   * a proof fails with `internal_error`, so a server with `policy.requireProof` cannot enroll
   * extension users. Register them with `policyProof: false` against a server that does not
   * require a proof, or without the extension.
   */
  readonly policy?: UnsaidPolicyConfig;
  /**
   * Client-side checks of new passwords in `register`, `changePassword` and `completeReset`, and
   * for {@link UnsaidClient.checkPassword} (SPEC §12.1–12.2, D-084). A password that fails is
   * refused (`password_too_short`, `password_breached`) before anything is derived or sent. The
   * `fetch` option also makes the Have I Been Pwned request.
   */
  readonly passwordCheck?: UnsaidPasswordCheckConfig;
}

/** Input of {@link UnsaidClient.register}. */
export interface RegisterInput {
  /** As typed; normalized with RFC 8265 UsernameCaseMapped (SPEC §7.1). */
  readonly username: string;
  /** Required for verification, reset and unlock (SPEC §9.1, D-025). */
  readonly email: string;
  /** As typed; normalized with RFC 8265 OpaqueString (SPEC §5). Never sent. */
  readonly password: string;
  /**
   * Send a ZK policy proof (SPEC §12.3). Default: `true` when the client has a `policy` option
   * and registers Schnorr records. `true` without `policy`, or with `mode: "opaque-v1"`, is
   * `invalid_config`.
   */
  readonly policyProof?: boolean;
}

/** Input of {@link UnsaidClient.login}. */
export interface LoginInput {
  /** As typed. */
  readonly username: string;
  /** As typed. Never sent. */
  readonly password: string;
}

/** Input of {@link UnsaidClient.changePassword}. */
export interface ChangePasswordInput {
  /** The current password, as typed. Never sent. */
  readonly oldPassword: string;
  /** The new password, as typed; normalized like any password (SPEC §5). Never sent. */
  readonly newPassword: string;
  /**
   * The signed-in user's username, as typed. Optional: defaults to the username of the last
   * successful {@link UnsaidClient.login} on this client. Pass it after a page reload. It must
   * be the session's user, or the change fails with `invalid_credentials`.
   */
  readonly username?: string;
}

/** Input of {@link UnsaidClient.requestReset}. */
export interface RequestResetInput {
  /** The account's email address, as typed. */
  readonly email: string;
}

/** Input of {@link UnsaidClient.completeReset}. */
export interface CompleteResetInput {
  /** The token from the reset link (`parseResetLink(location.hash).token`). */
  readonly token: string;
  /**
   * The account's username from the same link (`parseResetLink(location.hash).username`): the
   * new key is derived for it (SPEC §6), and no reset response names it (D-052).
   */
  readonly username: string;
  /** The new password, as typed; normalized like any password (SPEC §5). Never sent. */
  readonly newPassword: string;
}

/** An Unsaid client. Every method rejects with {@link UnsaidClientError}. */
export interface UnsaidClient {
  /**
   * Registers: picks a fresh salt, derives `X` and posts `register`. Resolves with
   * `check_email` whether or not the name or address was free (SPEC §10.3). With
   * `mode: "opaque-v1"` it runs OPAQUE registration instead (`/opaque/register/start|finish`,
   * SPEC §11): the same answer, and the password never leaves the worker either way.
   */
  register(input: RegisterInput): Promise<RegisterResult>;
  /**
   * Checks a candidate new password against the client's `passwordCheck` settings
   * without registering anything (SPEC §12.1–12.2, D-084), e.g. when a password field loses focus.
   * The password goes to the worker like any password; with the breach check on, the Have I Been
   * Pwned range of its SHA-1 prefix is fetched. Rejects only for a password that cannot be
   * normalized (`empty_string`, `disallowed_code_point`, …, `field: "password"`) or a worker
   * failure; an unreachable breach service is `breach: "unavailable"`.
   */
  checkPassword(password: string): Promise<PasswordCheckResult>;
  /**
   * Logs in: `login/start`, derive with the record's salt and KDF, prove, `login/finish`.
   * On `ok` the server has set the session cookie.
   *
   * If the server offers an upgrade (SPEC §9.5: the record's KDF parameters are older than its
   * defaults), the client handles it before resolving: it derives a new key from the same
   * password with a fresh salt and the offered parameters, proves the old key, and posts
   * `upgrade` under the new session. The password and the old key stay in the worker until
   * `login/finish` answers, and are wiped after. An upgrade that fails changes nothing (the
   * record stays, and the offer comes again at the next login) and does not fail the login.
   *
   * An imported account not yet migrated (`login/start` answers `legacy-bcrypt`, SPEC §9.6)
   * logs in with `legacy/login` until upgrade succeeds, which sends the password as typed over TLS (the one
   * exception to "never sent", §2.4), **only if the client was created with `legacyLogin: true`**;
   * otherwise the login fails with `unsupported_mode` and nothing more is sent (D-057). On success the client derives the account's first Unsaid
   * key from the same (normalized) password with a fresh salt and the offered parameters and
   * posts it with the one-time upgrade token; from then on the account logs in with proofs
   * only. As above, a failed upgrade does not fail the login.
   *
   * If such a legacy login answers `second_factor_required`, the server still sends the token
   * (D-058): the client derives the new key at once (the password leaves the worker as usual)
   * and keeps only the public new record and the token. Once the app's second factor has
   * created the session, call {@link UnsaidClient.finishUpgrade} to migrate the account.
   *
   * An OPAQUE account (`login/start` answers `opaque-v1`, SPEC §11) logs in through
   * `/opaque/login/start|finish` instead (D-063): the worker runs OPAQUE with the normalized
   * password and also authenticates the server; a server that cannot prove it holds the account's
   * OPAQUE setup rejects like a wrong password (`invalid_credentials`), before `finish` is sent.
   * OPAQUE accounts are never offered an upgrade.
   *
   * An account wrapped by `tools/migrate-bcrypt` (`login/start` answers `schnorr-bcrypt-wrap-v1`
   * with `bcrypt: {cost, salt}`, SPEC §9.6) logs in with a proof as usual; the worker derives its
   * key from bcrypt of the password as typed (not normalized; nothing is sent). The server then
   * offers the upgrade to `schnorr-v1`, handled as above.
   */
  login(input: LoginInput): Promise<LoginResult>;
  /**
   * Changes the password of the signed-in user (SPEC §9.3): `password/change/start` (which says
   * the account's mode), derives the new key with a fresh salt and this client's KDF, proves
   * knowledge of the old password over the new record, `password/change`. Needs a live session
   * cookie. On `ok` every session of the user has ended and the server has set a new cookie for
   * this one. A `conflict` means the record changed meanwhile (another change won): start again.
   *
   * An OPAQUE account (`password/change/start` answers `opaque-v1`) changes through OPAQUE
   * instead (D-064): `/opaque/password/change/start`, where the worker checks the old password
   * and the server, then `/opaque/password/change` with the new password's registration. The
   * account stays OPAQUE whatever this client's `mode` is; a Schnorr account stays Schnorr.
   */
  changePassword(input: ChangePasswordInput): Promise<ChangePasswordResult>;
  /**
   * Asks for a password-reset link (SPEC §9.4). Resolves with `check_email` whether or not the
   * address has an account (SPEC §10.3). The address is checked first (`invalid_email`).
   */
  requestReset(input: RequestResetInput): Promise<RequestResetResult>;
  /**
   * Completes a reset from the emailed link (SPEC §9.4): derives a new key for the link's
   * username with a fresh salt and this client's KDF, and posts it with the token. On `ok` the
   * account is active with the new password and every session has ended; nobody is logged in
   * (OQ-22), so call `login` next. `invalid_credentials` means the link is invalid, used or
   * expired; `conflict` means the account changed meanwhile: request a new link.
   *
   * The default client discovers the account mode via login/start without sending a proof.
   * OPAQUE accounts stay OPAQUE. An explicitly OPAQUE client also upgrades Schnorr accounts.
   */
  completeReset(input: CompleteResetInput): Promise<CompleteResetResult>;
  /**
   * Finishes a legacy account's migration after a second factor (SPEC §9.6, D-058): when the
   * last `login` was a legacy login that answered `second_factor_required`, posts the held
   * upgrade token with the new record to `upgrade`, under the session the second factor
   * created. The token lives 15 minutes from the legacy login. Resolves `true` if the account
   * now logs in with proofs, `false` if nothing was held or the upgrade failed (the account then
   * stays legacy, and its next login goes through `legacy/login` again). Never rejects. What it
   * holds is dropped by this call, by the next `login` and by `close`.
   */
  finishUpgrade(): Promise<boolean>;
  /** Terminates the worker and drops a held legacy upgrade. Later calls start a new one. */
  close(): void;
}

/**
 * Starts this package's own worker. Its first message says how to load the `.wasm` (D-091), so it
 * is queued before any engine request.
 */
function defaultWorker(wasm: WasmSource | null): WorkerLike {
  if (typeof Worker === "undefined") {
    throw new UnsaidClientError("worker_error");
  }
  // Written inline so bundlers (Vite, webpack 5, Parcel) emit the worker as its own chunk.
  const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module", name: "unsaid" });
  const load: LoadWasmMessage = { loadWasm: wasm };
  worker.postMessage(load);
  return worker;
}

/** The `wasm` option, checked and with an absolute URL; `undefined` if it is not valid. */
function wasmSource(w: unknown): WasmSource | undefined {
  if (!isObject(w) || Object.keys(w).length !== 2 || typeof w["url"] !== "string" || !isSriHash(w["integrity"])) {
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(absoluteUrl(w["url"]));
  } catch {
    return undefined;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
  return { url: url.href, integrity: w["integrity"] };
}

function isPositiveInt(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n > 0;
}

function checkOptions(o: UnsaidClientOptions): void {
  const ok =
    typeof o.realm === "string" &&
    o.realm.length > 0 &&
    (o.baseUrl === undefined || typeof o.baseUrl === "string") &&
    (o.legacyLogin === undefined || typeof o.legacyLogin === "boolean") &&
    (o.opaqueOnly === undefined || typeof o.opaqueOnly === "boolean") &&
    (o.mode === undefined || o.mode === SUPPORTED_MODE || o.mode === OPAQUE_MODE) &&
    // OPAQUE only (D-069): new records are OPAQUE and the plaintext legacy login is off.
    (o.opaqueOnly !== true || (o.mode !== SUPPORTED_MODE && o.legacyLogin !== true)) &&
    (o.kdf === undefined ||
      (o.kdf.alg === "argon2id" && isPositiveInt(o.kdf.m_kib) && isPositiveInt(o.kdf.t) && isPositiveInt(o.kdf.p))) &&
    // A custom worker loads its own engine, so the pin could not be honoured (D-091).
    (o.wasm === undefined || (o.worker === undefined && wasmSource(o.wasm) !== undefined)) &&
    (o.policy === undefined || isPolicyConfig(o.policy)) &&
    (o.passwordCheck === undefined || isPasswordCheckConfig(o.passwordCheck));
  if (!ok) {
    throw new UnsaidClientError("invalid_config");
  }
}

function isPasswordCheckConfig(c: UnsaidPasswordCheckConfig): boolean {
  if (!isObject(c)) return false;
  const min: unknown = c["minLength"];
  const b: unknown = c["breached"];
  return (
    (c["onBreachCheck"] === undefined || typeof c["onBreachCheck"] === "function") &&
    (min === undefined || (typeof min === "number" && Number.isInteger(min) && min >= 0 && min <= 256)) &&
    (b === undefined ||
      typeof b === "boolean" ||
      (isObject(b) && typeof b["rangeUrl"] === "string" && /^https:\/\/[^\s]+$/.test(b["rangeUrl"])))
  );
}

function isPolicyConfig(p: UnsaidPolicyConfig): boolean {
  return (
    isObject(p) &&
    Number.isInteger(p.minLength) &&
    p.minLength >= 0 &&
    p.minLength <= 256 &&
    typeof p.blocklistRoot === "string" &&
    /^0x[0-9a-f]{64}$/.test(p.blocklistRoot) &&
    typeof p.circuitUrl === "string" &&
    typeof p.treeUrl === "string" &&
    typeof p.crsUrl === "string" &&
    (p.threads === undefined || (isPositiveInt(p.threads) && p.threads <= 64))
  );
}

/** Resolves `url` against the page, so the worker (whose base URL differs) fetches the same thing. */
function absoluteUrl(url: string): string {
  const base = (globalThis as { location?: { href?: unknown } }).location?.href;
  return new URL(url, typeof base === "string" ? base : undefined).href;
}

/** Maps an engine failure to a client error. `remap` renames codes that mean something else in context. */
function fromEngine(e: unknown, remap: Readonly<Partial<Record<string, UnsaidErrorCode>>> = {}): UnsaidClientError {
  if (e instanceof UnsaidClientError) return e;
  if (e instanceof EngineError) {
    const { code, field } = e.failure;
    const mapped = remap[code] ?? toErrorCode(code);
    return new UnsaidClientError(mapped, field === undefined ? {} : { field });
  }
  return new UnsaidClientError("internal_error");
}

/** In `register`, the KDF parameters and realm are our own options: a refusal is a config error. */
const REGISTER_REMAP = {
  kdf_params_out_of_window: "invalid_config",
  invalid_argument: "invalid_config",
  empty_string: "invalid_config",
  too_long: "invalid_config",
} as const;

/** In the OPAQUE flows, the server's messages are untrusted input; the realm is our own option. */
const OPAQUE_REMAP = {
  invalid_encoding: "invalid_response",
  invalid_argument: "invalid_config",
} as const;

/** In `login`, the salt, challenge id, nonce and KDF JSON came from the server. */
const LOGIN_REMAP = {
  invalid_encoding: "invalid_response",
  invalid_argument: "invalid_response",
  bcrypt_cost_out_of_range: "invalid_response",
} as const;

function fromStatus(res: Response): UnsaidClientError {
  const status = res.status;
  switch (status) {
    case 400:
      return new UnsaidClientError("invalid_request", { status });
    case 401:
      return new UnsaidClientError("invalid_credentials", { status });
    case 403:
      return new UnsaidClientError("forbidden_origin", { status });
    case 409:
      return new UnsaidClientError("conflict", { status });
    case 429: {
      const header = res.headers.get("Retry-After");
      return header !== null && /^\d{1,9}$/.test(header)
        ? new UnsaidClientError("rate_limited", { status, retryAfter: Number(header) })
        : new UnsaidClientError("rate_limited", { status });
    }
    default:
      return new UnsaidClientError(status >= 500 ? "server_error" : "invalid_response", { status });
  }
}

/** The request's `client_binding` field for a proof (SPEC §8.4, §13.3): omitted for `web-unbound`. */
function bindingField(proof: { readonly clientBinding?: string }): { client_binding?: string } {
  return proof.clientBinding === undefined ? {} : { client_binding: proof.clientBinding };
}

/** Creates a client (SPEC §15.1). Throws `invalid_config` for bad options. */
export function createUnsaidClient(options: UnsaidClientOptions): UnsaidClient {
  checkOptions(options);
  const realm = options.realm;
  const base = (options.baseUrl ?? "/unsaid").replace(/\/+$/, "");
  const kdf = options.kdf ?? DEFAULT_KDF;
  // Rebuilt field by field, so no extra property of the caller's object reaches the wire.
  const kdfWire: KdfParams = { alg: kdf.alg, m_kib: kdf.m_kib, t: kdf.t, p: kdf.p };
  const kdfJson = JSON.stringify(kdfWire);
  const credentials = options.credentials ?? "same-origin";
  const doFetch = options.fetch ?? ((input: string, init: RequestInit) => globalThis.fetch(input, init));
  /** The pinned `.wasm` (D-091); `checkOptions` has already refused an invalid one. */
  let wasm: WasmSource | null = null;
  if (options.wasm !== undefined) {
    const source = wasmSource(options.wasm);
    if (source === undefined) throw new UnsaidClientError("invalid_config");
    wasm = source;
  }
  const engine = new WorkerEngine(options.worker ?? (() => defaultWorker(wasm)));
  /** Refuse every account mode but `opaque-v1` (R4 M4, D-069). */
  const opaqueOnly = options.opaqueOnly === true;
  /** The mode of new records (D-063); always OPAQUE for an OPAQUE-only client. */
  const registerOpaque = options.mode === OPAQUE_MODE || opaqueOnly;
  /** The policy proof's public inputs and asset URLs (D-083), absolute for the worker. */
  const policy: Omit<PolicyProveRequest, "regBinding"> | undefined =
    options.policy === undefined
      ? undefined
      : {
          minLen: options.policy.minLength,
          blocklistRoot: options.policy.blocklistRoot,
          circuitUrl: absoluteUrl(options.policy.circuitUrl),
          treeUrl: absoluteUrl(options.policy.treeUrl),
          crsUrl: absoluteUrl(options.policy.crsUrl),
          ...(options.policy.threads === undefined ? {} : { threads: options.policy.threads }),
        };
  /** The client-side length minimum for new passwords (D-084), if any. */
  const minLength = options.passwordCheck?.minLength;
  /** The Pwned Passwords range URL when the opt-in breach check is on (SPEC §12.2). */
  const breached = options.passwordCheck?.breached;
  const rangeUrl = breached === true ? HIBP_RANGE_URL : typeof breached === "object" ? breached.rangeUrl : undefined;
  /** Whether new passwords are screened at all. */
  const screening = minLength !== undefined || rangeUrl !== undefined;
  /** Whether a `legacy-bcrypt` answer may make us send the typed password (D-057). */
  const allowLegacyLogin = options.legacyLogin === true;
  /** The normalized username of the last successful `login` (public; for `changePassword`). */
  let signedIn: string | undefined;
  /**
   * A legacy upgrade waiting for a second factor (D-058): the token (a secret, usable only under
   * the token user's session) and the already derived, public new record. No password.
   */
  let heldUpgrade: { token: string; next: Record<string, unknown> } | undefined;

  /** POSTs `body` and returns the parsed JSON of an `expected`-status answer. */
  async function post(path: string, body: Record<string, unknown>, expected: number): Promise<unknown> {
    let res: Response;
    let text: string;
    try {
      res = await doFetch(base + path, {
        method: "POST",
        signal: AbortSignal.timeout(30_000),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        credentials,
        redirect: "error",
        cache: "no-store",
      });
    } catch {
      throw new UnsaidClientError("network_error");
    }
    if (res.status !== expected) {
      throw fromStatus(res);
    }
    try {
      text = await res.text();
    } catch {
      throw new UnsaidClientError("network_error");
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new UnsaidClientError("invalid_response");
    }
  }

  /**
   * Sends the password to the worker, which normalizes both inputs and keeps the password as a
   * WASM handle. Callers do not refer to the password again.
   */
  function prepare(username: string, password: string): Promise<Prepared> {
    return engine.call("prepare", { username, password }).catch((e: unknown) => {
      throw fromEngine(e);
    });
  }

  /**
   * Runs an offered upgrade with a ticket held by `login` (SPEC §9.5). Never throws: on any
   * failure the record stays as it is and the offer comes again at the next login.
   */
  async function tryUpgrade(ticket: number, mode: string, raw: unknown): Promise<void> {
    try {
      const offer = decodeUpgradeOffer(raw);
      const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      const up = await engine.call("upgrade", {
        ticket,
        salt,
        kdf: offer.kdf,
        challenge: { realm, mode, challengeId: offer.challengeId, nonce: offer.nonce },
      });
      const body = await post(
        "/upgrade",
        {
          challenge_id: offer.challengeId,
          commitment: up.commitment,
          response: up.response,
          ...bindingField(up),
          new: { salt, kdf: JSON.parse(offer.kdf) as unknown, public_key: up.publicKey },
        },
        200,
      );
      decodeUpgrade(body);
    } catch {
      // Deliberately ignored: the login itself succeeded.
    }
  }

  /**
   * The legacy login of SPEC §9.6 steps 2–4 for a `legacy-bcrypt` account: posts the password
   * as typed, then upgrades with the ticket's normalized password (consumed here) and the token.
   */
  async function legacyLogin(ticket: number, username: string, password: string): Promise<LoginResult> {
    const body = await post("/legacy/login", { username, password }, 200);
    const { result, upgrade } = decodeLegacyLogin(body);
    signedIn = username;
    if (upgrade !== undefined) {
      const prepared = await prepareLegacyUpgrade(ticket, upgrade);
      if (prepared !== undefined) {
        // With a second factor there is no session yet: hold it for `finishUpgrade` (D-058).
        if (result.status === "ok") await sendLegacyUpgrade(prepared);
        else heldUpgrade = prepared;
      }
    }
    return result;
  }

  /**
   * Derives the new record of a token-authorized upgrade (SPEC §9.6 step 4) from the ticket's
   * password, freeing it. Never throws: a bad offer or a failed derivation is `undefined`.
   */
  async function prepareLegacyUpgrade(
    ticket: number,
    raw: unknown,
  ): Promise<{ token: string; next: Record<string, unknown> } | undefined> {
    try {
      const offer = decodeLegacyUpgradeOffer(raw);
      const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      // `register` derives the new key from the ticket's password and frees it.
      const { publicKey } = await engine.call("register", { ticket, realm, salt, kdf: offer.kdf });
      return {
        token: offer.upgradeToken,
        next: { salt, kdf: JSON.parse(offer.kdf) as unknown, public_key: publicKey },
      };
    } catch {
      return undefined;
    }
  }

  /**
   * Posts a token-authorized upgrade. Never throws: on any failure the record stays
   * `legacy-bcrypt` and the next login goes through `legacy/login` again.
   */
  async function sendLegacyUpgrade(up: { token: string; next: Record<string, unknown> }): Promise<boolean> {
    try {
      decodeUpgrade(await post("/upgrade", { upgrade_token: up.token, new: up.next }, 200));
      return true;
    } catch {
      // Deliberately ignored: the login itself succeeded.
      return false;
    }
  }

  /**
   * Runs an OPAQUE registration start (SPEC §11, D-063) with a prepared ticket, which is consumed,
   * and returns the `RegistrationUpload` for the prepared username: the body of
   * `/opaque/register/finish` or `/opaque/password/reset/complete`. `startRequest` posts the
   * blinded `request`: `/opaque/register/start` for a registration, `/opaque/password/reset/start`
   * with the token for a reset (R4 C1, D-066). The password never leaves the worker.
   */
  async function opaqueUpload(prepared: Prepared, startRequest: (request: string) => Promise<unknown>): Promise<string> {
    let unconsumed: number | undefined = prepared.ticket;
    try {
      const { message } = await engine
        .call("opaqueRegisterStart", { ticket: prepared.ticket })
        .catch((e: unknown) => {
          throw fromEngine(e, REGISTER_REMAP);
        });
      const start = decodeOpaqueRegisterStart(await startRequest(message));
      // From here the worker owns the ticket: `opaqueRegisterFinish` frees it whatever happens.
      unconsumed = undefined;
      const { upload } = await engine
        .call("opaqueRegisterFinish", { ticket: prepared.ticket, realm, response: start.response })
        .catch((e: unknown) => {
          throw fromEngine(e, OPAQUE_REMAP);
        });
      return upload;
    } finally {
      // Wipes the password if the flow stopped before the worker took the ticket.
      if (unconsumed !== undefined) await engine.call("discard", { ticket: unconsumed }).catch(() => undefined);
    }
  }

  /** Registers through `/opaque/register/start|finish` (SPEC §11, D-063); consumes the ticket. */
  async function opaqueRegister(prepared: Prepared, email: string): Promise<RegisterResult> {
    const upload = await opaqueUpload(prepared, (request) =>
      post("/opaque/register/start", { username: prepared.username, request }, 200),
    );
    return decodeRegister(await post("/opaque/register/finish", { username: prepared.username, email, upload }, 202));
  }

  /**
   * Changes an OPAQUE account's password (SPEC §9.3, §11, D-064) with a `prepareChange` ticket,
   * which is consumed: `/opaque/password/change/start` (an OPAQUE login for the current password
   * plus a registration for the new one), then `/opaque/password/change`. The worker checks the
   * current password *and the server* before anything is sent back: a wrong password or an
   * impostor server rejects with `invalid_credentials` and the change is never posted.
   */
  async function opaqueChange(ticket: number): Promise<ChangePasswordResult> {
    let unconsumed: number | undefined = ticket;
    try {
      const { request, registrationRequest } = await engine
        .call("opaqueChangeStart", { ticket })
        .catch((e: unknown) => {
          throw fromEngine(e);
        });
      const start = decodeOpaqueChangeStart(
        await post("/opaque/password/change/start", { request, registration_request: registrationRequest }, 200),
      );
      // From here the worker owns the ticket: `opaqueChangeFinish` frees it whatever happens.
      unconsumed = undefined;
      const { finalization, upload } = await engine
        .call("opaqueChangeFinish", {
          ticket,
          realm,
          response: start.response,
          registrationResponse: start.registrationResponse,
        })
        .catch((e: unknown) => {
          throw fromEngine(e, OPAQUE_REMAP);
        });
      return decodeChangePassword(
        await post("/opaque/password/change", { challenge_id: start.challengeId, finalization, upload }, 200),
      );
    } finally {
      if (unconsumed !== undefined) discard(unconsumed);
    }
  }

  /**
   * Logs in through `/opaque/login/start|finish` (SPEC §11, D-063) with a prepared ticket, which
   * is consumed. The worker checks the password *and the server* (mutual authentication): a wrong
   * password, an unknown user and a server that cannot prove itself all reject with
   * `invalid_credentials` before `finish` is sent.
   */
  async function opaqueLogin(ticket: number, username: string): Promise<LoginResult> {
    const { message } = await engine.call("opaqueLoginStart", { ticket }).catch((e: unknown) => {
      throw fromEngine(e);
    });
    const start = decodeOpaqueLoginStart(await post("/opaque/login/start", { username, request: message }, 200));
    const { finalization } = await engine
      .call("opaqueLoginFinish", { ticket, realm, response: start.response })
      .catch((e: unknown) => {
        throw fromEngine(e, OPAQUE_REMAP);
      });
    const result = decodeOpaqueLoginFinish(
      await post("/opaque/login/finish", { challenge_id: start.challengeId, username, finalization }, 200),
    );
    signedIn = username;
    return result;
  }

  /**
   * Fetches the Pwned Passwords range for `prefix` (public: 5 hex digits) with padding. Resolves
   * `undefined` on any failure: the breach check is fail-open (D-084).
   */
  async function fetchRange(prefix: string): Promise<string | undefined> {
    if (rangeUrl === undefined || !/^[0-9A-F]{5}$/.test(prefix)) return undefined;
    try {
      const res = await doFetch(rangeUrl + prefix, {
        method: "GET",
        signal: AbortSignal.timeout(8_000),
        headers: { "Add-Padding": "true" },
        credentials: "omit",
        referrerPolicy: "no-referrer",
        redirect: "error",
        cache: "no-store",
      });
      if (res.status !== 200) return undefined;
      return await res.text();
    } catch {
      return undefined;
    }
  }

  /**
   * Screens a new password (SPEC §12.1–12.2, D-084): its length, and the breach check if on. A
   * password that cannot be normalized rejects with its field error. An engine host that cannot
   * screen (the extension runs only synchronous operations) gets the length counted here, from
   * the NFC form (OpaqueString changes no character count beyond NFC), and no breach check.
   */
  async function screen(password: string, field: "password" | "newPassword"): Promise<Omit<PasswordCheckResult, "ok" | "issues">> {
    let first: PasswordScreen;
    try {
      first = await engine.call("screenPassword", { password, field, request: { prefix: rangeUrl !== undefined } });
    } catch (e) {
      const err = fromEngine(e);
      if (err.field !== undefined || err.code === "worker_error" || typeof password !== "string") throw err;
      return {
        length: [...password.normalize("NFC")].length,
        minLength,
        breach: rangeUrl === undefined ? "not_checked" : "unavailable",
      };
    }
    if (rangeUrl === undefined || first.prefix === undefined) {
      return { length: first.length, minLength, breach: "not_checked" };
    }
    const range = await fetchRange(first.prefix);
    if (range === undefined) return { length: first.length, minLength, breach: "unavailable" };
    try {
      const second = await engine.call("screenPassword", { password, field, request: { range } });
      return { length: first.length, minLength, breach: second.breached === true ? "found" : "not_found" };
    } catch {
      return { length: first.length, minLength, breach: "unavailable" };
    }
  }

  /** The issues of a screen result, in a fixed order. */
  function issuesOf(s: Omit<PasswordCheckResult, "ok" | "issues">): PasswordIssue[] {
    const issues: PasswordIssue[] = [];
    if (minLength !== undefined && s.length < minLength) issues.push("too_short");
    if (s.breach === "found") issues.push("breached");
    return issues;
  }

  /** Screens a new password if the client is configured to, and refuses one that fails. */
  async function enforce(password: string, field: "password" | "newPassword"): Promise<void> {
    if (!screening) return;
    const result = await screen(password, field);
    if (rangeUrl !== undefined) options.passwordCheck?.onBreachCheck?.(result.breach);
    const [issue] = issuesOf(result);
    if (issue === "too_short") throw new UnsaidClientError("password_too_short", { field });
    if (issue === "breached") throw new UnsaidClientError("password_breached", { field });
  }

  /** Discards a ticket the flow did not consume; the worker frees it. */
  function discard(ticket: number): void {
    engine.call("discard", { ticket }).catch(() => undefined);
  }

  return {
    async register(input) {
      if (!isObject(input) || typeof input.email !== "string") {
        throw new UnsaidClientError("invalid_config");
      }
      // The address first (R2 M7): a bad one is a field error before the password moves.
      const email = await engine.call("normalizeEmail", { email: input.email }).catch((e: unknown) => {
        throw fromEngine(e);
      });
      const proving = input.policyProof ?? (policy !== undefined && !registerOpaque);
      if (input.policyProof !== undefined && typeof input.policyProof !== "boolean") {
        throw new UnsaidClientError("invalid_config");
      }
      if (proving && (policy === undefined || registerOpaque)) throw new UnsaidClientError("invalid_config");
      await enforce(input.password, "password");
      const prepared = await prepare(input.username, input.password);
      if (registerOpaque) return opaqueRegister(prepared, email);
      const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      const { publicKey } = await engine
        .call("register", { ticket: prepared.ticket, realm, salt, kdf: kdfJson, hold: proving })
        .catch((e: unknown) => {
          throw fromEngine(e, REGISTER_REMAP);
        });
      const body: Record<string, unknown> = {
        username: prepared.username,
        email,
        salt,
        kdf: kdfWire,
        public_key: publicKey,
      };
      if (proving && policy !== undefined) {
        // `reg_binding` covers exactly the body we post, minus the proof (SPEC §12.3).
        let request: PolicyProveRequest;
        try {
          const binding = await registrationBinding(body);
          request = { ...policy, regBinding: "0x" + binding.toString(16).padStart(64, "0") };
        } catch {
          discard(prepared.ticket);
          throw new UnsaidClientError("internal_error");
        }
        // `policyProve` consumes the ticket whatever happens.
        const { proof } = await engine.call("policyProve", { ticket: prepared.ticket, request }).catch((e: unknown) => {
          throw fromEngine(e);
        });
        body["policy_proof"] = proof;
      }
      return decodeRegister(await post("/register", body, 202));
    },

    async checkPassword(password) {
      if (typeof password !== "string") throw new UnsaidClientError("invalid_config");
      const s = await screen(password, "password");
      const issues = issuesOf(s);
      return { ok: issues.length === 0, issues, ...s };
    },

    async login(input) {
      if (!isObject(input)) {
        throw new UnsaidClientError("invalid_config");
      }
      heldUpgrade = undefined;
      const prepared = await prepare(input.username, input.password);
      const ticket = prepared.ticket;
      // Only a `legacy-bcrypt` account needs the password as typed (SPEC §9.6): held until
      // `login/start` says which kind this is, then dropped.
      let typed: string | undefined = input.password;
      try {
        const start = decodeLoginStart(await post("/login/start", { username: prepared.username }, 200));
        const password = typed;
        typed = undefined;
        // An OPAQUE-only client never proves or sends anything for another mode (D-069).
        if (opaqueOnly && start.mode !== OPAQUE_MODE) throw new UnsaidClientError("unsupported_mode");
        if (start.mode === LEGACY_MODE) {
          // The server's mode answer alone must not decide that the password is sent (R3 I2).
          if (!allowLegacyLogin) throw new UnsaidClientError("unsupported_mode");
          return await legacyLogin(ticket, prepared.username, password);
        }
        // An OPAQUE account (SPEC §3, §11): the `login/start` challenge goes unused (D-063).
        if (start.mode === OPAQUE_MODE) return await opaqueLogin(ticket, prepared.username);
        // `hold`: the worker keeps the password and the key until `login/finish` answers, in case
        // it offers an upgrade (SPEC §9.5). A failed `login` frees them itself. A wrapped record
        // derives its key from bcrypt of the password as typed (SPEC §9.6): only then is it sent.
        const wrapped = start.mode === WRAP_MODE ? { typed: password } : {};
        const proof = await engine
          .call("login", { ticket, challenge: { realm, ...start }, hold: true, ...wrapped })
          .catch((e: unknown) => {
            throw fromEngine(e, LOGIN_REMAP);
          });
        const body = await post(
          "/login/finish",
          {
            challenge_id: start.challengeId,
            username: prepared.username,
            commitment: proof.commitment,
            response: proof.response,
            ...bindingField(proof),
          },
          200,
        );
        const { result, upgrade } = decodeLoginFinish(body);
        signedIn = prepared.username;
        if (result.status === "ok" && upgrade !== undefined) {
          await tryUpgrade(ticket, start.mode, upgrade);
        }
        return result;
      } finally {
        typed = undefined;
        // Wipes the password and key if no upgrade used them (a no-op otherwise).
        await engine.call("discard", { ticket }).catch(() => undefined);
      }
    },

    async changePassword(input) {
      if (!isObject(input) || (input.username !== undefined && typeof input.username !== "string")) {
        throw new UnsaidClientError("invalid_config");
      }
      const username = input.username ?? signedIn;
      if (username === undefined) {
        throw new UnsaidClientError("invalid_config");
      }
      await enforce(input.newPassword, "newPassword");
      const prepared = await engine
        .call("prepareChange", { username, oldPassword: input.oldPassword, newPassword: input.newPassword })
        .catch((e: unknown) => {
          throw fromEngine(e);
        });
      let unconsumed: number | undefined = prepared.ticket;
      try {
        // The account's mode first, as `login/start` gives it at login (D-064): the new
        // credentials depend on it. The challenge's 60 s then cover both derivations below.
        const start = decodeLoginStart(await post("/password/change/start", {}, 200));
        if (opaqueOnly && start.mode !== OPAQUE_MODE) throw new UnsaidClientError("unsupported_mode");
        if (start.mode === OPAQUE_MODE) {
          // An OPAQUE account changes through OPAQUE; this Schnorr challenge goes unused (D-064).
          unconsumed = undefined;
          return await opaqueChange(prepared.ticket);
        }
        // A `legacy-bcrypt` account has no key to prove with, and a wrapped one's key needs the
        // password as typed: both upgrade at their next login instead.
        if (start.mode !== SUPPORTED_MODE) {
          throw new UnsaidClientError("unsupported_mode");
        }
        const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
        const { publicKey } = await engine
          .call("deriveNew", { ticket: prepared.ticket, realm, salt, kdf: kdfJson })
          .catch((e: unknown) => {
            throw fromEngine(e, REGISTER_REMAP);
          });
        // From here the worker owns the ticket: `change` frees it whatever happens.
        unconsumed = undefined;
        const proof = await engine
          .call("change", {
            ticket: prepared.ticket,
            challenge: { realm, ...start },
            next: { salt, kdf: kdfJson, publicKey },
          })
          .catch((e: unknown) => {
            throw fromEngine(e, LOGIN_REMAP);
          });
        const body = await post(
          "/password/change",
          {
            challenge_id: start.challengeId,
            commitment: proof.commitment,
            response: proof.response,
            ...bindingField(proof),
            new: { salt, kdf: kdfWire, public_key: publicKey },
          },
          200,
        );
        return decodeChangePassword(body);
      } finally {
        if (unconsumed !== undefined) {
          discard(unconsumed);
        }
      }
    },

    async requestReset(input) {
      if (!isObject(input) || typeof input.email !== "string") {
        throw new UnsaidClientError("invalid_config");
      }
      const email = await engine.call("normalizeEmail", { email: input.email }).catch((e: unknown) => {
        throw fromEngine(e);
      });
      return decodeRequestReset(await post("/password/reset/request", { email }, 202));
    },

    async completeReset(input) {
      if (!isObject(input) || typeof input.token !== "string" || typeof input.username !== "string") {
        throw new UnsaidClientError("invalid_config");
      }
      await enforce(input.newPassword, "newPassword");
      // The password the caller typed is the *new* one: report it as such.
      const prepared = await engine
        .call("prepare", { username: input.username, password: input.newPassword })
        .catch((e: unknown) => {
          const err = fromEngine(e);
          throw err.field === "password" ? new UnsaidClientError(err.code, { field: "newPassword" }) : err;
        });
      // Use the existing mode discovery exchange, including for links sent before this
      // client was installed. The server independently refuses a downgrade at the swap.
      let resetOpaque = registerOpaque;
      if (!resetOpaque) {
        try {
          const start = decodeLoginStart(await post("/login/start", { username: prepared.username }, 200));
          resetOpaque = start.mode === OPAQUE_MODE;
        } catch (error) {
          discard(prepared.ticket);
          throw error;
        }
      }
      if (resetOpaque) {
        // OPAQUE registration for the link's username, evaluated under the token's account key
        // (`reset/start`, R4 C1, D-066), then the token (SPEC §9.4, §11, D-064).
        const upload = await opaqueUpload(prepared, (request) =>
          post("/opaque/password/reset/start", { token: input.token, request }, 200),
        );
        return decodeCompleteReset(await post("/opaque/password/reset/complete", { token: input.token, upload }, 200));
      }
      const salt = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
      // `register` consumes the ticket whatever happens.
      const { publicKey } = await engine
        .call("register", { ticket: prepared.ticket, realm, salt, kdf: kdfJson })
        .catch((e: unknown) => {
          throw fromEngine(e, REGISTER_REMAP);
        });
      const body = await post(
        "/password/reset/complete",
        { token: input.token, new: { salt, kdf: kdfWire, public_key: publicKey } },
        200,
      );
      return decodeCompleteReset(body);
    },

    async finishUpgrade() {
      const held = heldUpgrade;
      heldUpgrade = undefined;
      return held === undefined ? false : sendLegacyUpgrade(held);
    },

    close() {
      heldUpgrade = undefined;
      engine.close();
    },
  };
}
