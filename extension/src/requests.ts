/**
 * Strict decoding of the engine requests a page sends (CLAUDE.md rule 5). A page is untrusted
 * input to the extension: every request must name a known operation and carry exactly that
 * operation's arguments, with the right types. Anything else is refused before the engine sees it.
 */

import type { EngineOp, EngineRequest } from "@unsaid/client/host";

/** Longest string accepted in any argument (OPAQUE messages are well under 1 KiB). */
export const MAX_STRING = 65_536;

export type { EngineRequest };

type Kind = "string" | "string?" | "boolean?" | "ticket" | "challenge" | "upgradeChallenge" | "next";

const T = "ticket";
const S = "string";

/**
 * Operations a page may ask the extension for. `policyProve` (the password-policy proof, D-083)
 * is not one: the extension's engine has no prover, so it is refused here like an unknown op,
 * and `register` takes no `hold` (only a policy proof needs a held registration). Nor is
 * `screenPassword` (D-084): it is asynchronous and fetches nothing here anyway; refused, the
 * client counts the length itself and reports the breach check unavailable.
 */
type ExtensionOp = Exclude<EngineOp, "policyProve" | "screenPassword">;

/** Each operation's argument names and kinds. */
const OPS: Readonly<Record<ExtensionOp, Readonly<Record<string, Kind>>>> = {
  prepare: { username: S, password: S },
  normalizeEmail: { email: S },
  register: { ticket: T, realm: S, salt: S, kdf: S },
  login: { ticket: T, challenge: "challenge", hold: "boolean?", typed: "string?" },
  upgrade: { ticket: T, salt: S, kdf: S, challenge: "upgradeChallenge" },
  prepareChange: { username: S, oldPassword: S, newPassword: S },
  deriveNew: { ticket: T, realm: S, salt: S, kdf: S },
  change: { ticket: T, challenge: "challenge", next: "next" },
  opaqueRegisterStart: { ticket: T },
  opaqueRegisterFinish: { ticket: T, realm: S, response: S },
  opaqueLoginStart: { ticket: T },
  opaqueLoginFinish: { ticket: T, realm: S, response: S },
  opaqueChangeStart: { ticket: T },
  opaqueChangeFinish: { ticket: T, realm: S, response: S, registrationResponse: S },
  discard: { ticket: T },
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function isString(v: unknown): v is string {
  return typeof v === "string" && v.length <= MAX_STRING;
}

function isTicket(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0;
}

/** `v` has exactly the keys of `required` plus any of `optional`, each passing its check. */
function shaped(v: unknown, fields: Readonly<Record<string, (x: unknown) => boolean>>, optional: readonly string[] = []): boolean {
  if (!isRecord(v)) return false;
  for (const k of Object.keys(v)) if (!Object.hasOwn(fields, k)) return false;
  for (const [k, check] of Object.entries(fields)) {
    if (!Object.hasOwn(v, k)) {
      if (!optional.includes(k)) return false;
      continue;
    }
    if (!check(v[k])) return false;
  }
  return true;
}

function isBcrypt(v: unknown): boolean {
  return shaped(v, {
    cost: (x) => typeof x === "number" && Number.isSafeInteger(x),
    salt: isString,
  });
}

function isChallenge(v: unknown): boolean {
  return shaped(
    v,
    { realm: isString, salt: isString, kdf: isString, mode: isString, challengeId: isString, nonce: isString, bcrypt: isBcrypt },
    ["bcrypt"],
  );
}

function isUpgradeChallenge(v: unknown): boolean {
  return shaped(v, { realm: isString, mode: isString, challengeId: isString, nonce: isString });
}

function isNext(v: unknown): boolean {
  return shaped(v, { salt: isString, kdf: isString, publicKey: isString });
}

const CHECKS: Readonly<Record<Kind, (x: unknown) => boolean>> = {
  string: isString,
  "string?": isString,
  "boolean?": (x) => typeof x === "boolean",
  ticket: isTicket,
  challenge: isChallenge,
  upgradeChallenge: isUpgradeChallenge,
  next: isNext,
};

/** The request's `id`, if it has a usable one (so a refusal can be answered). */
export function requestId(raw: unknown): number | null {
  if (!isRecord(raw)) return null;
  const id = raw["id"];
  return typeof id === "number" && Number.isSafeInteger(id) && id >= 0 ? id : null;
}

/** Decodes `raw` as an engine request, or `null` if it is not exactly one. */
export function parseRequest(raw: unknown): EngineRequest | null {
  if (!isRecord(raw)) return null;
  if (Object.keys(raw).length !== 3 || requestId(raw) === null) return null;
  const op = raw["op"];
  if (typeof op !== "string" || !Object.hasOwn(OPS, op)) return null;
  const spec = OPS[op as ExtensionOp];
  const fields: Record<string, (x: unknown) => boolean> = {};
  const optional: string[] = [];
  for (const [name, kind] of Object.entries(spec)) {
    fields[name] = CHECKS[kind];
    if (kind.endsWith("?")) optional.push(name);
  }
  if (!shaped(raw["args"], fields, optional)) return null;
  return raw as unknown as EngineRequest;
}
