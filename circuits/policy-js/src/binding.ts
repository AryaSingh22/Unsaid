/**
 * `reg_binding` (SPEC §12.3): `Field(SHA-256(JCS(registration payload without the proof))[0..31])`.
 *
 * JCS is the JSON Canonicalization Scheme, RFC 8785. The client computes it over the body it is
 * about to post, the server over the body it received (strictly decoded first), so a proof made
 * for one registration does not verify for another. Browser- and Node-safe (WebCrypto).
 */

/** The field of a registration body that carries the proof; it is left out of the binding. */
export const PROOF_FIELD = 'policy_proof';

/** Thrown for a value JCS cannot represent (never carries the value). */
export class CanonicalJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CanonicalJsonError';
  }
}

function isPlainObject(v: object): v is Record<string, unknown> {
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

/**
 * RFC 8785 serialization of a JSON value: object members sorted by their names' UTF-16 code
 * units, no whitespace, strings and numbers as ECMAScript `JSON.stringify` writes them (which is
 * what RFC 8785 specifies). Throws for anything that is not JSON (non-finite numbers,
 * `undefined`, functions, class instances).
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalJsonError('number is not finite');
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
      if (!isPlainObject(value)) throw new CanonicalJsonError('not a plain JSON object');
      // Default `sort` compares UTF-16 code units, as RFC 8785 §3.2.3 requires.
      const keys = Object.keys(value).sort();
      return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
    }
    default:
      throw new CanonicalJsonError('value is not JSON');
  }
}

/** The field element of the first 31 bytes of a SHA-256 digest, big-endian (below 2^248 < p). */
export function bindingFromDigest(digest: Uint8Array): bigint {
  if (digest.length !== 32) throw new CanonicalJsonError('digest must be 32 bytes');
  let v = 0n;
  for (let i = 0; i < 31; i++) v = (v << 8n) | BigInt(digest[i] ?? 0);
  return v;
}

/**
 * `reg_binding` of a registration body: the body without `policy_proof`, JCS, SHA-256, first
 * 31 bytes. Zero only with probability 2^-248; the circuit and the verifier refuse zero.
 */
export async function registrationBinding(payload: Readonly<Record<string, unknown>>): Promise<bigint> {
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) if (k !== PROOF_FIELD) rest[k] = v;
  const bytes = new TextEncoder().encode(canonicalJson(rest));
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  return bindingFromDigest(digest);
}
