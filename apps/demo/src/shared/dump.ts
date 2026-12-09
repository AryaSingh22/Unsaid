/**
 * The body of the attack lab's "dump DB" (`POST /lab/breach/dump`, S23, D-071), shared by the
 * server that makes it and the page and Web Worker that attack it.
 */

/** A dumped legacy account: the bcrypt hash (salt and cost are inside it). */
export interface DumpedLegacy {
  username: string;
  hash: string;
}

/** A dumped Mode 1 record: everything the server needs to verify a login. */
export interface DumpedSchnorr {
  username: string;
  mode: "schnorr-v1";
  salt: string;
  kdf: Record<string, unknown>;
  public_key: string;
}

/** A dumped Mode 3 record: opaque-ke's `ServerRegistration`, base64url. */
export interface DumpedOpaque {
  username: string;
  mode: "opaque-v1";
  opaque_record: string;
}

/** The body of a dump. */
export interface Dump {
  legacy: DumpedLegacy[];
  unsaid: (DumpedSchnorr | DumpedOpaque)[];
}

const str = (v: unknown): v is string => typeof v === "string";

/** One dumped record of either system, or `null` if `v` is not one. */
function dumpedUnsaid(v: unknown): DumpedSchnorr | DumpedOpaque | null {
  if (typeof v !== "object" || v === null) return null;
  const r = v as Record<string, unknown>;
  if (!str(r["username"])) return null;
  const kdf = r["kdf"];
  if (r["mode"] === "schnorr-v1" && str(r["salt"]) && str(r["public_key"]) && typeof kdf === "object" && kdf !== null && !Array.isArray(kdf)) {
    return { username: r["username"], mode: "schnorr-v1", salt: r["salt"], kdf: kdf as Record<string, unknown>, public_key: r["public_key"] };
  }
  if (r["mode"] === "opaque-v1" && str(r["opaque_record"])) {
    return { username: r["username"], mode: "opaque-v1", opaque_record: r["opaque_record"] };
  }
  return null;
}

/**
 * Checks and copies a dump (a stored row, a response body, a worker message), keeping only the
 * known fields of well-formed entries.
 */
export function parseDump(v: unknown): Dump {
  const o = typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
  const legacy = Array.isArray(o["legacy"]) ? (o["legacy"] as unknown[]) : [];
  const unsaid = Array.isArray(o["unsaid"]) ? (o["unsaid"] as unknown[]) : [];
  return {
    legacy: legacy.flatMap((e) => {
      if (typeof e !== "object" || e === null) return [];
      const r = e as Record<string, unknown>;
      return str(r["username"]) && str(r["hash"]) ? [{ username: r["username"], hash: r["hash"] }] : [];
    }),
    unsaid: unsaid.flatMap((e) => {
      const d = dumpedUnsaid(e);
      return d === null ? [] : [d];
    }),
  };
}
