// Logging rules (SPEC §10.6, D-029). An event has a fixed set of fields, none of which can carry
// a password, a proof, a token or `server_secret`: the type admits nothing else, and the router
// builds every event from data-free values only.
//
// - `user_ref`: HMAC-SHA256(server_secret, "unsaid/log-user/" || username_norm), on every
//   pre-auth event, whether or not the user exists (of the normalized email for
//   `reset_request`). Computed in WASM, so the secret never lives in JS.
// - `user_id`: only after successful authentication: a successful `login/finish`,
//   `opaque/login/finish` or `legacy/login`, and every event of a session-authenticated endpoint
//   (`password/change/start`, `password/change`, `upgrade`, `opaque/password/change/start`,
//   `opaque/password/change`) once the session checked out.
// - `ip`: coarse, /24 for IPv4 and /48 for IPv6.

import { isIPv4, isIPv6 } from "node:net";

/**
 * The endpoint an event belongs to; `mail` is the mail queue (D-050), `policy_verifier` the
 * policy-proof verifier's startup (R7 M4).
 */
export type UnsaidLogEventType =
  | "register"
  | "verify"
  | "login_start"
  | "login_finish"
  | "password_change_start"
  | "password_change"
  | "reset_request"
  | "reset_complete"
  | "upgrade"
  | "legacy_login"
  | "opaque_register_start"
  | "opaque_register_finish"
  | "opaque_login_start"
  | "opaque_login_finish"
  | "opaque_password_change_start"
  | "opaque_password_change"
  | "opaque_reset_start"
  | "opaque_reset_complete"
  | "mail"
  | "policy_verifier";

/** How a request ended (the response code, or `ok` / `check_email` / `second_factor_required`). */
export type UnsaidLogResult =
  | "ok"
  | "check_email"
  | "second_factor_required"
  | "invalid_request"
  | "invalid_credentials"
  | "forbidden_origin"
  | "conflict"
  | "rate_limited"
  | "internal_error";

/** One log event (SPEC §10.6). */
export interface UnsaidLogEvent {
  event: UnsaidLogEventType;
  result: UnsaidLogResult;
  /** RFC 3339 UTC, second precision. */
  at: string;
  /** Coarse client address: `a.b.c.0/24` or `xxxx:xxxx:xxxx::/48`; `unknown` if absent. */
  ip: string;
  /** Pre-auth user reference (base64url HMAC), when the request carried a valid username. */
  user_ref?: string;
  /** The authenticated user: a successful login, or a request with a live session. */
  user_id?: string;
  /** Data-free internal reason (an `UnsaidError` reason or a fixed string). Never echoed. */
  reason?: string;
}

/** The default sink: one JSON line per event on stdout. */
export function defaultLog(event: UnsaidLogEvent): void {
  process.stdout.write(`${JSON.stringify(event)}\n`);
}

/** Eight 16-bit groups of an IPv6 address, or `null`. */
function ipv6Groups(addr: string): number[] | null {
  if (!isIPv6(addr)) return null;
  let s = addr;
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  // An embedded IPv4 tail becomes two groups.
  const tail = s.lastIndexOf(":");
  const last = s.slice(tail + 1);
  if (isIPv4(last)) {
    const o = last.split(".").map(Number);
    const hi = (((o[0] ?? 0) << 8) | (o[1] ?? 0)).toString(16);
    const lo = (((o[2] ?? 0) << 8) | (o[3] ?? 0)).toString(16);
    s = `${s.slice(0, tail + 1)}${hi}:${lo}`;
  }
  const [head = "", rest] = s.split("::");
  const parse = (part: string): number[] =>
    part === "" ? [] : part.split(":").map((g) => Number.parseInt(g, 16));
  const a = parse(head);
  const b = rest === undefined ? [] : parse(rest);
  const fill = rest === undefined ? 0 : 8 - a.length - b.length;
  const groups = [...a, ...Array<number>(Math.max(0, fill)).fill(0), ...b];
  return groups.length === 8 ? groups : null;
}

/** The IPv4 address of `addr` (plain or IPv4-mapped IPv6), or `null`. */
function asIPv4(addr: string): string | null {
  if (isIPv4(addr)) return addr;
  const g = ipv6Groups(addr);
  if (g === null) return null;
  const mapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  if (!mapped) return null;
  const hi = g[6] ?? 0;
  const lo = g[7] ?? 0;
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

function v6Prefix(g: number[], n: number): string {
  return `${g.slice(0, n).map((x) => x.toString(16)).join(":")}::`;
}

/** The coarse address for logs: /24 (IPv4) or /48 (IPv6), SPEC §10.6. */
export function coarseIp(addr: string | undefined): string {
  if (addr === undefined) return "unknown";
  const v4 = asIPv4(addr);
  if (v4 !== null) return `${v4.split(".").slice(0, 3).join(".")}.0/24`;
  const g = ipv6Groups(addr);
  return g === null ? "unknown" : `${v6Prefix(g, 3)}/48`;
}

/** The per-IP rate-limit key: the full IPv4 address, or the IPv6 /64 (D-041). */
export function ipRateKey(addr: string | undefined): string {
  if (addr === undefined) return "unknown";
  const v4 = asIPv4(addr);
  if (v4 !== null) return v4;
  const g = ipv6Groups(addr);
  return g === null ? "unknown" : `${v6Prefix(g, 4)}/64`;
}
