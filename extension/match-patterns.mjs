// The content-script match list of the extension build (SPEC §13.3, D-078; R6 M3, D-080).
// Used by build.mjs; plain JavaScript so the build runs on Node without a compile step.

/** The demo's own origins: `localhost` and `127.0.0.1`, any port (the lab's phishing frame lives on 127.0.0.1). */
export const DEFAULT_MATCHES = Object.freeze(["http://localhost/*", "http://127.0.0.1/*"]);

/** Hosts for which a plain `http://` pattern is accepted: a binding to any other `http://` origin means nothing. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1"]);

/**
 * Parses `UNSAID_EXTENSION_MATCHES` (comma-separated Chrome match patterns). Each must be an
 * `https://<host>/*` pattern, or `http://` for `localhost` / `127.0.0.1` only: over plain HTTP a
 * network attacker rewrites the page, so an origin binding to it protects nothing.
 * Throws on any other pattern or an empty list.
 * @param {string | undefined} value the environment variable, or undefined for the default list
 * @returns {{ matches: string[], usedDefault: boolean }}
 */
export function parseMatches(value) {
  const usedDefault = value === undefined;
  const matches = (value ?? DEFAULT_MATCHES.join(","))
    .split(",")
    .map((m) => m.trim())
    .filter((m) => m.length > 0);
  if (matches.length === 0) throw new Error("UNSAID_EXTENSION_MATCHES names no origin");
  for (const m of matches) {
    const parts = /^(https?):\/\/([^/*:]+)(:\d+)?\/\*$/.exec(m);
    if (parts === null) {
      throw new Error(`UNSAID_EXTENSION_MATCHES: ${m} is not an http(s) host pattern like https://example.com/*`);
    }
    if (parts[1] === "http" && !LOOPBACK_HOSTS.has(parts[2].toLowerCase())) {
      throw new Error(`UNSAID_EXTENSION_MATCHES: ${m} uses http:// for a non-loopback host; use https://`);
    }
  }
  return { matches, usedDefault };
}
