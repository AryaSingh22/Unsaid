/** The demo's own origins: `localhost` and `127.0.0.1`, any port. */
export declare const DEFAULT_MATCHES: readonly string[];
/** Parses `UNSAID_EXTENSION_MATCHES`; throws on a non-https pattern (except loopback) or an empty list. */
export declare function parseMatches(value: string | undefined): { matches: string[]; usedDefault: boolean };
