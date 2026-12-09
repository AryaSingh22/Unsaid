/**
 * One page session's engine inside the extension (D-078): one per port, so one page or frame can
 * never use another's tickets. The engine was built with the binding of the port's origin; this
 * class adds what the extension enforces on its own, whatever the page asks:
 *
 * - **Strict requests.** Anything that is not exactly an engine request is refused.
 * - **OPAQUE pins (R4 M4, D-069).** Once an account has logged in (or changed its password) with
 *   OPAQUE on an origin, which needs a server that holds the account's OPAQUE record (mutual
 *   authentication), the extension refuses to make a Schnorr proof for that account on that
 *   origin. A rewritten `login/start` or `password/change/start` answer that says `schnorr-v1`
 *   then gets `unsupported_mode` and no proof, even from a page client without `opaqueOnly`.
 * - **A ticket cap**, so a page cannot fill the service worker's memory with held passwords.
 */

import { answerRequest, type Engine, type EngineResponse } from "@unsaid/client/host";

import { parseRequest, requestId } from "./requests";

/** Most tickets one session may hold at once (a flow needs one; upgrade/change hold two steps). */
export const MAX_TICKETS = 8;

/** Where OPAQUE pins are kept: per origin and normalized username. */
export interface PinStore {
  /** Whether `username` on `origin` is pinned to OPAQUE. */
  has(origin: string, username: string): Promise<boolean>;
  /** Pins `username` on `origin` to OPAQUE. */
  add(origin: string, username: string): Promise<void>;
}

/** Operations that make a Schnorr proof (SPEC §8.2). */
const SCHNORR_PROOF_OPS: ReadonlySet<string> = new Set(["login", "change", "upgrade"]);

/** Operations that create a ticket. */
const TICKET_OPS: ReadonlySet<string> = new Set(["prepare", "prepareChange"]);

/** OPAQUE operations whose success proves the server holds the account's OPAQUE record. */
const OPAQUE_AUTH_OPS: ReadonlySet<string> = new Set(["opaqueLoginFinish", "opaqueChangeFinish"]);

function refuse(id: number, code: string): EngineResponse {
  return { id, ok: false, error: { code } };
}

function isPrepared(v: unknown): v is { ticket: number; username: string } {
  return (
    typeof v === "object" &&
    v !== null &&
    typeof (v as { ticket?: unknown }).ticket === "number" &&
    typeof (v as { username?: unknown }).username === "string"
  );
}

/** A page session's engine with the extension's own rules on top. */
export class EngineSession {
  readonly #engine: Engine;
  readonly #origin: string;
  readonly #pins: PinStore;
  /** Each live ticket's normalized username (public), for the pin checks. */
  readonly #usernames = new Map<number, string>();

  /** `engine` must have been built with `origin`'s binding. */
  constructor(engine: Engine, origin: string, pins: PinStore) {
    this.#engine = engine;
    this.#origin = origin;
    this.#pins = pins;
  }

  /**
   * Answers one message from the page, or returns `null` for a message without a usable `id`
   * (nothing to answer). Never throws.
   */
  async handle(raw: unknown): Promise<EngineResponse | null> {
    const req = parseRequest(raw);
    if (req === null) {
      const id = requestId(raw);
      return id === null ? null : refuse(id, "internal_error");
    }
    if (TICKET_OPS.has(req.op) && this.#engine.held >= MAX_TICKETS) {
      return refuse(req.id, "internal_error");
    }
    const ticket = "ticket" in req.args ? req.args.ticket : undefined;
    const username = ticket === undefined ? undefined : this.#usernames.get(ticket);
    if (ticket !== undefined && username !== undefined && SCHNORR_PROOF_OPS.has(req.op)) {
      let pinned: boolean;
      try {
        pinned = await this.#pins.has(this.#origin, username);
      } catch {
        // Storage failed: refuse rather than risk the downgrade.
        pinned = true;
      }
      if (pinned) {
        this.#engine.discard(ticket);
        this.#usernames.delete(ticket);
        return refuse(req.id, "unsupported_mode");
      }
    }
    const res = answerRequest(this.#engine, req);
    if (res.ok && TICKET_OPS.has(req.op) && isPrepared(res.value)) {
      this.#usernames.set(res.value.ticket, res.value.username);
    }
    if (res.ok && username !== undefined && OPAQUE_AUTH_OPS.has(req.op)) {
      try {
        await this.#pins.add(this.#origin, username);
      } catch {
        // The login itself succeeded; the pin is defence in depth and is tried again next time.
      }
    }
    // Forget the usernames of tickets the engine no longer holds (consumed, or freed on failure).
    for (const t of this.#usernames.keys()) if (!this.#engine.holds(t)) this.#usernames.delete(t);
    return res;
  }

  /** Frees every password, key and protocol state the session still holds. */
  close(): void {
    this.#engine.discardAll();
    this.#usernames.clear();
  }
}

/** A {@link PinStore} over `chrome.storage.local`. */
export function chromePinStore(): PinStore {
  const key = (origin: string, username: string): string => `opaque-pin:${JSON.stringify([origin, username])}`;
  return {
    async has(origin, username) {
      const k = key(origin, username);
      const items = await chrome.storage.local.get(k);
      return items[k] === true;
    },
    async add(origin, username) {
      await chrome.storage.local.set({ [key(origin, username)]: true });
    },
  };
}
