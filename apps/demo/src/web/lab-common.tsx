/**
 * What the attack lab's panels share (S22, S23): the Unsaid clients, the legacy site's request,
 * the throwaway address of lab accounts, and the status line.
 */

import type { ReactNode } from "react";
import { createUnsaidClient, isUnsaidClientError, type UnsaidClient } from "@unsaid/client";
import { unsaidWasm } from "virtual:unsaid-wasm-pin";

import { DEMO_REALM, LEGACY_BASE, UNSAID_LAB_BASE } from "../shared/config";

/*
 * The lab's clients deliberately have no `passwordCheck` (R5 M9, D-084): the register page refuses
 * passwords under 15 characters (SPEC §12.1), but the breach panel needs weak victims on the
 * Unsaid side too, to show what a dump does to them. The check runs in the browser, so any client
 * can skip it. The ZK policy proof (`policy.requireProof`, SPEC §12.3) does not change that: a
 * modified client can prove a different, compliant password than the one behind `X` (SPEC §12.4).
 * The proof catches honest-client bugs and makes the policy auditable, not tamper-proof.
 * The register page's router (`/unsaid`) requires the proof (S33c), so the lab's clients talk to
 * `UNSAID_LAB_BASE`, the same deployment without it: the client that skips the proof.
 */

/** The lab's Unsaid client: registers Schnorr accounts, logs in any kind. */
export const unsaid = createUnsaidClient({ realm: DEMO_REALM, baseUrl: UNSAID_LAB_BASE, wasm: unsaidWasm });

/** Registers OPAQUE accounts (SPEC §11, Mode 3). */
export const unsaidOpaque = createUnsaidClient({
  realm: DEMO_REALM,
  baseUrl: UNSAID_LAB_BASE,
  mode: "opaque-v1",
  wasm: unsaidWasm,
});

/** The kinds of Unsaid account the lab registers. */
export type LabMode = "schnorr-v1" | "opaque-v1";

/** The client that registers accounts of `mode`. */
export function clientFor(mode: LabMode): UnsaidClient {
  return mode === "opaque-v1" ? unsaidOpaque : unsaid;
}

export type Status = { kind: "idle" } | { kind: "busy"; text: string } | { kind: "ok"; text: string } | { kind: "error"; text: string };

export function StatusLine({ status }: { status: Status }): ReactNode {
  if (status.kind === "idle") return null;
  return (
    <p role="status" data-testid="status" className={status.kind === "busy" ? "note" : status.kind}>
      {status.text}
    </p>
  );
}

/**
 * A lab step that failed, with the user-facing message saying which step and, where known, why
 * (R5 M4). The message is fixed text: never input values or secrets.
 */
export class LabStepError extends Error {}

/** A user-facing message for a failed Unsaid call or lab step. Never includes input values. */
export function describeUnsaid(e: unknown): string {
  if (e instanceof LabStepError) return e.message;
  if (!isUnsaidClientError(e)) return "Something went wrong.";
  switch (e.code) {
    case "invalid_credentials":
      return "Wrong username or password.";
    case "rate_limited":
      return "Too many attempts. Try again later.";
    case "network_error":
      return "Could not reach the server.";
    default:
      return `Failed: ${e.code}`;
  }
}

/** The legacy site's two actions. */
export type Action = "register" | "login";

/** POSTs `{username, password}` to the legacy site, as a typical login form does. */
export async function legacyPost(action: Action, username: string, password: string): Promise<number> {
  const res = await fetch(`${LEGACY_BASE}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  return res.status;
}

/** `n` random bytes as lowercase hex. */
export function randomHex(n: number): string {
  return crypto.getRandomValues(new Uint8Array(n)).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");
}

/**
 * A throwaway address for a lab registration: the lab asks only for a name and a password. Its
 * form (`LAB_EMAIL_PATTERN`) is what lets the breach dump pick out lab accounts (D-071).
 */
export function labEmail(): string {
  return `lab-${randomHex(6)}@example.com`;
}
