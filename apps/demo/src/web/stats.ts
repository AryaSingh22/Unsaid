/** Summary statistics for `/bench`. */

import type { BenchSample } from "./bench-core";

/** Median, min and max of one measured phase, in ms. */
export interface Summary {
  readonly median: number;
  readonly min: number;
  readonly max: number;
}

/** The summary of each phase. */
export interface BenchSummary {
  readonly kdf: Summary;
  readonly proof: Summary;
  readonly total: Summary;
}

function summarize(values: readonly number[]): Summary {
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const mid = Math.floor(n / 2);
  const median = n % 2 === 1 ? (sorted[mid] ?? 0) : ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
  return { median, min: sorted[0] ?? 0, max: sorted[n - 1] ?? 0 };
}

/** Summarizes samples (at least one). */
export function summarizeSamples(samples: readonly BenchSample[]): BenchSummary {
  return {
    kdf: summarize(samples.map((s) => s.kdfMs)),
    proof: summarize(samples.map((s) => s.proofMs)),
    total: summarize(samples.map((s) => s.kdfMs + s.proofMs)),
  };
}

/** Milliseconds, rounded for display. */
export function ms(n: number): string {
  return n >= 100 ? `${Math.round(n)} ms` : `${n.toFixed(1)} ms`;
}
