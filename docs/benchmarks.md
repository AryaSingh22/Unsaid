# Benchmarks

Cost of one login per mode, client and server, against the SPEC §17 targets. Every client
number uses `kdf_v1` (Argon2id, m = 19 456 KiB, t = 2, p = 1). Mode 1 uses it as the KDF, and
Mode 3 uses the same parameters as OPAQUE's key-stretching function (SPEC §11).

| SPEC §17 target | Result |
|---|---|
| Client KDF + proof, desktop browser ≤ 400 ms | **37 ms** median (Mode 1, Web Worker, S21) ✅; Mode 3 35 ms; bcrypt wrap 99 / 299 ms at cost 10 / 12 |
| Client KDF + proof, mid-range Android ≤ 1.5 s | **pending a real device.** Emulated 4–6× slower CPU: 185–291 ms for Mode 1 and Mode 3, but **1.4–2.3 s for bcrypt wrap at cost 12** |
| Server Schnorr verification ≤ 1 ms | **0.33 ms** for all of `login/finish`'s WASM work as `@unsaid/server` runs it; 29 µs for the native `verify` ✅ |
| OPAQUE login server cost: measured and published | **1.33 ms** per login in WASM (start 1.25 ms + finish 0.07 ms); 248 µs native. Published below (S21) ✅ |
| WASM bundle (gzipped, no circuits) ≤ 300 KB | 268.3 kB (Vite build, default gzip); 262 748 B at gzip -9 (`pnpm --filter @unsaid/client size`, S11) ✅ (S11, before OPAQUE). With OPAQUE (S20a) the gzipped `.wasm` is about 292 KB (D-063, root `Cargo.toml`) |

## Browser policy proof

The [policy circuit measurements](../circuits/policy/README.md) from 10 December 2026
used Chromium on a Ryzen 5 5600H and `pnpm --filter @unsaid/policy-circuit e2e`.
For a single prover thread the first proof took 2.3–2.8 seconds and a warm proof took
1.43–1.49 seconds. The four-thread isolated test took 1.8–1.9 seconds cold and
0.91–1.00 seconds warm. The demo uses one thread.

The first proof loads the prover, compiles WASM and fetches the 6.4 MB blocklist tree,
1.05 MB CRS and 54 KB circuit from a local server. A warm measurement reuses a worker.
These are circuit measurements. The demo starts a new worker for each submission to
support cancellation. Actual registration also includes network time, key derivation
and server verification. Ordinary login loads no policy prover. Real phone measurements
are still pending.

## Mode 1 vs Mode 3 vs bcrypt (S21)

Recorded 2026-12-09 on the S12 machine (Windows 11, AMD Ryzen 5 5600H, 7.4 GiB RAM, on mains
power). Medians. The browser is Playwright's headless Chromium 159.0.8154.6, in a Web Worker, 15
runs. Node is 22.15. The native numbers are Criterion means, built with `[profile.bench]` at
`opt-level = 3` (D-065).

| Login | Client, browser | Client, native | Server, WASM in Node (shipped) | Server, native |
|---|---|---|---|---|
| **Mode 1** (Schnorr, `schnorr-v1`) | 36.7 ms | 25.0 ms | 0.33 ms | 29 µs |
| **Mode 3** (OPAQUE, `opaque-v1`) | 34.7 ms | 23.0 ms | 1.33 ms (1.25 + 0.074) | 248 µs (246 + 1.6) |
| **bcrypt wrap**, cost 10 (`schnorr-bcrypt-wrap-v1`) | 99.0 ms | 85.1 ms | as Mode 1 | as Mode 1 |
| **bcrypt wrap**, cost 12 | 299.4 ms | 245.6 ms | as Mode 1 | as Mode 1 |
| **Classic bcrypt**, cost 10 (the server hashes the password it was sent) | none | none | 71.8 ms | 53.2 ms |
| **Classic bcrypt**, cost 12 | none | none | 285.7 ms | 213.2 ms |

What each cell times:

- **Client, browser** (`/bench`, `apps/demo/src/web/bench-core.ts`): the WASM calls the
  client's engine makes. Mode 1 is `normalizePassword` + `deriveKeypair` + `prove`. Mode 3 is
  `normalizePassword` + `opaqueLoginStart` + `opaqueLoginFinish` (the Argon2id KSF, the envelope
  and the check of the server's MAC); the server's answer in between comes from an in-page
  `ServerContext` and is not timed. bcrypt wrap is `deriveWrappedKeypair` (bcrypt, then
  Argon2id) + `prove`.
- **Client, native** (`cargo bench`): the same steps in Rust: `mode1/client_login`,
  `mode3/client_login`, `wrap/client_login/cost-N` (`crates/unsaid-core/benches/modes.rs`,
  `crates/unsaid-opaque/benches/opaque.rs`).
- **Server, WASM in Node** (`pnpm --filter @unsaid/client bench:server`,
  `packages/client/scripts/server-bench.mjs`): the nodejs build of `unsaid-wasm` that
  `@unsaid/server` runs, called in the router's order, 2 000 runs each. Mode 1 is all of
  `login/finish`'s WASM work: decode the body, rebuild and check the challenge, verify the proof
  against the record. Mode 3 is `opaque/login/start` (decode + OPAQUE start) plus
  `opaque/login/finish` (decode + verify the client MAC from the stored state). Classic bcrypt is
  the `legacy/login` dummy hash at that cost, which costs the same as a real check (SPEC §9.6).
  Database, HTTP and the rate limiter are not included.
- **Server, native**: `mode1/server_verify`; `mode3/server_login_start/known` +
  `mode3/server_login_finish`; `bcrypt/server_verify/cost-N`.

Unknown users cost the same, which matters for SPEC §10.2. Mode 1 `login/finish` with no record
takes 0.347 ms in WASM against 0.332 ms with one. Mode 3 `opaque/login/start` with opaque-ke's
dummy takes 1.205 ms against 1.253 ms (natively 236 µs against 246 µs).

What the table shows:

- **On the client, Mode 3 costs the same as Mode 1.** Both are dominated by the same `kdf_v1`
  Argon2id. OPAQUE's blinding, envelope and key exchange add under 1 ms.
- **On the server, OPAQUE costs about 4× a Schnorr login** (1.33 ms against 0.33 ms in WASM).
  Almost all of it is `opaque/login/start`: the OPRF evaluation and the server's half of the
  key exchange. It is still about 200× cheaper than one bcrypt check at cost 12. With both ZK
  modes the server never runs a password hash, so a flood of login attempts cannot make it pay
  bcrypt's 50–300 ms per request.
- **bcrypt wrap moves bcrypt to the client.** It adds the imported hash's bcrypt cost to the
  login: about 60 ms at cost 10 and 260 ms at cost 12 in the browser. On a slower CPU this is the
  number to watch (see the next section).
- **Native and WASM differ.** The shipped server runs WASM. Its Mode 1 cell (which also decodes
  the body and the challenge) is about 11× native `verify`, and Mode 3 about 5× native OPAQUE;
  both are still within target. Natively, the
  workspace's size-optimized release profile (`opt-level = "z"`, D-063) made `verify` take
  2.56 ms instead of 29 µs, hence `[profile.bench]` (D-065). A Rust user's own release build
  does not inherit our profile.

Reproduce:

```bash
cargo bench -p unsaid-core --bench modes
cargo bench -p unsaid-opaque --bench opaque
pnpm --filter @unsaid/client bench:server          # needs the nodejs build (wasm-pack, CLAUDE.md)
UNSAID_BENCH=1 pnpm --filter demo exec playwright test e2e/bench.spec.ts -g record
```

### Browser, all modes and threads (S21)

| Mode | Thread | Hash step median | Other step median | Total median (min–max) |
|---|---|---|---|---|
| schnorr-v1 | worker | 36.5 ms | 0.20 ms | 36.7 ms (29.7–40.0 ms) |
| schnorr-v1 | main | 32.9 ms | 0.20 ms | 33.1 ms (30.2–42.6 ms) |
| opaque-v1 | worker | 34.3 ms | 0.50 ms | 34.7 ms (31.7–35.7 ms) |
| opaque-v1 | main | 31.6 ms | 0.50 ms | 32.0 ms (29.4–38.9 ms) |
| bcrypt-wrap-10 | worker | 98.9 ms | 0.20 ms | 99.0 ms (97.3–114.1 ms) |
| bcrypt-wrap-10 | main | 98.2 ms | 0.10 ms | 98.4 ms (96.9–106.5 ms) |
| bcrypt-wrap-12 | worker | 299.1 ms | 0.20 ms | 299.4 ms (295.3–337.7 ms) |
| bcrypt-wrap-12 | main | 297.7 ms | 0.10 ms | 297.8 ms (295.5–301.0 ms) |

The hash step is the KDF for Schnorr and wrap, and `opaqueLoginFinish` for OPAQUE. The other step
is the proof, or `normalizePassword` + `opaqueLoginStart`. Mode 1 is faster than S12 measured on
the same machine (36.7 ms against 57.8 ms in a worker). The cause was not investigated; it was
probably the machine's state on the day. Both are far under the target.

## Desktop, Mode 1 only (S12)

Recorded 2026-12-07 by S12 with `UNSAID_BENCH=1 pnpm --filter demo exec playwright test e2e/bench.spec.ts`
(15 runs each). Machine: Windows 11, AMD Ryzen 5 5600H (6 cores / 12 threads), 7.4 GiB RAM, on
mains power. Browser: Playwright's headless Chromium 159.0.8154.6.

| Thread | KDF median | Proof median | Total median (min–max) |
|---|---|---|---|
| Web Worker (as the client) | 57.5 ms | 0.20 ms | 57.8 ms (41.9–95.3 ms) |
| Main thread | 55.2 ms | 0.30 ms | 55.6 ms (43.1–77.9 ms) |

Cross-check: the nodejs build of the same WASM on the same machine (Node 22.15) takes 41–71 ms
per `deriveKeypair`.

## Slower CPU, emulated (not a phone)

Chromium DevTools CPU throttling (`Emulation.setCPUThrottlingRate`), same machine and run count.
This is **only an estimate.** Throttling slows the CPU but not memory, and Argon2id is
memory-hard, so a real phone can be slower than these numbers. Throttling also does not reach Web
Workers (worker runs stayed at about 56 ms at 4× and 6×), so these rows use the main-thread mode.

S12, Mode 1:

| CPU slowdown | KDF median | Proof median | Total median (min–max) |
|---|---|---|---|
| 4× | 269.3 ms | 0.80 ms | 270.2 ms (236.3–321.6 ms) |
| 6× | 321.5 ms | 0.90 ms | 322.8 ms (311.4–385.5 ms) |

S21, all modes (main thread, total median (min–max)):

| Mode | 4× | 6× |
|---|---|---|
| schnorr-v1 | 184.7 ms (176.0–187.6 ms) | 290.9 ms (286.3–295.8 ms) |
| opaque-v1 | 185.3 ms (180.4–190.5 ms) | 288.2 ms (283.8–292.0 ms) |
| bcrypt-wrap-10 | 497.7 ms (494.1–502.0 ms) | 780.6 ms (775.7–784.9 ms) |
| bcrypt-wrap-12 | 1 443 ms (1 435–1 472 ms) | **2 266 ms** (2 260–2 284 ms) |

Unlike Argon2id, bcrypt is CPU-bound, so throttling slows it about in proportion. A wrapped
account whose imported hashes have cost 12 could miss the 1.5 s phone target. Only a real
Android row (Mode `bcrypt-wrap-12`) can settle it; noted as an S21 follow-up.

## Android (real device): pending

No phone result yet. SPEC §17 and the S12 card need at least one mid-range Android number. If it
is over 1.5 s, add a DECISIONS entry choosing to keep `kdf_v1`, lower it, or accept the cost
(open question Q2).

| Date | Device | Browser | Mode | Thread | Runs | Hash step median | Other step median | Total median (min–max) |
|---|---|---|---|---|---|---|---|---|
| _todo_ | | | schnorr-v1 | worker | | | | |

### How to measure on a phone

`/bench` needs no server-side state and no secure context, so plain HTTP is fine.

1. Build and serve the demo on all interfaces:
   `pnpm --filter demo build`, then `HOST=0.0.0.0 pnpm --filter demo start`.
   Port 5173 by default; set `PORT` to change it.
2. Open the page on the phone, either:
   - over USB (most reliable): `adb reverse tcp:5173 tcp:5173`, then `http://localhost:5173/bench`; or
   - over Wi-Fi: `http://<computer's LAN IP>:5173/bench` (the firewall must allow the port).
3. Turn off battery saver, keep the screen on and close other apps. Choose
   **Web Worker**, 10 runs, press **Run**. Repeat for each **Mode** (Mode 1 first; it is the one
   SPEC §17 names).
4. Copy the "Row for docs/benchmarks.md" line into the table above and replace `<device>` with
   the model and SoC (e.g. "Pixel 6a, Tensor G1").

Login does not work over a LAN IP. The router accepts only its configured origin (SPEC §10.5),
and the `__Host-` cookie needs a secure context. `/bench` needs neither.
