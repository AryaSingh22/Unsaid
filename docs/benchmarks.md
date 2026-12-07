# Benchmarks

Client cost of a login against the SPEC §17 targets. What is timed is exactly the WASM work
`@unsaid/client` does in its Web Worker for every login, with `kdf_v1`
(Argon2id, m = 19 456 KiB, t = 2, p = 1):

- **KDF**: `normalizePassword` + `deriveKeypair` (Argon2id, then the scalar `x` and `X`).
- **Proof**: `prove` (transcript + Schnorr over Ristretto255).

One untimed warm-up run comes first. The WASM load time is reported separately; it is paid once
per page, not per login. The page sends nothing to the server.

| SPEC §17 target | Result so far |
|---|---|
| Client KDF + proof, desktop browser ≤ 400 ms | **58 ms** median (Web Worker), see below ✅ |
| Client KDF + proof, mid-range Android ≤ 1.5 s | **pending a real device.** A rough 4–6× slower-CPU estimate gives 270–323 ms |
| WASM bundle (gzipped, no circuits) ≤ 300 KB | 268.3 kB (Vite build, default gzip); 262 748 B at gzip -9 (`pnpm --filter @unsaid/client size`, S11) ✅ |

## Desktop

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

| CPU slowdown | KDF median | Proof median | Total median (min–max) |
|---|---|---|---|
| 4× | 269.3 ms | 0.80 ms | 270.2 ms (236.3–321.6 ms) |
| 6× | 321.5 ms | 0.90 ms | 322.8 ms (311.4–385.5 ms) |

## Android (real device): pending

No phone result yet. SPEC §17 and the S12 card need at least one mid-range Android number. If it
is over 1.5 s, add a DECISIONS entry choosing to keep `kdf_v1`, lower it, or accept the cost
(open question Q2).

| Date | Device | Browser | Thread | Runs | KDF median | Proof median | Total median (min–max) |
|---|---|---|---|---|---|---|---|
| _todo_ | | | worker | | | | |

### How to measure on a phone

`/bench` needs no server-side state and no secure context, so plain HTTP is fine.

1. Build and serve the demo on all interfaces:
   `pnpm --filter demo build`, then `HOST=0.0.0.0 pnpm --filter demo start`.
   Port 5173 by default; set `PORT` to change it.
2. Open the page on the phone, either:
   - over USB (most reliable): `adb reverse tcp:5173 tcp:5173`, then `http://localhost:5173/bench`; or
   - over Wi-Fi: `http://<computer's LAN IP>:5173/bench` (the firewall must allow the port).
3. Turn off battery saver, keep the screen on and close other apps. Choose
   **Web Worker**, 10 runs, press **Run**.
4. Copy the "Row for docs/benchmarks.md" line into the table above and replace `<device>` with
   the model and SoC (e.g. "Pixel 6a, Tensor G1").

Login does not work over a LAN IP. The router accepts only its configured origin (SPEC §10.5),
and the `__Host-` cookie needs a secure context. `/bench` needs neither.
