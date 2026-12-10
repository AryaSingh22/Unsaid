// A WASM trap fails closed (R2 I5, D-049): the trapping request gets the generic 500 with a
// fixed `wasm_trap` log reason, every later request is a 500, and the process exits after the
// response. The module-wide "trapped" state is why this test has a file of its own.

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { WASM_TRAP_EXIT_CODE } from "../src/index.js";
import { harness, startMongo, stopMongo } from "./harness.js";

const trap = vi.hoisted(() => ({ on: false }));

vi.mock("@unsaid/wasm/node", async (importOriginal) => {
  const real = await importOriginal<typeof import("@unsaid/wasm/node")>();
  // `WebAssembly` is not in this package's TS lib; the runtime has it.
  const { RuntimeError } = (globalThis as unknown as { WebAssembly: { RuntimeError: new (m: string) => Error } })
    .WebAssembly;
  return {
    ...real,
    decodeLoginStartRequest: (body: Uint8Array): string => {
      // What a Rust panic looks like from JS under `panic = "abort"`.
      if (trap.on) throw new RuntimeError("unreachable");
      return real.decodeLoginStartRequest(body);
    },
  };
});

beforeAll(startMongo);
afterAll(stopMongo);

describe("WASM trap (D-049)", () => {
  it("answers 500, refuses every later request, and exits after the response", async () => {
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    try {
      const h = await harness();
      expect((await h.post("/login/start", { username: "alice" })).status).toBe(200);
      expect(exit).not.toHaveBeenCalled();

      trap.on = true;
      const r = await h.post("/login/start", { username: "alice" });
      expect(r.status).toBe(500);
      expect(r.text).toBe('{"error":"internal_error"}');
      expect(h.logs.at(-1)).toMatchObject({ event: "login_start", result: "internal_error", reason: "wasm_trap" });
      await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(WASM_TRAP_EXIT_CODE));

      // The module is no longer trusted: even requests that would not reach the trap fail.
      trap.on = false;
      for (const [path, body] of [
        ["/login/start", { username: "alice" }],
        ["/register", { username: "bob" }],
        ["/login/finish", {}],
      ] as const) {
        const again = await h.post(path, body);
        expect(again.status, path).toBe(500);
        expect(again.text).toBe('{"error":"internal_error"}');
        expect(h.logs.at(-1)?.reason).toBe("wasm_trap");
      }
      // Another router in the same process shares the module instance, so it refuses too.
      const other = await harness();
      expect((await other.post("/login/start", { username: "alice" })).status).toBe(500);
      expect(exit).toHaveBeenCalledTimes(1);
    } finally {
      exit.mockRestore();
    }
  });
});
