// useUnsaid() and UnsaidProvider (S34), with a fake client: no worker, no WASM.

import { act, createElement, StrictMode, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { UnsaidClientError, type UnsaidClient } from "@unsaid/client";

const created: UnsaidClient[] = [];
vi.mock("@unsaid/client", async (importOriginal) => {
  const real = await importOriginal<typeof import("@unsaid/client")>();
  return {
    ...real,
    createUnsaidClient: vi.fn((options: unknown) => {
      real.createUnsaidClient(options as never); // the real option check (throws invalid_config)
      const c = fakeClient();
      created.push(c);
      return c;
    }),
  };
});

import { UnsaidProvider, useUnsaid, type UseUnsaid } from "../src/index";

beforeAll(() => {
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
});

/** A promise the test settles. */
function deferred<T>(): { promise: Promise<T>; resolve(v: T): void; reject(e: unknown): void } {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function fakeClient(): UnsaidClient & { [K in keyof UnsaidClient]: ReturnType<typeof vi.fn> } {
  return {
    register: vi.fn(async () => ({ status: "check_email" as const })),
    checkPassword: vi.fn(async () => ({ ok: true, issues: [], length: 28, minLength: 15, breach: "not_checked" as const })),
    login: vi.fn(async () => ({ status: "ok" as const })),
    changePassword: vi.fn(async () => ({ status: "ok" as const })),
    requestReset: vi.fn(async () => ({ status: "check_email" as const })),
    completeReset: vi.fn(async () => ({ status: "ok" as const })),
    finishUpgrade: vi.fn(async () => true),
    close: vi.fn(),
  } as never;
}

let root: Root | undefined;
afterEach(() => {
  if (root !== undefined) act(() => root?.unmount());
  root = undefined;
  created.length = 0;
});

/** Renders `useUnsaid()` under `wrap` and returns the latest value. */
function renderHook(wrap: (child: ReactNode) => ReactNode): { current: UseUnsaid; renders: number } {
  const out = { current: undefined as unknown as UseUnsaid, renders: 0 };
  function Probe(): null {
    out.current = useUnsaid();
    out.renders++;
    return null;
  }
  root = createRoot(document.createElement("div"));
  act(() => root?.render(wrap(createElement(Probe))));
  return out;
}

const withClient = (client: UnsaidClient) => (child: ReactNode) => createElement(UnsaidProvider, { client }, child);

describe("useUnsaid", () => {
  it("throws outside an UnsaidProvider", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(() => renderHook((c) => c)).toThrow(/inside an <UnsaidProvider>/);
    spy.mockRestore();
    root = undefined;
  });

  it("runs an action: pending while in flight, the result after, no error", async () => {
    const client = fakeClient();
    const d = deferred<{ status: "ok" }>();
    client.login.mockReturnValueOnce(d.promise);
    const h = renderHook(withClient(client));
    expect(h.current.pending).toBe(false);

    let p!: Promise<unknown>;
    act(() => {
      p = h.current.login({ username: "alice", password: "correct horse battery staple" });
    });
    expect(h.current.pending).toBe(true);
    await act(async () => d.resolve({ status: "ok" }));
    await expect(p).resolves.toEqual({ status: "ok" });
    expect(h.current.pending).toBe(false);
    expect(h.current.error).toBeNull();
    expect(client.login).toHaveBeenCalledWith({ username: "alice", password: "correct horse battery staple" });
  });

  it("an UnsaidClientError resolves null and sets error; the next action clears it", async () => {
    const client = fakeClient();
    client.login.mockRejectedValueOnce(new UnsaidClientError("invalid_credentials", { status: 401 }));
    const h = renderHook(withClient(client));
    let r: unknown;
    await act(async () => {
      r = await h.current.login({ username: "alice", password: "wrong" });
    });
    expect(r).toBeNull();
    expect(h.current.error?.code).toBe("invalid_credentials");
    expect(h.current.pending).toBe(false);

    await act(async () => {
      r = await h.current.login({ username: "alice", password: "right" });
    });
    expect(r).toEqual({ status: "ok" });
    expect(h.current.error).toBeNull();
  });

  it("clearError() resets error", async () => {
    const client = fakeClient();
    client.requestReset.mockRejectedValueOnce(new UnsaidClientError("invalid_email", { field: "email" }));
    const h = renderHook(withClient(client));
    await act(async () => void (await h.current.requestReset({ email: "nope" })));
    expect(h.current.error?.field).toBe("email");
    act(() => h.current.clearError());
    expect(h.current.error).toBeNull();
  });

  it("passes on rejections that are not UnsaidClientError (bugs), and pending ends", async () => {
    const client = fakeClient();
    client.register.mockRejectedValueOnce(new TypeError("boom"));
    const h = renderHook(withClient(client));
    let caught: unknown;
    await act(async () => {
      try {
        await h.current.register({ username: "a", email: "a@example.com", password: "p" });
      } catch (e) {
        caught = e;
      }
    });
    expect(caught).toBeInstanceOf(TypeError);
    expect(h.current.error).toBeNull();
    expect(h.current.pending).toBe(false);
  });

  it("counts overlapping actions: pending until the last one settles", async () => {
    const client = fakeClient();
    const a = deferred<{ status: "ok" }>();
    const b = deferred<{ status: "check_email" }>();
    client.changePassword.mockReturnValueOnce(a.promise);
    client.requestReset.mockReturnValueOnce(b.promise);
    const h = renderHook(withClient(client));
    act(() => {
      void h.current.changePassword({ oldPassword: "o", newPassword: "n" });
      void h.current.requestReset({ email: "a@example.com" });
    });
    await act(async () => a.resolve({ status: "ok" }));
    expect(h.current.pending).toBe(true);
    await act(async () => b.resolve({ status: "check_email" }));
    expect(h.current.pending).toBe(false);
  });

  it("forwards every action to the client", async () => {
    const client = fakeClient();
    const h = renderHook(withClient(client));
    await act(async () => {
      expect(await h.current.register({ username: "a", email: "a@example.com", password: "p" })).toEqual({ status: "check_email" });
      expect(await h.current.completeReset({ token: "t", username: "a", newPassword: "n" })).toEqual({ status: "ok" });
      expect(await h.current.finishUpgrade()).toBe(true);
    });
    expect(client.register).toHaveBeenCalledTimes(1);
    expect(client.completeReset).toHaveBeenCalledTimes(1);
    expect(client.finishUpgrade).toHaveBeenCalledTimes(1);
  });

  it("checkPassword is a plain pass-through: rejects, and leaves pending and error alone", async () => {
    const client = fakeClient();
    const d = deferred<never>();
    client.checkPassword.mockReturnValueOnce(d.promise);
    const h = renderHook(withClient(client));
    let p!: Promise<unknown>;
    act(() => {
      p = h.current.checkPassword("x");
    });
    expect(h.current.pending).toBe(false);
    await act(async () => {
      d.reject(new UnsaidClientError("empty_string", { field: "password" }));
      await expect(p).rejects.toMatchObject({ code: "empty_string" });
    });
    expect(h.current.error).toBeNull();
  });

  it("keeps its functions stable across renders, and no input in its state", async () => {
    const client = fakeClient();
    const h = renderHook(withClient(client));
    const first = h.current.login;
    await act(async () => void (await h.current.login({ username: "alice", password: "s3cret-passphrase" })));
    expect(h.renders).toBeGreaterThan(1);
    expect(h.current.login).toBe(first);
    const { client: _c, ...rest } = h.current;
    expect(JSON.stringify(rest)).not.toContain("s3cret-passphrase");
  });
});

describe("UnsaidProvider", () => {
  it("with options: creates one client and closes it on unmount", () => {
    const h = renderHook((c) => createElement(UnsaidProvider, { options: { realm: "example.com" } }, c));
    expect(created).toHaveLength(1);
    expect(h.current.client).toBe(created[0]);
    act(() => root?.unmount());
    root = undefined;
    expect(created[0]?.close).toHaveBeenCalledTimes(1);
  });

  it("with a client: never closes it", () => {
    const client = fakeClient();
    renderHook(withClient(client));
    act(() => root?.unmount());
    root = undefined;
    expect(client.close).not.toHaveBeenCalled();
  });

  it("under StrictMode: the client the hook gets is the one the provider keeps", async () => {
    const h = renderHook((c) => createElement(StrictMode, null, createElement(UnsaidProvider, { options: { realm: "example.com" } }, c)));
    const kept = h.current.client;
    expect(created).toContain(kept);
    await act(async () => void (await h.current.login({ username: "a", password: "p" })));
    expect(kept.login).toHaveBeenCalledTimes(1);
  });

  it("throws invalid_config without exactly one of client and options, or for bad options", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    for (const props of [{}, { client: fakeClient(), options: { realm: "x" } }, { options: { realm: "" } }]) {
      expect(() => renderHook((c) => createElement(UnsaidProvider, props as never, c))).toThrow("invalid_config");
      root = undefined;
    }
    spy.mockRestore();
  });
});
