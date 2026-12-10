/**
 * `@unsaid/react`: React bindings for `@unsaid/client` (SPEC §15; S34).
 *
 * ```tsx
 * <UnsaidProvider options={{ realm: "example.com" }}>
 *   <App />
 * </UnsaidProvider>
 *
 * function LoginForm() {
 *   const { login, pending, error } = useUnsaid();
 *   const onSubmit = async (e: FormEvent<HTMLFormElement>) => {
 *     e.preventDefault();
 *     const form = new FormData(e.currentTarget);
 *     const result = await login({ username: String(form.get("username")), password: String(form.get("password")) });
 *     if (result?.status === "ok") navigate("/account");
 *   };
 *   // `error.code` is a stable UnsaidErrorCode; passwordGuidance() words password issues.
 * }
 * ```
 *
 * The hook keeps no input: passwords go straight to the client (and from there to its Web
 * Worker) and are never put in React state. `error` is the client's data-free
 * `UnsaidClientError` (no password, key, username or response body).
 */

import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  createUnsaidClient,
  isUnsaidClientError,
  UnsaidClientError,
  type ChangePasswordInput,
  type ChangePasswordResult,
  type CompleteResetInput,
  type CompleteResetResult,
  type LoginInput,
  type LoginResult,
  type PasswordCheckResult,
  type RegisterInput,
  type RegisterResult,
  type RequestResetInput,
  type RequestResetResult,
  type UnsaidClient,
  type UnsaidClientOptions,
} from "@unsaid/client";

const UnsaidContext = createContext<UnsaidClient | null>(null);

/** Props of {@link UnsaidProvider}: exactly one of `client` and `options`. */
export type UnsaidProviderProps = {
  readonly children?: ReactNode;
} & (
  | {
      /**
       * A client you created with `createUnsaidClient`. You own it: the provider never closes
       * it, so one client can outlive the provider (and its held legacy upgrade, D-058, with it).
       */
      readonly client: UnsaidClient;
      readonly options?: never;
    }
  | {
      /**
       * Options for a client the provider creates on mount and closes on unmount. Read once:
       * later changes are ignored, so give the provider a new `key` to start a new client.
       */
      readonly options: UnsaidClientOptions;
      readonly client?: never;
    }
);

/**
 * Makes an Unsaid client available to {@link useUnsaid} below it. Throws `invalid_config` (an
 * {@link UnsaidClientError}) without exactly one of `client` and `options`, or for options that
 * `createUnsaidClient` refuses.
 */
export function UnsaidProvider(props: UnsaidProviderProps): ReactNode {
  const given = props.client;
  const options = props.options;
  if ((given === undefined) === (options === undefined)) {
    throw new UnsaidClientError("invalid_config");
  }
  // Created once. The worker starts on the first call, so a client that StrictMode's double
  // initializer discards costs nothing.
  const [owned] = useState<UnsaidClient | null>(() => (options === undefined ? null : createUnsaidClient(options)));
  useEffect(() => {
    // `close` terminates the worker; a later call starts a new one, so StrictMode's
    // unmount-and-remount in development leaves a working client.
    return () => owned?.close();
  }, [owned]);
  return createElement(UnsaidContext.Provider, { value: given ?? owned }, props.children);
}

/** What {@link useUnsaid} returns. */
export interface UseUnsaid {
  /** The client itself, e.g. for `close()`. Its methods reject; the hook's actions do not. */
  readonly client: UnsaidClient;
  /** Whether an action of this hook is in flight (any of them, overlapping calls counted). */
  readonly pending: boolean;
  /**
   * The failure of this hook's most recent failed action, or `null`. Each action clears it when
   * it starts.
   */
  readonly error: UnsaidClientError | null;
  /** `client.register`; resolves `null` on failure (see `error`). */
  register(input: RegisterInput): Promise<RegisterResult | null>;
  /** `client.login`; resolves `null` on failure (see `error`). On `ok` the session cookie is set. */
  login(input: LoginInput): Promise<LoginResult | null>;
  /** `client.changePassword`; resolves `null` on failure (see `error`). */
  changePassword(input: ChangePasswordInput): Promise<ChangePasswordResult | null>;
  /** `client.requestReset`; resolves `null` on failure (see `error`). */
  requestReset(input: RequestResetInput): Promise<RequestResetResult | null>;
  /** `client.completeReset`; resolves `null` on failure (see `error`). */
  completeReset(input: CompleteResetInput): Promise<CompleteResetResult | null>;
  /** `client.finishUpgrade` (never fails; D-058). Counts towards `pending`. */
  finishUpgrade(): Promise<boolean>;
  /**
   * `client.checkPassword`, unchanged: it rejects on failure and touches neither `pending` nor
   * `error`, since it is advice while typing, not an action (SPEC §12.1–12.2, D-084).
   */
  checkPassword(password: string): Promise<PasswordCheckResult>;
  /** Sets `error` back to `null`. */
  clearError(): void;
}

/**
 * The Unsaid client of the nearest {@link UnsaidProvider}, with `pending` and `error` state for
 * forms. The actions resolve `null` when the client rejects with an `UnsaidClientError`, and set
 * `error`; any other rejection (a bug) is passed on. The returned functions are stable for a
 * given client. Throws outside an `UnsaidProvider`.
 */
export function useUnsaid(): UseUnsaid {
  const client = useContext(UnsaidContext);
  if (client === null) {
    throw new Error("useUnsaid() must be used inside an <UnsaidProvider>");
  }
  const [inFlight, setInFlight] = useState(0);
  const [error, setError] = useState<UnsaidClientError | null>(null);

  const run = useCallback(async <T,>(action: () => Promise<T>): Promise<T | null> => {
    setInFlight((n) => n + 1);
    setError(null);
    try {
      return await action();
    } catch (e) {
      if (isUnsaidClientError(e)) {
        setError(e);
        return null;
      }
      throw e;
    } finally {
      setInFlight((n) => n - 1);
    }
  }, []);

  const actions = useMemo(
    () => ({
      register: (input: RegisterInput) => run(() => client.register(input)),
      login: (input: LoginInput) => run(() => client.login(input)),
      changePassword: (input: ChangePasswordInput) => run(() => client.changePassword(input)),
      requestReset: (input: RequestResetInput) => run(() => client.requestReset(input)),
      completeReset: (input: CompleteResetInput) => run(() => client.completeReset(input)),
      finishUpgrade: async () => (await run(() => client.finishUpgrade())) ?? false,
      checkPassword: (password: string) => client.checkPassword(password),
      clearError: () => setError(null),
    }),
    [client, run],
  );

  return { client, pending: inFlight > 0, error, ...actions };
}

export type { UnsaidClient, UnsaidClientOptions } from "@unsaid/client";
