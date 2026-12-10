# @unsaid/react

React bindings for `@unsaid/client`: `UnsaidProvider` and the `useUnsaid()` hook.

```tsx
import { UnsaidProvider, useUnsaid } from "@unsaid/react";

<UnsaidProvider options={{ realm: "example.com" }}>
  <App />
</UnsaidProvider>;

function LoginForm() {
  const { login, pending, error } = useUnsaid();
  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const result = await login({ username: String(f.get("username")), password: String(f.get("password")) });
    if (result?.status === "ok") {
      /* the session cookie is set */
    }
  }
  // render the form; `error?.code` is a stable UnsaidErrorCode, passwordGuidance() words password issues
}
```

- `UnsaidProvider`: either `options` (the provider creates the client on mount and closes it on
  unmount; read once, so change its `key` to start over) or a `client` you own.
- `useUnsaid()`: `register`, `login`, `changePassword`, `requestReset`, `completeReset` resolve the
  client's result, or `null` on an `UnsaidClientError`, which goes into `error`. `pending` is
  true while any of them runs. `finishUpgrade` counts towards `pending`; `checkPassword` is
  passed through unchanged (it rejects, and leaves `pending` and `error` alone). `clearError()`.
- The hook stores no input. Keep passwords out of React state too: read them from the form on
  submit (uncontrolled inputs), as the example does.

## Example

`example/` is a Vite + React app (register, verify, log in, change password, reset, log out)
against the `passport-unsaid` example server.

```bash
pnpm --filter passport-unsaid example      # API on :3034
pnpm --filter @unsaid/react example        # http://localhost:5173 (proxies /unsaid, /api, /dev)
pnpm --filter @unsaid/react example:smoke  # builds, starts both, drives the page in headless Chromium
```
