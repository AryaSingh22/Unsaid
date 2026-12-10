# passport-unsaid

A [Passport](https://www.passportjs.org/) strategy for [Unsaid](../../README.md) sessions.

Unsaid logs users in on its own routes: the browser proves it knows the password to
`unsaidRouter()` (`@unsaid/server`), and the router sets the `__Host-unsaid_session` cookie.
Passport never sees a password or a proof. `UnsaidStrategy` authenticates a request by that
cookie, so `req.user`, `req.isAuthenticated()` and your other strategies keep working.

```ts
import passport from "passport";
import { unsaidRouter, mongoStores } from "@unsaid/server";
import { UnsaidStrategy, unsaidAuthenticate } from "passport-unsaid";

app.use("/unsaid", unsaidRouter({ realm, expectedOrigin, serverSecret, stores: mongoStores(db), mail }));
app.use(passport.initialize());
passport.use(new UnsaidStrategy({}, async ({ userId }) => (await users.byId(userId)) ?? false));

app.get("/api/me", unsaidAuthenticate(passport), (req, res) => res.json(req.user));
```

- `new UnsaidStrategy(options?, verify?)`: `options.router` (default: the `unsaidRouter()` mounted
  on the request's app), `options.name` (default `"unsaid"`). `verify(session, req)` maps
  `{ userId }` to your user; resolve `false` to refuse. Default user: `{ userId }`.
- `unsaidAuthenticate(passport, strategy = "unsaid")` answers every failure with the uniform
  `401 {"error":"invalid_credentials"}` and `Cache-Control: no-store` (SPEC §10.1). Plain
  `passport.authenticate("unsaid", { session: false })` also works; its failure is Passport's own
  plain-text 401.
- Use `session: false`: the Unsaid cookie is the session. Reading it extends its idle deadline,
  and a dead cookie is cleared, exactly as `requireSession()` does.
- Log out with `router.revokeSession(req, res)`.

## Example

`example/` is an Express app with the strategy and a dev inbox (local development only: it hands
out every mailed link over HTTP). Its front end is the React example in `packages/react/example`.

```bash
pnpm --filter passport-unsaid example          # :3034, in-memory MongoDB unless MONGO_URL is set
pnpm --filter passport-unsaid example:smoke    # drives it: register, verify, log in, /api/me, log out
```
