# @unsaid/server

Express router and MongoDB stores for [Unsaid](https://github.com/AryaSingh22/Unsaid), the
zero-knowledge password login: the browser (`@unsaid/client`) proves it knows the password, and
this router checks the proof in WebAssembly (`@unsaid/wasm`) and sets a session cookie. Schnorr and
OPAQUE keep the password in the browser. During opt-in lazy bcrypt migration each legacy
attempt sends the typed password over TLS until the record upgrades. Track remaining
`legacy-bcrypt` records by status. Disable `legacy.enabled` and the client’s `legacyLogin`
after migration and recovery for any remaining users.

```ts
import express from "express";
import { mongoStores, requireSession, unsaidRouter } from "@unsaid/server";

app.use("/unsaid", unsaidRouter({
  realm: "example.com",
  expectedOrigin: "https://example.com",
  serverSecret: process.env.UNSAID_SERVER_SECRET,
  stores: mongoStores(db),
  mail: { verifyUrl: "https://example.com/verify", resetUrl: "https://example.com/reset", send },
}));
app.get("/me", requireSession(), handler);
```

- Node 22 or later, Express 5, the MongoDB driver 7. ES modules with `.d.ts`; for the types,
  install `@types/express` (an optional peer dependency).
- `policy: { minLength, requireProof }` checks the client's ZK policy proof at registration
  against the circuit and verification key shipped in `@unsaid/policy-circuit`. It only covers
  Schnorr signup. The proof does not bind the checked password to the account key.
- A capped registration retry leaves the last mailed verification link intact.
  `mail.send(mail, signal)` should honor cancellation. `mail.timeoutMs` defaults to 15000.
  The in-memory queue logs delivery failures without mail contents. For reliable delivery,
  implement `send` as an acknowledged handoff to a durable queue with restricted access,
  bounded retries and expiry. Drain requests before awaiting `router.mailIdle()` on shutdown.
- Use a distinct `sessions.cookieName` beginning with `__Host-` and separate stores for
  independent sessions on one host. Always pass the router to `requireSession` in that case.
- After a WebAssembly trap the router answers `500` and exits the process: run it under a
  supervisor.
- With Passport, use `passport-unsaid`.

Full API: SPEC §15.2 and the doc comments. Pre-1.0 and not independently audited: read
`docs/security.md` in the repository first. Dual-licensed under MIT or Apache-2.0.
