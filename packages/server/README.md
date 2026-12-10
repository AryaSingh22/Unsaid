# @unsaid/server

Express router and MongoDB stores for [Unsaid](https://github.com/AryaSingh22/Unsaid), the
zero-knowledge password login: the browser (`@unsaid/client`) proves it knows the password, and
this router checks the proof in WebAssembly (`@unsaid/wasm`) and sets a session cookie. The
server never receives the password.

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
  against the circuit and verification key shipped in `@unsaid/policy-circuit`.
- After a WebAssembly trap the router answers `500` and exits the process: run it under a
  supervisor.
- With Passport, use `passport-unsaid`.

Full API: SPEC §15.2 and the doc comments. Pre-1.0 and not independently audited: read
`docs/security.md` in the repository first. Dual-licensed under MIT or Apache-2.0.
