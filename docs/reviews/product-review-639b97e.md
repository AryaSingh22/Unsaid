# Unsaid v0.1.0 product review

## Follow-up on 15 December 2026

The local changes address findings 1–21. The original review below describes commit `639b97e`, including its line numbers and test counts. See [D-104](../../DECISIONS.md#d-104--product-review-follow-up-2026-12-15) for compatibility decisions and the [demo guide](../demo.md) for mail and database setup.

| Findings | Changes |
|---|---|
| 1–5, 7, 10, 12 | Preserve the account mode during recovery, handle same-tab links, isolate lab data and sessions, retain retry actions, preserve the last verification link on capped retries and bound mail delivery time. |
| 8–9, 11, 13, 16–19 | Report unavailable breach checks, retain non-secret form values, make keyboard actions predictable, support cancellation, improve navigation and mobile layout, and keep benchmark settings consistent. |
| 6, 14–15, 20–21 | Correct the migration and policy claims, verification example, build instructions, release status and performance guidance. |

After the changes, 324 Rust tests, 317 other workspace tests, 146 server tests, 31 Chromium tests and 7 production build integrity checks passed. Type checking, Rust formatting and Clippy passed. The optional benchmark recording was skipped. The MongoDB test helper still reported a forced child shutdown. See the [browser regression tests](../../apps/demo/e2e/recovery.spec.ts).

I also verified signup, email confirmation, same-tab reset and subsequent login for both OPAQUE and Schnorr with a local mail test double. Existing mixed database records were left in place. Demo mail is best effort. Deployments requiring guaranteed handoff need a durable mail adapter.

## Original review

Reviewed local commit `639b97e` on 15 December 2026. This review covers the demo, selected SDK and server flows, the extension's interaction with recovery, and developer onboarding. It is a functional review. Cryptographic correctness and production readiness still require independent assessment.

**Recommendation** — Keep the current release for evaluation with disposable accounts. Prioritize recovery, separation of lab data, and accurate integration guidance. The browser tests cover successful login well. The most consequential gaps appeared when a user returned from email, retried a form, or encountered an unavailable service.

## High priority

### 1. A default reset changes an OPAQUE account to Schnorr

**Reproduced in Chromium.** I registered an OPAQUE account, verified it through a local inbox, signed in, then completed recovery with the default selection. The following login used Schnorr. The screen never explained that resetting a password also changes the account's protocol. The extension documents that a previously pinned account can then no longer sign in through that extension on the same origin.

Preserve the existing mode through a reset by default. Treat conversion as a separate, explicit choice and enforce the deployment's permitted modes on the server. Test both modes from registration through recovery and a subsequent sign-in, including an extension that already knows the account.

Evidence — [Mode selector and reset form](../../apps/demo/src/web/App.tsx#L157), [client reset implementation](../../packages/client/src/client.ts#L1095), [extension limitation](../../extension/README.md#L102).

### 2. Opening a reset link in the requesting tab can leave the old form visible

**Reproduced in Chromium.** With the request form still open, navigating to the emailed link in that tab left the email field visible and the fragment in the address bar. Reloading displayed the new-password form. The router tracks only the path. Reset and verification read their fragments only when mounted. Verification has the same pattern by inspection.

Handle fragment changes even when the path stays the same. Consume each new link once, remove its fragment promptly, and clear state from previous attempts. Cover same-tab, new-tab and repeated-link navigation.

Evidence — [routing](../../apps/demo/src/web/App.tsx#L171), [verification](../../apps/demo/src/web/App.tsx#L373), [reset](../../apps/demo/src/web/App.tsx#L432).

### 3. The default demo offers recovery it cannot deliver

**Reproduced in development and traced in production settings.** Without Mailpit, the server drops mail. The reset screen still directs people to their inbox. Development usually activates accounts immediately. Production defaults to activating only lab accounts, so ordinary registrations can remain unusable even with the in-memory database. The registration message incorrectly infers activation from the database type. With automatic activation and mail both enabled, a verification link can also arrive after activation has already consumed it.

Expose deployment-wide mail availability and activation behavior to the UI. Disable unavailable flows with an explanation, provide a clear local inbox setup, and keep account-specific responses uniform.

Evidence — [mail delivery](../../apps/demo/src/server/main.ts#L231), [activation policy](../../apps/demo/src/server/auto-activate.ts#L33), [registration](../../apps/demo/src/web/App.tsx#L275), [recovery](../../apps/demo/src/web/App.tsx#L459).

### 4. Lab and ordinary demo records share a data store

**Source review.** The demo uses the same users and sessions for routers with different settings. The lab's public export and automatic activation classify accounts by email format. A user-entered email can match that format, so the comment promising that normal registrations are always excluded is too strong. Lab logins also replace the regular demo session, which the lab warns about.

Give the lab its own user collection and session scope. Derive public-export eligibility from trusted lab creation metadata. Test that ordinary signups remain private across all accepted email formats. This finding concerns the demo's architecture. I did not test a public deployment or access other users' records.

Evidence — [shared store configuration](../../apps/demo/src/server/main.ts#L252), [export selection](../../apps/demo/src/server/breach.ts#L59), [activation](../../apps/demo/src/server/auto-activate.ts#L49).

### 5. A failed logout leaves the session active and removes the retry control

**Reproduced in Chromium.** I interrupted the logout request. The screen changed to “Could not load the session.” The logout button disappeared. Reloading confirmed the account was still signed in.

Keep a visible sign-out action until logout is confirmed. Explain that the session may still be active, offer retry, and check session state again after an ambiguous response.

Evidence — [session UI](../../apps/demo/src/web/App.tsx#L613).

### 6. The password transmission promise needs a migration exception

**Source review.** The top-level and package descriptions say the password never reaches the server. The explicitly enabled lazy bcrypt migration sends the typed password over TLS. If the upgrade fails, a later login can repeat that step. The exception is documented deeper in the project. The normal Schnorr and OPAQUE browser flows passed the repository's checks for raw passwords in traffic.

Qualify the claim next to the installation and migration instructions. Explain how operators can tell when migration completed and when to turn the option off.

Evidence — [headline and migration](../../README.md#L8), [server package](../../packages/server/README.md#L3), [legacy login and retry](../../packages/client/src/client.ts#L682).

## Medium priority

| # | Finding and impact | Recommended change |
|---|---|---|
| 7 | **Verification links can become unusable without a replacement.** The server replaces pending registration state before deciding whether it can send mail. Once the mail cap is reached, an earlier link can stop working and no new one arrives. This is an acknowledged trade-off in [D-059](../../DECISIONS.md#L435) and [the server test](../../packages/server/test/register-mail-cap.test.ts). | Preserve the last deliverable pending state when mail is suppressed. Keep the uniform public response and test that the last delivered link still works. |
| 8 | **An unavailable breach check looks like a successful check.** In Chromium I selected Have I Been Pwned, blocked external requests locally, and completed signup without a warning. Blur and submit each attempted a lookup. The [SDK](../../packages/client/src/client.ts#L876) distinguishes unavailable from no match. The [form](../../apps/demo/src/web/App.tsx#L95) reads only issues. | Report the outcome explicitly, reuse a current check for an unchanged value, and ignore stale results after editing. Keep the decision to allow signup during outages separate from the message. |
| 9 | **Errors erase user choices.** A short password cleared the username and email and reset OPAQUE to Schnorr in Chromium. The same whole-form reset clears the breach-check preference. [Registration](../../apps/demo/src/web/App.tsx#L263), [login](../../apps/demo/src/web/App.tsx#L332), [reset](../../apps/demo/src/web/App.tsx#L472) and [change](../../apps/demo/src/web/App.tsx#L549) reset before the outcome is known. | Clear only password fields on submission. Keep other values on failure and focus the field needing correction. |
| 10 | **A temporary verification outage is described as a bad link.** A simulated HTTP 503 told me to register again. The [page](../../apps/demo/src/web/App.tsx#L401) treats every non-200 response alike. | Reserve expired-link guidance for the documented invalid-token response. Keep the link usable for retries after temporary errors. |
| 11 | **The lab can report a registration that never happened.** After creating an account, I entered its name in the lab and pressed Enter. This submitted Register and reported that a new key was stored. The server intentionally returns the same accepted response for unavailable names. [Buttons and status](../../apps/demo/src/web/Lab.tsx#L77) and [server response](../../packages/server/src/router.ts#L1134). | Make the primary action unambiguous for keyboard users. Say that the request was accepted and ask the user to try signing in. Keep the server response uniform. |
| 12 | **Mail delivery can stall behind one unresolved send.** The [queue](../../packages/server/src/mail.ts#L101) awaits each delivery serially. A stalled adapter delays all following mail and shutdown. Failed deliveries are dropped. The [demo shutdown](../../apps/demo/src/server/main.ts#L355) also closes stores without first awaiting active HTTP requests. | Bound adapter execution, track delivery failures, and provide a durable handoff for deployments that need guaranteed delivery. Wait for active requests before draining the queue and closing stores. |
| 13 | **Slow operations have no user-facing cancellation path.** The [client](../../packages/client/src/client.ts#L607) sets no application deadline on authentication requests or [breach checks](../../packages/client/src/client.ts#L836). The demo disables submit while waiting. A late [login success](../../apps/demo/src/web/App.tsx#L337) navigates even after the user has left that page. | Add cancellation and a bounded wait, ignore obsolete UI completions, and reconcile session state before retrying an ambiguous submission. |
| 14 | **The package quick start skips verification.** The [client README](../../packages/client/README.md#L7) immediately logs in after registration. The [standard server](../../packages/server/src/router.ts#L1129) creates a pending account. Only the demo adds automatic activation. | Provide a runnable example showing the email, confirmation action, then login. Explain what a successful registration response guarantees. |
| 15 | **The policy claim is broader than the implementation.** The [headline description](../../README.md#L29) can imply the actual account password is enforced everywhere. The [implementation](../../packages/server/src/router.ts#L259) checks a policy proof for Schnorr registration only. It cannot establish that the compliant password is the one behind the key. | Put that scope alongside the first feature claim. Explain the distinct handling of OPAQUE, password changes, resets and upgrades. |
| 16 | **The demo does not consistently communicate its intended use.** The [README](../../README.md#L16) warns against real accounts and the lab has a conspicuous warning. The [ordinary landing page](../../apps/demo/src/web/App.tsx#L650) and signup form lack equivalent disposable-account guidance in a standard build. | Put the warning before any credential fields. Explain data lifetime, mail status and the selected mode in plain language. |

## Lower priority and developer experience

| # | Finding | Recommended change |
|---|---|---|
| 17 | **Mobile overflow.** At 320 CSS pixels, Chromium measured the lab document at 336 pixels wide. The [grid](../../apps/demo/src/web/style.css#L97) has a 20rem minimum inside a padded container. | Cap the column minimum at the available width. Add a 320-pixel layout test including tables with results. |
| 18 | **Navigation loses browser conventions.** [Links](../../apps/demo/src/web/App.tsx#L185) intercept modified clicks. The [page title](../../apps/demo/index.html#L6) remained “Unsaid demo” across all tested routes. The active page is styled without an accessible current-page indicator. | Let modified clicks use native behavior. Update the document title and focus on route changes, and set `aria-current`. |
| 19 | **Benchmark controls can disagree with a running measurement.** The [benchmark](../../apps/demo/src/web/Bench.tsx#L91) captures the initial settings but displays the editable run count as its progress denominator. Navigating away leaves work running. | Freeze or snapshot settings, show the settings attached to results, and cancel the worker on exit. |
| 20 | **Clean-clone test instructions omit prerequisites.** The [demo guide](../demo.md#L59) mentions the extra nonce build but omits the [required extension build](../../apps/demo/e2e/extension.spec.ts#L33). The [root test command](../../README.md#L59) lists neither build directly. | Include both prerequisites in one copyable test sequence. Offer a reduced-concurrency option for resource-limited environments. |
| 21 | **Release and performance documentation disagree.** The [security guide](../security.md#L9) calls v0.1 in progress and stops at R7. The [README](../../README.md#L81) points to a [benchmark page](../benchmarks.md) that does not provide the cited policy-proof range or its method. Real phone results remain pending. | Update release status, link R8, and report first-use downloads and proof timing separately from warm login results. |

## Verification

| Check | Result |
|---|---|
| Rust workspace, WSL Ubuntu, locked dependencies | 324 passed |
| TypeScript workspace type checking | Passed |
| Nine non-server JavaScript and TypeScript suites | 316 passed |
| Server, Windows, one Vitest worker | 135 functional tests passed. All 10 timing checks passed in their own run. |
| Demo Playwright suite, Chromium | 26 passed. The opt-in benchmark recording was skipped. |

The first parallel workspace run had 21 server timeouts while Rust and Chromium checks were also running. The one-worker rerun used the existing test timeouts. MongoDB's test helper reported that a child process required forced shutdown even on the passing run. Treat this as a test reliability issue. The runs do not establish the cause. I used the checkout's existing generated WASM, policy assets and extension build.

I used disposable accounts, local in-memory MongoDB, a local mail test double and Chromium. The unavailable breach check, interrupted logout and verification outage were simulated locally. The extension consequence in finding 1 comes from its documented pin behavior. I did not independently reproduce the post-reset extension refusal.

The review did not cover live infrastructure, real mailbox delivery, physical phones, other browsers, external dependency advisories, or a line-by-line cryptographic audit. No application code or tests were changed.
