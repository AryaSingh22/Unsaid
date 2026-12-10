# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ security fixes |
| < 0.1 (unreleased commits) | ❌ |

Unsaid is pre-1.0. It has had internal design and code reviews (`docs/reviews/`) and a ProVerif
model (`formal/`), but **no third-party audit**. Fixes land on `main` and ship as a 0.1.x patch
release. Before 1.0, a fix may change an API, a stored-record format or the protocol version if
that is the only safe fix; the advisory says so.

## Reporting a vulnerability

Please **do not** open a public issue, discussion or pull request.

Report privately through GitHub: **Security → Report a vulnerability** on
<https://github.com/AryaSingh22/Unsaid> (a private security advisory). Only the maintainers can
read it.

Please include:
- the affected component: crate or npm package and its version, or the commit;
- what an attacker can do, and under which mode and deployment (SPEC §2.2 lists the modes);
- steps to reproduce or a proof of concept, if you have one.

Do not include real users' passwords or data. A throwaway account is enough.

## What happens next

| Step | Target |
|---|---|
| Acknowledgement | within 7 days |
| First assessment (accepted or not, severity) | within 14 days |
| Fix released, or a mitigation published | within 90 days of the report |
| Public advisory | when the fix ships, or at 90 days, whichever comes first |

We keep you updated in the advisory thread. If a fix needs longer than 90 days, we agree the
disclosure date with you. If a vulnerability is already being exploited, or is public, we may
publish a mitigation sooner.

Advisories are published as GitHub Security Advisories on this repository, which also request a
CVE where one applies. For the crates (`unsaid-core`, `unsaid-server`, `unsaid-opaque`) we also
file a RustSec advisory. You are credited in the advisory and in `CHANGELOG.md` unless you ask
not to be.

## Scope

In scope: the crates under `crates/`, the seven npm packages (`@unsaid/wasm`, `@unsaid/client`,
`@unsaid/server`, `@unsaid/react` and `passport-unsaid` under `packages/`, `@unsaid/policy-circuit`
in `circuits/policy-js`, `@unsaid/blocklist` in `tools/blocklist`), the WASM bindings, the browser
extension (`extension/`), the policy circuit (`circuits/`), the release artifacts and their
published hashes, and the protocol itself (SPEC.md, `docs/protocol.md`).

Out of scope:
- limits that `docs/security.md` already documents, such as offline guessing once a Mode 1/2
  verifier leaks, or a server that changes the page it serves (SPEC §2.3, §2.4);
- the attack lab (`apps/demo`, `/lab`) doing what it demonstrates: it is insecure on purpose
  (legacy bcrypt login, the `insecure-demo` nonce reuse, the phishing page): deploy it only as a lab with throwaway passwords, never as a real login;
- denial of service by request volume alone, and findings that need a compromised client device
  or browser.

`docs/threat-model.md` gives the reasoning behind these limits.

## Verifying a release

Each release lists SHA-256 hashes and SRI strings for its bundles. Anyone can rebuild them and
compare (`docs/release.md`, `docs/reproducible-builds.md`). Release tags are signed. A mismatch
between a published artifact and a rebuild of its tag is a security issue: please report it as
above.
