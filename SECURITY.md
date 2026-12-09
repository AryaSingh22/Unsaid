# Security Policy

## Status
Unsaid is pre-alpha. No version is supported for production use yet, and the
protocol and wire formats may still change.

## Reporting a vulnerability
Please **do not** open a public issue. Report privately via GitHub's
"Report a vulnerability" (private security advisory) on this repository.

Include the affected component (crate/package and version or commit), a
description, and reproduction steps if you have them. We aim to acknowledge
reports within 7 days.

## Scope
`docs/security.md` lists what Unsaid does and does not protect and its known
limitations; `docs/threat-model.md` gives the reasoning. Limits documented there,
such as offline guessing once a Mode 1/2 verifier leaks, are known and out of scope.
