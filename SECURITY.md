# Security Policy

Keyveil is a security-critical component designed to hold and inject upstream credentials.
We take every security issue seriously.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Instead, report vulnerabilities privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`)
or by emailing the maintainers directly. Please include:

- Affected version or commit SHA
- Minimal reproduction steps or failing test case
- Potential impact (e.g. secret leakage, auth bypass, SSRF, DoS)

We aim to acknowledge reports within 48 hours and release a fix as quickly as possible.

## Security Guarantees

See [docs/security.md](docs/security.md) for the full threat model, cryptographic guarantees,
and production hardening checklist.
