# Security policy

PQC Audit reads sensitive parts of a machine (SSH and TLS configuration,
keys, certificates) and connects to servers you choose to scan, so security
reports are welcome.

## Reporting a vulnerability

Please report privately through GitHub: on this repository, open
**Security → Report a vulnerability**. Don't open a public issue for a
vulnerability.

Include what you found, how to reproduce it, and the version
(`pqc-audit -version`). You should hear back within a week.

## Scope

In scope:

- The local web UI: it listens on loopback only, needs a random token, and
  refuses requests for any other Host name. Anything that gets around that
  is a vulnerability.
- Reading or sending data beyond what the README says the audit does.
- Text from scanned servers (banners, certificate names) reaching a
  browser or terminal in a way that runs as code or markup.
- A wrong result that hides a real weakness (a false "passed").

Out of scope: findings in the systems you scan; those are what the tool
reports.
