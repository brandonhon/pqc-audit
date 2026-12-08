# Security policy

PQC Audit reads sensitive parts of a machine (SSH and TLS configuration,
keys, certificates) and connects to servers you choose to scan, so security
reports are welcome.

## How PQC Audit protects your machine

- **The page is private.** The app listens on this computer only
  (loopback), and its API needs a random token. The browser gets the token
  by trading a one-time code, which it reads from a file only you can read,
  so neither appears in any program's command line. Requests for any other
  host name are refused (this stops DNS rebinding), and a strict content
  security policy keeps the page from loading anything from elsewhere.
- **Nothing leaves the machine** except connections to the servers you
  choose to scan, and to your git servers if you turn that option on. There
  is no telemetry. SSH servers are never logged in to.
- **It only reads.** It changes no settings and no files. Reports you save
  with `-o` are readable only by you.
- **Running as root or administrator** is how it sees every user's keys,
  so it is careful with files and programs those users control:
  - It only runs programs that only administrators can change (in
    root-owned folders, or under Windows and Program Files). Others are
    skipped, with a note.
  - Programs that read a user's own config, such as `gpg` and `ssh -G`,
    run as that user (the one who ran `sudo`), not as root.
  - Programs run from the root folder, and Python runs isolated, so
    nothing in the current folder is loaded.
  - Files in users' homes are read without waiting on pipes or devices
    and only up to 4 MB, so a planted file can't hang or crash the audit.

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
- Reading or sending data beyond what [the checks](docs/checks.md) need.
- Anything that lets another user on the machine run code as root through
  an audit, or hang or crash it.
- Text from scanned servers (banners, certificate names) reaching a
  browser or terminal in a way that runs as code or markup.
- A wrong result that hides a real weakness (a false "passed").

Out of scope: findings in the systems you scan; those are what the tool
reports.
