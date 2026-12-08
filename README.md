<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/icons/logo-stacked-on-dark.svg">
    <img src="assets/icons/logo-stacked.svg" alt="PQC Audit" height="150">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/brandonhon/pqc-audit/actions/workflows/ci.yml"><img src="https://github.com/brandonhon/pqc-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/brandonhon/pqc-audit/releases/latest"><img src="https://img.shields.io/github/v/release/brandonhon/pqc-audit" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://brandonhon.github.io/pqc-audit/"><img src="https://img.shields.io/badge/site-pqc--audit-3D4FD6" alt="Website"></a>
</p>

PQC Audit finds the cryptography a quantum computer will break, on your
computer, your SSH servers and your websites, and tells you exactly what to
change. It follows NSA's guidance to move to post-quantum cryptography now
(CNSA 2.0).

It's one program for Linux, macOS and Windows that opens in your browser.
Nothing is sent anywhere except to the servers you choose to scan.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="site/img/summary-light.webp">
    <img src="site/img/summary-dark.webp" alt="PQC Audit after scanning four test sites: 6 things to fix, 2 to review, 2 to plan for and 9 passed" width="800">
  </picture>
</p>

## Install

Download the file for your system from the
[latest release](https://github.com/brandonhon/pqc-audit/releases/latest),
or build it with Go:

```sh
go install github.com/brandonhon/pqc-audit@latest
```

The macOS and Windows downloads aren't signed yet; the
[website](https://brandonhon.github.io/pqc-audit/#install) shows how to open
them.

## Use

```sh
pqc-audit                       # opens the audit in your browser
sudo pqc-audit                  # also checks sshd and every user's keys
pqc-audit scan tls example.com  # runs in the terminal instead, for servers and CI
```

In the page, pick **This computer**, **SSH servers** or **Websites** and
press Run. Every finding says where it is, why it matters, who can fix it
and how. You can download the results as a PDF, CSV or JSON file.

Stop it with **Quit** in the page or Ctrl+C. `pqc-audit -help` lists the
options.

## What the results mean

| Rating | Meaning |
|---|---|
| **Must fix** | Broken or below NSA's current minimum (CNSA 1.0), old TLS, or no post-quantum key exchange |
| **Should review** | Post-quantum is on but not preferred or not ML-KEM, or something couldn't be checked |
| **Plan for later** | Fine today, but a quantum computer could break it (RSA 3072+, P-384, Ed25519) |
| **Passed** | Meets the guidance |

## More

- [What it checks](docs/checks.md)
- [Command line, report formats and exit codes](docs/command-line.md)
- [Security and privacy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

[Apache License 2.0](LICENSE)
