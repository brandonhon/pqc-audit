<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/icons/logo-on-dark.svg">
    <img src="assets/icons/logo.svg" alt="PQC Audit" height="56">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/brandonhon/pqc-audit/actions/workflows/ci.yml"><img src="https://github.com/brandonhon/pqc-audit/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://brandonhon.github.io/pqc-audit/"><img src="https://img.shields.io/badge/site-pqc--audit-3D4FD6" alt="Website"></a>
</p>

# PQC Audit

Finds the cryptography a quantum computer will break, on this computer, an SSH
server or a website, and says exactly what to change.

It follows NSA's December 2026 advisory to move national security systems to
post-quantum cryptography now (CNSA 2.0), with CNSA 1.0 as the interim floor.
It is a single binary for Linux, macOS and Windows that opens in your browser.
Results stream in as each check finishes.

## Install

Download the binary for your system from the
[latest release](https://github.com/brandonhon/pqc-audit/releases/latest)
(check it against `SHA256SUMS`), or build it with Go:

```sh
go install github.com/brandonhon/pqc-audit@latest
```

Or from a clone: `make build`, then run `./dist/pqc-audit`.

## Use

```sh
pqc-audit                       # opens your browser
sudo pqc-audit -no-browser      # as root: also sshd -T and every user's keys
pqc-audit scan tls example.com  # in the terminal, no browser
```

Stop it with **Quit** in the page or Ctrl+C in the terminal. It also quits by
itself five minutes after the last browser tab closes (`-idle-quit`).

In the page you can:

- scan several SSH servers or sites at once: separate them with spaces,
  commas or new lines, or load a list from a file;
- download the report as a PDF (to read or share), CSV (one row per place,
  for a spreadsheet) or JSON (everything, for other tools);
- compare with the last audit of the same targets: new problems are marked,
  and fixed ones are listed;
- after scanning several sites or servers, switch to **By site** for a grid
  of each target against the key requirements, worst first;
- see for each finding why it matters and who can fix it (you, the
  certificate authority, a package publisher, a vendor, or another server's
  admins), and filter the list by text;
- switch between the dark theme (the default) and a light one.

Over SSH on a headless server, use `-no-browser` and forward the port:
`ssh -L 7720:127.0.0.1:7720 server`, then open the private link it prints.

| Flag | Meaning |
|---|---|
| `-no-browser` | Print the private link instead of opening a browser |
| `-addr 127.0.0.1:7720` | Loopback address. If the default port is busy, another one is picked |
| `-idle-quit 5m` | Quit this long after the last browser tab closed (`0`: never) |
| `-version` | Print the version (or `pqc-audit version`) |

`pqc-audit -help` (or `pqc-audit help`) prints these options.

## Command line

`pqc-audit scan` runs an audit without the browser, for servers, cron,
Ansible or CI:

```sh
pqc-audit scan local                                  # this computer
sudo pqc-audit scan -format json -o audit.json local  # as root, saved as JSON
pqc-audit scan ssh git.example.com user@host:2222     # SSH servers
pqc-audit scan tls example.com smtp://mail.example.com postgres://db:5432
pqc-audit scan -f hosts.txt -format cbom -o inventory.cdx.json tls
```

| Flag | Meaning |
|---|---|
| `-format` | `text` (default), `pdf`, `csv`, `json`, `markdown` or `cbom` (CycloneDX 1.6 cryptography bill of materials). A PDF needs `-o` unless the output is redirected |
| `-o FILE` | Write the report to a file |
| `-f FILE` | Read more targets from a file, one per line (`-` for standard input; `#` starts a comment) |
| `-verbose` | Text format: also list passed checks and notes |
| `-git-remotes` | Local: also check the SSH servers your git remotes point at |
| `-parallel 4` | Remote targets scanned at once |
| `-no-color` | Text format: no colors |

`pqc-audit scan -help` (or `pqc-audit help scan`) prints these options with
examples.

Exit status: `0` nothing must be fixed, `1` something must be fixed, `2` usage
error, `3` a target could not be reached (and nothing must be fixed), `130`
stopped with Ctrl+C (the report is partial).

## What it checks

**This computer**

| Check | What it looks at |
|---|---|
| OpenSSH version | Is ML-KEM available (OpenSSH 9.9 or newer)? |
| SSH server | `sshd -T` as root, or `sshd_config` (with Include) otherwise: KexAlgorithms, PubkeyAccepted/HostKey algorithms, Ciphers, MACs, host keys, TrustedUserCAKeys. `Match` blocks are always read from the files |
| SSH client | `ssh -G` for the defaults and for each `Host` in `~/.ssh/config`, including which keys each Host uses |
| SSH keys and known hosts | `~/.ssh` keys, `IdentityFile` keys elsewhere, `AuthorizedKeysFile` wherever it points (including `%u`/`%h`), keys loaded in `ssh-agent`, and `known_hosts` servers with weak host keys. Every user is checked when run as root/admin |
| Git | `core.sshCommand`, SSH commit signing and remotes in global config and in every repository under your home folder |
| Git servers (opt-in) | Connects to the SSH servers your remotes point at, resolving `~/.ssh/config` aliases, and reads their key exchange offer |
| TLS libraries and runtimes | OpenSSL, plus the TLS library Python, Node and curl actually use. Java: ML-KEM (JDK 24+) and `jdk.tls.disabledAlgorithms`. Also the RHEL crypto policy and Windows Schannel switches |
| Server TLS settings | Protocol versions, group lists that turn ML-KEM off, and certificates for nginx, Apache, HAProxy, Caddy, Traefik, Postfix, Dovecot, PostgreSQL and MySQL/MariaDB. Debian `*-available` files that aren't enabled are skipped |
| Listening TLS services | Every listening TCP port (`ss`, `/proc/net/tcp`, `netstat` or `lsof`). Ports that answer TLS get the full website check, and each finding names the program behind the port: its systemd service or the Docker container it forwards to on Linux, its Windows service on Windows. Other users' programs need administrator rights to see |
| VPN and IPsec | WireGuard peers without a `PresharedKey` (wg-quick and NetworkManager), strongSwan/Libreswan proposals (weak DH, DES/3DES/MD5, no ML-KEM), OpenVPN TLS versions, groups, ciphers, HMAC and static-key mode |
| Certificates and keys on disk | `/etc/ssl/private`, `/etc/pki/tls`, Let's Encrypt, Kubernetes/k3s PKI, Docker, IPsec and libvirt certificates and keys, `~/.docker`, kubeconfig client certificates, the Windows certificate store and macOS keychains |
| Package and firmware signing | APT and RPM repository signing keys, and UEFI Secure Boot `db` and Machine Owner Keys (read from efivars on Linux, `Get-SecureBootUEFI` on Windows) |
| GPG | Secret keys and their algorithms |
| age and SOPS | age identities (X25519 versus post-quantum `age-keygen -pq` keys) and `.sops.yaml` files in your repositories that encrypt to classical age recipients |
| Kerberos | `allow_weak_crypto` and DES, 3DES or RC4 encryption types in `krb5.conf` |

**SSH server (remote).** It reads the server's key exchange offer and host
keys. It never logs in.

**Website (remote).** It accepts a host, `host:port` or URL. For mail and
databases it uses STARTTLS: give `smtp://`, `submission://`, `imap://`,
`pop3://`, `ftp://`, `postgres://` or `ldap://`, or just the standard port
(25, 587, 143, 110, 21, 5432, 389). It checks:

- TLS versions 1.0 through 1.3
- the hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
- RC4, 3DES, non-forward-secret and CBC suites
- the certificate's key, signature, expiry and chain

## Severity

| | Meaning |
|---|---|
| Must fix | Below CNSA 1.0 (DSA, RSA under 3072, ECDSA P-256, SHA-1), old TLS, or no post-quantum key exchange ("harvest now, decrypt later") |
| Should review | Post-quantum is on but not preferred, it isn't ML-KEM, or something couldn't be read |
| Plan for later | Fine today but quantum-vulnerable (RSA 3072+, P-384, Ed25519, TLS 1.2 fallback) |
| Passed | Meets the guidance |

Keys with a post-quantum algorithm, such as OpenSSH's `mldsa44-ed25519`, pass.

## Security

- It listens on loopback only.
- The API needs a random token. The browser gets it by trading a one-time
  launch code, so the token never appears in the launcher's arguments.
- It refuses requests whose Host isn't its own loopback address, which stops
  DNS rebinding.
- A strict CSP is set and the page loads nothing from outside.
- The only outbound connections are to the servers you choose to scan, and
  to your git servers if you turn that option on. The listening-services
  check connects only to this machine.

## Development

Icons for the app and a website (app icon, favicon, logos, severity icons)
are in `assets/icons/`; see its README.
The website is in `site/`: `make site-serve` previews it, and pushes to
`main` publish it to GitHub Pages.

`make help` lists the build, test and cross-compile targets. CI
(`.github/workflows/ci.yml`) runs the tests on Linux, macOS and Windows,
including the real local audit on each (`make smoke`).

## License

Apache License 2.0; see [LICENSE](LICENSE). Report security issues as
described in [SECURITY.md](SECURITY.md); contributions are welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md).
