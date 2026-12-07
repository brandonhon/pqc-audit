# pqc-audit

Finds the cryptography a quantum computer will break, on this computer, an SSH
server or a website, and says exactly what to change.

It follows NSA's December 2026 advisory to move national security systems to
post-quantum cryptography now (CNSA 2.0), with CNSA 1.0 as the interim floor.
It is a single binary for Linux, macOS and Windows that opens in your browser.
Results stream in as each check finishes.

```sh
make build && ./dist/pqc-audit       # opens your browser
sudo ./dist/pqc-audit -no-browser    # as root: also sshd -T and every user's keys
```

Stop it with **Quit** in the page or Ctrl+C in the terminal.

Over SSH on a headless server, use `-no-browser` and forward the port:
`ssh -L 7720:127.0.0.1:7720 server`, then open the private link it prints.

| Flag | Meaning |
|---|---|
| `-no-browser` | Print the private link instead of opening a browser |
| `-addr 127.0.0.1:7720` | Loopback address. If the default port is busy, another one is picked |
| `-version` | Print the version |

`make help` lists the build, test and cross-compile targets.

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
| Listening TLS services | Every listening TCP port (`ss`, `/proc/net/tcp`, `lsof` or `netstat`). Ports that answer TLS get the full website check |
| VPN and IPsec | WireGuard peers without a `PresharedKey` (wg-quick and NetworkManager), strongSwan/Libreswan proposals (weak DH, DES/3DES/MD5, no ML-KEM), OpenVPN TLS versions, groups, ciphers, HMAC and static-key mode |
| Certificates and keys on disk | `/etc/ssl/private`, `/etc/pki/tls`, Let's Encrypt, Kubernetes/k3s PKI, Docker, IPsec and libvirt certificates and keys, `~/.docker`, kubeconfig client certificates, the Windows certificate store and macOS keychains |
| Package and firmware signing | APT and RPM repository signing keys, and UEFI Secure Boot `db` and Machine Owner Keys (read from efivars on Linux, `Get-SecureBootUEFI` on Windows) |
| GPG | Secret keys and their algorithms |
| Kerberos | `allow_weak_crypto` and DES, 3DES or RC4 encryption types in `krb5.conf` |

**SSH server (remote).** It reads the server's key exchange offer and host
keys. It never logs in.

**Website (remote).** It checks:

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
