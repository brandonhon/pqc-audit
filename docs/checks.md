# What PQC Audit checks

Every finding is rated against NSA's guidance: CNSA 2.0 is the target, and
CNSA 1.0 is the minimum until then.

| Rating | Meaning |
|---|---|
| Must fix | Below CNSA 1.0 (DSA, RSA under 3072 bits, ECDSA P-224 or P-256, SHA-1), TLS 1.0/1.1, a service with no TLS at all, or no post-quantum key exchange ("harvest now, decrypt later") |
| Should review | Post-quantum is on but not preferred or not ML-KEM, or something couldn't be checked |
| Plan for later | Fine today but quantum-vulnerable: RSA 3072+, P-384, Ed25519, a TLS 1.2 fallback |
| Passed | Meets the guidance. Post-quantum keys such as OpenSSH's `mldsa44-ed25519` pass |

When a check can't finish (a file it can't read, a server that stops
answering), it says so instead of passing.

## This computer

Run as root or administrator to include `sshd -T` and every user's files.
Without that, the audit checks what your account can read and lists what it
skipped.

| Check | What it looks at |
|---|---|
| OpenSSH version | Whether it has ML-KEM (OpenSSH 9.9 or newer; the default from 10.0) |
| SSH server | `sshd -T` as root, otherwise `sshd_config` with its `Include` files and `Match` blocks: key exchange, host key and public key algorithms, ciphers, MACs, host keys and `TrustedUserCAKeys`. Settings left out are judged by the installed OpenSSH version's defaults |
| SSH client | `ssh -G` for the defaults and for each `Host` in `~/.ssh/config`, including which keys each host uses |
| SSH keys and known hosts | Keys in `~/.ssh` and wherever `IdentityFile` points, `authorized_keys` (including `AuthorizedKeysFile` with `%u`/`%h`), keys loaded in `ssh-agent`, and servers in `known_hosts` with weak host keys |
| Git | `core.sshCommand`, SSH commit signing and remotes, in your global config (with its includes) and in every repository under your home folder |
| Git servers (optional) | Connects to the SSH servers your remotes point at and reads their key exchange offer |
| TLS libraries and runtimes | OpenSSL, the TLS library Python, Node and curl actually use, Java (ML-KEM in JDK 24+ and `jdk.tls.disabledAlgorithms`), the RHEL/Fedora crypto policy and Windows Schannel |
| Server TLS settings | Protocol versions, group lists that turn ML-KEM off, and certificates for nginx, Apache, HAProxy, Caddy, Traefik, Postfix, Dovecot, PostgreSQL and MySQL/MariaDB. Disabled sites and backup files are skipped |
| Listening TLS services | Every listening TCP port that answers TLS gets the full website check below. Each finding names the program behind the port: its systemd service or Docker container on Linux, its Windows service on Windows |
| VPN and IPsec | WireGuard peers without a preshared key, strongSwan and Libreswan proposals (weak DH, DES/3DES/MD5, no ML-KEM), and OpenVPN versions, groups, ciphers, HMAC and static-key mode |
| Certificates and keys on disk | `/etc/ssl/private`, `/etc/pki/tls`, Let's Encrypt, Kubernetes/k3s, Docker, IPsec and libvirt, `~/.docker`, kubeconfig client certificates, the Windows certificate store and macOS keychains |
| Package and firmware signing | APT and RPM repository signing keys and subkeys, UEFI Secure Boot `db` and Machine Owner Keys |
| GPG | Your secret keys and their algorithms |
| age and SOPS | age identities (classical X25519 or post-quantum) and `.sops.yaml` files that encrypt to classical age recipients |
| Kerberos | `allow_weak_crypto` and DES, 3DES or RC4 encryption types in `krb5.conf` |

## SSH servers

PQC Audit reads the server's key exchange offer and host keys. It never logs
in. It rates the key exchange (post-quantum, ML-KEM, preferred), ciphers,
MACs, host key algorithms, host keys and the OpenSSH version.

## Websites and other TLS services

Give a host, `host:port` or URL. Mail and database servers use STARTTLS: write
`smtp://`, `submission://`, `imap://`, `pop3://`, `ftp://`, `postgres://` or
`ldap://`, or just use their standard port (25, 587, 143, 110, 21, 5432,
389). PQC Audit checks:

- TLS 1.0 through 1.3
- the hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024,
  and whether the server prefers them
- RC4, 3DES, non-forward-secret and CBC cipher suites
- each certificate's key, signature, expiry and chain (a server with both an
  ECDSA and an RSA certificate gets both checked)
- whether a mail or database server offers TLS at all
