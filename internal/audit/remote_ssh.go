package audit

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// dialTimeout bounds each connection to a remote server.
const dialTimeout = 8 * time.Second

// ParseTarget turns "host", "host:port", "user@host:port", "[::1]:22" or a
// URL into host and port, using defPort when none is given.
func ParseTarget(s, defPort string) (string, string, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("%q is not a valid address", s)
		}
		s = u.Host
	} else {
		s, _, _ = strings.Cut(s, "/")
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), defPort
	}
	if host == "" || strings.ContainsAny(host, " \t/\\") {
		return "", "", fmt.Errorf("%q is not a valid host name", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("%q is not a valid port", port)
	}
	return host, port, nil
}

// kexInit is a server's SSH_MSG_KEXINIT: everything it is willing to use.
type kexInit struct {
	banner                      string
	kex, hostKey, ciphers, macs []string
}

// readKexInit connects, swaps version banners and reads the server's
// algorithm lists. No login is attempted.
func readKexInit(ctx context.Context, addr string) (*kexInit, error) {
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	if _, err := io.WriteString(conn, "SSH-2.0-pqc_audit\r\n"); err != nil {
		return nil, err
	}
	return parseKexInit(bufio.NewReader(conn))
}

// parseKexInit reads the server's banner and its first, unencrypted
// packet (SSH_MSG_KEXINIT, RFC 4253 section 7.1).
func parseKexInit(br *bufio.Reader) (*kexInit, error) {
	k := &kexInit{}
	for i := 0; ; i++ {
		line, err := readLine(br)
		if err != nil {
			return nil, errors.New("no SSH banner (is this an SSH server?)")
		}
		if strings.HasPrefix(line, "SSH-") {
			k.banner = strings.TrimSpace(line)
			break
		}
		if i > 20 {
			return nil, errors.New("no SSH banner (is this an SSH server?)")
		}
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading key exchange: %w", err)
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if plen < 1+16+1 || plen > 256<<10 || pad >= int(plen) {
		return nil, errors.New("bad key exchange packet")
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, fmt.Errorf("reading key exchange: %w", err)
	}
	payload := body[:len(body)-pad]
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT
		return nil, errors.New("server did not start key exchange")
	}
	w := wire(payload[17:])
	lists := make([][]string, 6)
	for i := range lists {
		s, ok := w.str()
		if !ok {
			return nil, errors.New("bad key exchange packet")
		}
		lists[i] = splitList(string(s))
	}
	k.kex, k.hostKey, k.ciphers, k.macs = lists[0], lists[1], lists[3], lists[5] // server-to-client
	return k, nil
}

// hostKeyFor fetches the server's host key for one algorithm.
func hostKeyFor(ctx context.Context, addr, alg string) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	stop := errors.New("got host key")
	// Offer every algorithm, insecure ones too: old servers, the likeliest
	// to have weak host keys, often offer nothing else.
	sup, old := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	cfg := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: slices.Concat(sup.KeyExchanges, old.KeyExchanges),
			Ciphers:      slices.Concat(sup.Ciphers, old.Ciphers),
			MACs:         slices.Concat(sup.MACs, old.MACs),
		},
		User:              "pqc-audit",
		HostKeyAlgorithms: []string{alg},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			got = k
			return stop
		},
		Timeout: dialTimeout,
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if got != nil {
		return got, nil
	}
	return nil, err
}

// SSHChecks probes a remote SSH server.
func SSHChecks(target string) ([]Check, string, error) {
	host, port, err := ParseTarget(target, "22")
	if err != nil {
		return nil, "", err
	}
	addr := net.JoinHostPort(host, port)
	where := addr
	var ki *kexInit
	server := func(f func(context.Context, *Reporter)) func(context.Context, *Reporter) {
		return func(ctx context.Context, r *Reporter) {
			if ki == nil {
				r.Note("Skipped: could not connect.")
				return
			}
			f(ctx, r)
		}
	}
	onServer := "On that server, set this in sshd_config, then reload sshd:"
	scope := algScope{who: "remote server", where: where, howTo: onServer}

	return []Check{
		{"connect", "Connect and read the server's offer", func(ctx context.Context, r *Reporter) {
			ki, err = readKexInit(ctx, addr)
			if err != nil && ctx.Err() != nil {
				return // stopped: not a finding about the server
			}
			if err != nil {
				r.Review("Could not reach the SSH server", where+" ("+err.Error()+")",
					"Check the host name, port and firewall, then scan again.")
				return
			}
			r.Note("Server version: " + ki.banner)
			checkOpenSSHVersion(r, where, ki.banner, " on that server")
		}},
		{"kex", "Key exchange", server(func(_ context.Context, r *Reporter) {
			s := scope
			s.howTo = "On that server, upgrade OpenSSH to 9.9+ and set in sshd_config (for a hosted service, ask the vendor):"
			checkKex(r, s, strings.Join(ki.kex, ","))
			r.Asset(Asset{Kind: "protocol", Protocol: "ssh", Location: where, Versions: []string{ki.banner},
				KeyExchange: ki.kex, Ciphers: append(append([]string{}, ki.ciphers...), ki.macs...)})
		})},
		{"ciphers", "Ciphers and MACs", server(func(_ context.Context, r *Reporter) {
			checkCiphers(r, scope, strings.Join(ki.ciphers, ","))
			checkMACs(r, scope, strings.Join(ki.macs, ","))
		})},
		{"hostkeys", "Host keys", server(func(ctx context.Context, r *Reporter) {
			if hasAlg(strings.Join(ki.hostKey, ","), "ssh-rsa") {
				r.Fix("Remote server signs with RSA SHA-1 (ssh-rsa)", where,
					"On that server, upgrade OpenSSH to 8.8+ or remove ssh-rsa from HostKeyAlgorithms.")
			}
			// One probe per key: RSA is offered under several signature names.
			fetched := map[string]bool{}
			for _, alg := range ki.hostKey {
				if strings.Contains(alg, "-cert-v01@") {
					continue // a certificate wraps one of the plain keys, which are rated
				}
				fam := alg
				if strings.HasPrefix(alg, "rsa-sha2-") || alg == "ssh-rsa" {
					fam = "rsa"
				}
				if fetched[fam] {
					continue
				}
				fetched[fam] = true
				k := sshKeyInfo(alg, nil)
				kw := where + " host key"
				if k.Family == "RSA" {
					pk, err := hostKeyFor(ctx, addr, alg)
					ck, ok := pk.(ssh.CryptoPublicKey)
					if ctx.Err() != nil {
						return
					}
					if err != nil || !ok {
						r.Review("Could not fetch the RSA host key", kw,
							"Check its size on the server: ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub (under 3072 bits is below CNSA 1.0).")
						continue
					}
					k = CryptoKeyInfo(ck.CryptoPublicKey())
				}
				kw += " (" + k.String() + ")"
				r.Asset(keyAsset(k, where, "ssh-host"))
				switch k.Rate() {
				case Fix:
					fix := "On that server, remove this host key's HostKey line from sshd_config and reload sshd."
					if k.Family == "RSA" {
						fix = "On that server, make a new key (ssh-keygen -t rsa -b 4096 -N '' -f /etc/ssh/ssh_host_rsa_key) and reload sshd. Clients will see a host key change warning."
					}
					r.Fix("Remote server uses a weak host key", kw, fix)
				case Plan:
					r.Plan(planKeysTitle, kw, "Nothing to do yet unless the server's OpenSSH offers a post-quantum host key type (mldsa44-ed25519). Keep it on the migration list.")
				case Pass:
					r.Pass(kw + " is post-quantum")
				default:
					r.Review("Unrecognized host key type", kw, "Check what this key type is.")
				}
			}
		})},
	}, addr, nil
}
