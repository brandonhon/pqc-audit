package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

type tlsTarget struct {
	host, addr string
}

// handshake connects with cfg and returns the negotiated state.
func (t tlsTarget) handshake(ctx context.Context, cfg *tls.Config) (*tls.ConnectionState, error) {
	cfg.ServerName = t.host
	if net.ParseIP(t.host) != nil {
		cfg.ServerName = ""
	}
	cfg.InsecureSkipVerify = true // the chain is verified separately, so a bad chain still gets a full report
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	st := c.(*tls.Conn).ConnectionState()
	return &st, nil
}

func allSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func suitesWhere(pred func(*tls.CipherSuite) bool) []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if pred(s) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

func versionOnly(v uint16) *tls.Config {
	return &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: allSuites()}
}

// TLSChecks probes a remote TLS server (a website, by default on port 443).
func TLSChecks(target string) ([]Check, string, error) {
	host, port, err := ParseTarget(target, "443")
	if err != nil {
		return nil, "", err
	}
	t := tlsTarget{host: host, addr: net.JoinHostPort(host, port)}
	where := t.addr
	if port == "443" {
		where = host
	}
	var base *tls.ConnectionState
	needConn := func(f func(context.Context, *Reporter)) func(context.Context, *Reporter) {
		return func(ctx context.Context, r *Reporter) {
			if base == nil {
				r.Note("Skipped: could not connect.")
				return
			}
			f(ctx, r)
		}
	}
	const tls13Fix = "Turn on TLS 1.3 on the server or load balancer. NSA calls for TLS 1.3 with post-quantum key exchange."

	return []Check{
		{"connect", "Connect", func(ctx context.Context, r *Reporter) {
			base, err = t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuites()})
			if err != nil {
				r.Review("Could not connect over TLS", where+" ("+err.Error()+")",
					"Check the address and port. The scan needs a TLS service, such as a website on port 443.")
				return
			}
			r.Note(fmt.Sprintf("Connected with %s, %s, %s.", tls.VersionName(base.Version), base.CurveID, tls.CipherSuiteName(base.CipherSuite)))
		}},
		{"versions", "Protocol versions", needConn(func(ctx context.Context, r *Reporter) {
			supports := map[uint16]bool{}
			for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
				if _, err := t.handshake(ctx, versionOnly(v)); err == nil {
					supports[v] = true
				}
			}
			var old []string
			for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
				if supports[v] {
					old = append(old, tls.VersionName(v))
				}
			}
			if len(old) > 0 {
				r.Fix("Old TLS versions accepted", where+": "+strings.Join(old, ", "),
					"Turn off TLS 1.0 and 1.1 on the server. Allow TLS 1.3, plus 1.2 only while clients still need it.")
			}
			switch {
			case !supports[tls.VersionTLS13]:
				r.Fix("TLS 1.3 is not supported", where, tls13Fix)
			case supports[tls.VersionTLS12]:
				r.Plan("TLS 1.2 still accepted", where,
					"TLS 1.2 has no post-quantum key exchange, so older clients fall back to classical crypto. Turn it off once your clients allow.")
			default:
				r.Pass(where + " accepts only TLS 1.3")
			}
		})},
		{"pq", "Post-quantum key exchange", needConn(func(ctx context.Context, r *Reporter) {
			ok := map[tls.CurveID]bool{}
			for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
				st, err := t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}})
				if err == nil && st.CurveID == g {
					ok[g] = true
				}
			}
			var have []string
			for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
				if ok[g] {
					have = append(have, g.String())
				}
			}
			switch {
			case len(have) == 0:
				r.Fix("No post-quantum key exchange", where+" (negotiated "+base.CurveID.String()+")",
					"Traffic recorded today could be decrypted once a large quantum computer exists (\"harvest now, decrypt later\").\n"+
						"Enable the hybrid groups X25519MLKEM768 and SecP384r1MLKEM1024 (OpenSSL 3.5+, BoringSSL, Go 1.24+, or your CDN's post-quantum setting).")
			case !ok[tls.SecP384r1MLKEM1024]:
				r.Pass(where + " supports post-quantum key exchange (" + strings.Join(have, ", ") + ")")
				r.Plan("Post-quantum key exchange below the CNSA 2.0 level", where+" ("+strings.Join(have, ", ")+")",
					"CNSA 2.0 calls for ML-KEM-1024. Also enable SecP384r1MLKEM1024 when your TLS stack supports it (OpenSSL 3.5+, Go 1.26+).")
			default:
				r.Pass(where + " supports CNSA 2.0 key exchange (" + strings.Join(have, ", ") + ")")
			}
		})},
		{"ciphers", "Cipher suites", needConn(func(ctx context.Context, r *Reporter) {
			tls12 := func(ids []uint16) bool {
				if len(ids) == 0 {
					return false
				}
				_, err := t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: ids})
				return err == nil
			}
			broken := suitesWhere(func(s *tls.CipherSuite) bool {
				return strings.Contains(s.Name, "RC4") || strings.Contains(s.Name, "3DES")
			})
			if tls12(broken) {
				r.Fix("Broken ciphers accepted (RC4 or 3DES)", where, "Remove RC4 and 3DES cipher suites from the server's TLS settings.")
			}
			noFS := suitesWhere(func(s *tls.CipherSuite) bool { return strings.HasPrefix(s.Name, "TLS_RSA_") })
			if tls12(noFS) {
				r.Fix("Cipher suites without forward secrecy accepted", where,
					"Remove the TLS_RSA_* suites. With them, anyone who later gets the server's key can decrypt recorded traffic.")
			}
			cbc := suitesWhere(func(s *tls.CipherSuite) bool {
				return strings.HasPrefix(s.Name, "TLS_ECDHE_") && strings.Contains(s.Name, "CBC")
			})
			if tls12(cbc) {
				r.Review("CBC cipher suites accepted", where, "Prefer AEAD suites (AES-256-GCM, ChaCha20-Poly1305) and remove the CBC ones.")
			}
			r.Pass("Negotiated " + tls.CipherSuiteName(base.CipherSuite) + " with " + where)
		})},
		{"cert", "Certificate", needConn(func(_ context.Context, r *Reporter) {
			if len(base.PeerCertificates) == 0 {
				r.Review("Server sent no certificate", where, "Check the server's TLS setup.")
				return
			}
			leaf := base.PeerCertificates[0]
			reportCert(r, leaf, where)
			inter := x509.NewCertPool()
			for _, c := range base.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{DNSName: t.host, Intermediates: inter}); err != nil {
				r.Review("Certificate is not trusted", where+" ("+err.Error()+")",
					"Fix the chain or the name on the certificate, unless this is an internal server with a private CA.")
			} else {
				r.Pass("Certificate chain for " + where + " is trusted")
			}
			for _, c := range base.PeerCertificates[1:] {
				if k := CryptoKeyInfo(c.PublicKey); k.Rate() == Fix {
					r.Review("Weak key in the certificate chain", fmt.Sprintf("%s: %s (%s)", where, c.Subject.CommonName, k),
						"This comes from the CA. Choose a CA chain with P-384 or RSA 3072+ keys if one is offered.")
				}
			}
		})},
	}, where, nil
}
