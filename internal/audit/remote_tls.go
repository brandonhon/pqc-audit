package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// tlsTarget is a TLS server to probe.
type tlsTarget struct {
	host, addr string
	timeout    time.Duration
	starttls   string // smtp, imap, pop3, ftp, postgres, ldap; empty for direct TLS
}

// setupError is a failure before the TLS handshake: the connection or the
// STARTTLS preamble. It says nothing about which TLS settings the server
// accepts.
type setupError struct{ err error }

func (e setupError) Error() string { return e.err.Error() }
func (e setupError) Unwrap() error { return e.err }

// handshake connects with cfg and returns the negotiated state.
func (t tlsTarget) handshake(ctx context.Context, cfg *tls.Config) (*tls.ConnectionState, error) {
	cfg.ServerName = t.host
	if _, err := netip.ParseAddr(t.host); err == nil { // an IP address, maybe with a zone: no SNI
		cfg.ServerName = ""
	}
	cfg.InsecureSkipVerify = true // the chain is verified separately, so a bad chain still gets a full report
	timeout := t.timeout
	if timeout == 0 {
		timeout = dialTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, setupError{err}
	}
	defer func() { _ = raw.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	if t.starttls != "" {
		if err := startTLS(raw, t.starttls); err != nil {
			return nil, setupError{err}
		}
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := c.ConnectionState()
	return &st, nil
}

// untested reports whether a probe failed without the server answering the
// TLS handshake: the connection failed, STARTTLS failed, or it timed out.
func untested(err error) bool {
	var se setupError
	var ne net.Error
	return errors.As(err, &se) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

// accepts runs one probe. ok is whether the server agreed to cfg. tested is
// false when the probe got no TLS answer, even after one retry; then ok
// means nothing. A server that limits connections per address can make
// single probes fail like this, and that must not read as "not supported".
func (t tlsTarget) accepts(ctx context.Context, cfg *tls.Config) (st *tls.ConnectionState, ok, tested bool) {
	for try := 0; try < 2 && ctx.Err() == nil; try++ {
		st, err := t.handshake(ctx, cfg.Clone())
		if err == nil {
			return st, true, true
		}
		if !untested(err) {
			return nil, false, true
		}
	}
	return nil, false, false
}

// couldNotTest reports the probes that got no answer.
func (p *tlsProbe) couldNotTest(r *Reporter, what []string) {
	if len(what) > 0 {
		r.Review("Could not finish every TLS check", p.where+" (no answer when testing "+strings.Join(what, ", ")+")",
			"Run the scan again. The server or a firewall may limit how many connections one address can open.")
	}
}

// allSuites is every cipher suite Go knows, insecure ones included, so the
// probe can see what the server accepts.
func allSuites() []uint16 {
	return suitesWhere(func(*tls.CipherSuite) bool { return true })
}

// suitesWhere returns the cipher suites, insecure ones included, that pred
// accepts.
func suitesWhere(pred func(*tls.CipherSuite) bool) []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if pred(s) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// versionOnly offers exactly one TLS version.
func versionOnly(v uint16) *tls.Config {
	return &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: allSuites()}
}

// tlsProbe runs the TLS checks against one server, one step at a time.
type tlsProbe struct {
	t     tlsTarget
	where string
	base  *tls.ConnectionState // the first handshake; nil if it failed

	versionsSeen, groupsSeen []string // for the inventory
}

// asset records what the server offered, for the inventory export.
func (p *tlsProbe) asset(r *Reporter) {
	kx := p.groupsSeen
	if len(kx) == 0 {
		kx = []string{p.base.CurveID.String()}
	}
	r.Asset(Asset{Kind: "protocol", Protocol: "tls", Location: p.where, Versions: p.versionsSeen,
		KeyExchange: kx, Ciphers: []string{tls.CipherSuiteName(p.base.CipherSuite)}})
}

// connect makes the first handshake, whose state the other steps use.
func (p *tlsProbe) connect(ctx context.Context) error {
	var err error
	p.base, err = p.t.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: allSuites()})
	return err
}

// versions tries each TLS version alone to see which the server accepts.
func (p *tlsProbe) versions(ctx context.Context, r *Reporter) {
	supports := map[uint16]bool{}
	tested := map[uint16]bool{p.base.Version: true} // the first handshake already used one
	supports[p.base.Version] = true
	var untried []string
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		if !tested[v] {
			_, ok, t := p.t.accepts(ctx, versionOnly(v))
			if !t {
				untried = append(untried, tls.VersionName(v))
				continue
			}
			tested[v], supports[v] = true, ok
		}
		if supports[v] {
			p.versionsSeen = append(p.versionsSeen, tls.VersionName(v))
		}
	}
	if ctx.Err() != nil {
		return
	}
	var old []string
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if supports[v] {
			old = append(old, tls.VersionName(v))
		}
	}
	if len(old) > 0 {
		r.Fix("Old TLS versions accepted", p.where+": "+strings.Join(old, ", "),
			"Turn off TLS 1.0 and 1.1 on the server. Allow TLS 1.3, plus 1.2 only while clients still need it.")
	}
	switch {
	case !tested[tls.VersionTLS13]:
	case !supports[tls.VersionTLS13]:
		r.Fix("TLS 1.3 is not supported", p.where,
			"Turn on TLS 1.3 on the server or load balancer. NSA calls for TLS 1.3 with post-quantum key exchange.")
	case supports[tls.VersionTLS12]:
		r.Plan("TLS 1.2 still accepted", p.where,
			"Turn TLS 1.2 off once your clients no longer need it.")
	case tested[tls.VersionTLS12]:
		r.Pass(p.where + " accepts only TLS 1.3")
	}
	p.couldNotTest(r, untried)
}

// pqGroups are the hybrid post-quantum TLS groups.
var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// pq offers each post-quantum hybrid group alone; a server that accepts
// it supports it.
func (p *tlsProbe) pq(ctx context.Context, r *Reporter) {
	ok, tested := map[tls.CurveID]bool{}, map[tls.CurveID]bool{}
	var have, untried []string
	for _, g := range pqGroups {
		st, accepted, t := p.t.accepts(ctx, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}})
		if !t {
			untried = append(untried, g.String())
			continue
		}
		tested[g] = true
		if accepted && st.CurveID == g {
			ok[g] = true
			have = append(have, g.String())
			p.groupsSeen = append(p.groupsSeen, g.String())
		}
	}
	if ctx.Err() != nil {
		return
	}
	switch {
	case len(have) == 0 && len(untried) == 0:
		r.Fix("No post-quantum key exchange", p.where+" (negotiated "+p.base.CurveID.String()+")",
			"Enable the hybrid groups X25519MLKEM768 and SecP384r1MLKEM1024. They need OpenSSL 3.5+, BoringSSL or Go 1.24+; on a CDN, turn on its post-quantum setting.")
	case len(have) == 0:
	case ok[tls.SecP384r1MLKEM1024]:
		r.Pass(p.where + " supports CNSA 2.0 key exchange (" + strings.Join(have, ", ") + ")")
	default:
		r.Pass(p.where + " supports post-quantum key exchange (" + strings.Join(have, ", ") + ")")
		if tested[tls.SecP384r1MLKEM1024] {
			r.Plan("Post-quantum key exchange below the CNSA 2.0 level", p.where+" ("+strings.Join(have, ", ")+")",
				"Also enable SecP384r1MLKEM1024 when your TLS stack supports it (OpenSSL 3.5+, Go 1.26+).")
		}
	}
	// The first handshake offered X25519MLKEM768 and X25519, as browsers
	// do. A server that picked X25519 gives real clients classical key
	// exchange even though it supports the hybrid.
	if ok[tls.X25519MLKEM768] && p.base.Version == tls.VersionTLS13 && !slices.Contains(pqGroups, p.base.CurveID) {
		r.Review("Post-quantum key exchange is enabled but not preferred", p.where+" (negotiated "+p.base.CurveID.String()+")",
			"Put the hybrid groups first in the server's group list, for example Groups X25519MLKEM768:X25519 in OpenSSL.")
	}
	p.couldNotTest(r, untried)
}

// ciphers checks which weak TLS 1.2 suites the server still accepts.
func (p *tlsProbe) ciphers(ctx context.Context, r *Reporter) {
	var untried []string
	tls12 := func(what string, ids []uint16) bool {
		if len(ids) == 0 {
			return false
		}
		_, ok, tested := p.t.accepts(ctx, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: ids})
		if !tested {
			untried = append(untried, what)
		}
		return ok
	}
	broken := suitesWhere(func(s *tls.CipherSuite) bool {
		return strings.Contains(s.Name, "RC4") || strings.Contains(s.Name, "3DES")
	})
	if tls12("RC4 and 3DES", broken) {
		r.Fix("Broken ciphers accepted (RC4 or 3DES)", p.where, "Remove RC4 and 3DES cipher suites from the server's TLS settings.")
	}
	noFS := suitesWhere(func(s *tls.CipherSuite) bool { return strings.HasPrefix(s.Name, "TLS_RSA_") })
	if tls12("TLS_RSA_ suites", noFS) {
		r.Fix("Cipher suites without forward secrecy accepted", p.where,
			"Remove the TLS_RSA_* cipher suites from the server's TLS settings.")
	}
	cbc := suitesWhere(func(s *tls.CipherSuite) bool {
		return strings.HasPrefix(s.Name, "TLS_ECDHE_") && strings.Contains(s.Name, "CBC")
	})
	if tls12("CBC suites", cbc) {
		r.Review("CBC cipher suites accepted", p.where, "Prefer AEAD suites (AES-256-GCM, ChaCha20-Poly1305) and remove the CBC ones.")
	}
	if ctx.Err() != nil {
		return
	}
	r.Pass("Negotiated " + tls.CipherSuiteName(p.base.CipherSuite) + " with " + p.where)
	p.couldNotTest(r, untried)
}

// cert rates the server's certificate. verify also checks the chain and
// name, which is meaningless for a local service reached as 127.0.0.1.
func (p *tlsProbe) cert(ctx context.Context, r *Reporter, verify bool) {
	if len(p.base.PeerCertificates) == 0 {
		r.Review("Server sent no certificate", p.where, "Check the server's TLS setup.")
		return
	}
	p.asset(r)
	leaf := p.base.PeerCertificates[0]
	reportCert(r, leaf, p.where)
	// A server can hold an ECDSA and an RSA certificate and pick one by
	// what the client offers. Ask for each kind, so both get rated.
	seen := map[string]bool{string(leaf.Raw): true}
	for _, kind := range []string{"ECDSA", "RSA"} {
		ids := suitesWhere(func(s *tls.CipherSuite) bool { return strings.HasPrefix(s.Name, "TLS_ECDHE_"+kind+"_") })
		st, ok, _ := p.t.accepts(ctx, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: ids})
		if ok && len(st.PeerCertificates) > 0 && !seen[string(st.PeerCertificates[0].Raw)] {
			seen[string(st.PeerCertificates[0].Raw)] = true
			reportCert(r, st.PeerCertificates[0], p.where)
		}
	}
	if verify {
		inter := x509.NewCertPool()
		for _, c := range p.base.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		host, _, _ := strings.Cut(p.t.host, "%") // an IPv6 zone is not part of the name
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter}); err != nil {
			r.Review("Certificate is not trusted", p.where+" ("+err.Error()+")",
				"Fix the chain or the name on the certificate, unless this is an internal server with a private CA.")
		} else {
			r.Pass("Certificate chain for " + p.where + " is trusted")
		}
	}
	for _, c := range p.base.PeerCertificates[1:] {
		if k := CryptoKeyInfo(c.PublicKey); k.Rate() == Fix {
			r.Review("Weak key in the certificate chain", fmt.Sprintf("%s: %s (%s)", p.where, c.Subject.CommonName, k),
				"This comes from the CA. Choose a CA chain with P-384 or RSA 3072+ keys if one is offered.")
		}
	}
}

// TLSChecks probes a remote TLS server: a website (port 443 by default),
// or a STARTTLS service given as smtp://, imap://, postgres:// and so on.
func TLSChecks(target string) ([]Check, string, error) {
	host, port, proto, err := tlsTargetFrom(target)
	if err != nil {
		return nil, "", err
	}
	p := &tlsProbe{t: tlsTarget{host: host, addr: net.JoinHostPort(host, port), starttls: proto}, where: displayTarget(host, port, proto)}
	needConn := func(f func(context.Context, *Reporter)) func(context.Context, *Reporter) {
		return func(ctx context.Context, r *Reporter) {
			if p.base == nil {
				r.Note("Skipped: could not connect.")
				return
			}
			f(ctx, r)
		}
	}
	return []Check{
		{"connect", "Connect", func(ctx context.Context, r *Reporter) {
			err := p.connect(ctx)
			switch {
			case err == nil:
			case ctx.Err() != nil:
				return // stopped: not a finding about the server
			case errors.Is(err, errNoTLS):
				r.Fix("Server does not offer TLS", p.where+" ("+err.Error()+")",
					"Turn on TLS for this service (STARTTLS) and require it, so passwords and data are never sent in the clear.")
				return
			default:
				r.Review("Could not connect over TLS", p.where+" ("+err.Error()+")",
					"Check the address and port. The scan needs a TLS service: a website on port 443, or a mail or database server\n"+
						"given as smtp://, imap://, pop3://, ftp://, postgres:// or ldap://.")
				return
			}
			r.Note(fmt.Sprintf("Connected with %s, %s, %s.", tls.VersionName(p.base.Version), p.base.CurveID, tls.CipherSuiteName(p.base.CipherSuite)))
		}},
		{"versions", "Protocol versions", needConn(p.versions)},
		{"pq", "Post-quantum key exchange", needConn(p.pq)},
		{"ciphers", "Cipher suites", needConn(p.ciphers)},
		{"cert", "Certificate", needConn(func(ctx context.Context, r *Reporter) { p.cert(ctx, r, true) })},
	}, p.where, nil
}
