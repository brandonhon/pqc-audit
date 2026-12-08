package audit

import (
	"bufio"
	"context"
	"crypto/dsa" //nolint:staticcheck // DSA keys must still be rated
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// tlsCert makes a self-signed certificate for a test server.
func tlsCert(t *testing.T, key any, pub any) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveTLS runs a TLS server with cfg and returns its address and listener.
func serveTLS(t *testing.T, cfg *tls.Config) (string, net.Listener) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String(), ln
}

func p384Cert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return tlsCert(t, k, &k.PublicKey)
}

// A server that stops answering after the first handshake must not be
// reported as supporting only TLS 1.3, or as lacking TLS 1.3.
func TestTLSProbeWithoutAnswerIsNotAConclusion(t *testing.T) {
	addr, ln := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p384Cert(t)}, MinVersion: tls.VersionTLS13})
	checks, _, err := TLSChecks(addr)
	if err != nil {
		t.Fatal(err)
	}
	var evs []Event
	r := reporter(&evs)
	checks[0].Run(context.Background(), r) // connect
	_ = ln.Close()                         // every later probe is refused
	checks[1].Run(context.Background(), r) // versions
	checks[2].Run(context.Background(), r) // post-quantum
	for _, e := range evs {
		if e.Type == "pass" && strings.Contains(e.Text, "only TLS 1.3") {
			t.Errorf("unanswered probes read as a pass: %s", e.Text)
		}
	}
	if hasTitle(evs, Fix, "TLS 1.3 is not supported") || hasTitle(evs, Fix, "No post-quantum") {
		t.Errorf("unanswered probes read as unsupported: %v", titles(evs, Fix))
	}
	if !hasTitle(evs, Review, "Could not finish every TLS check") {
		t.Errorf("unanswered probes not reported: %+v", evs)
	}
}

// A server that supports the hybrid group but picks X25519 when a client
// offers both gives real clients classical key exchange. Go's own server
// follows the client's order, so the first handshake's result is set here.
func TestTLSPostQuantumNotPreferred(t *testing.T) {
	addr, _ := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p384Cert(t)}, MinVersion: tls.VersionTLS13})
	p := &tlsProbe{t: tlsTarget{host: "127.0.0.1", addr: addr}, where: addr}
	if err := p.connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	var evs []Event
	p.base.CurveID = tls.X25519
	p.pq(context.Background(), reporter(&evs))
	if !hasTitle(evs, Review, "enabled but not preferred") {
		t.Errorf("not flagged: %v", titles(evs, Review))
	}
	evs = nil
	p.base.CurveID = tls.X25519MLKEM768
	p.pq(context.Background(), reporter(&evs))
	if hasTitle(evs, Review, "enabled but not preferred") {
		t.Error("flagged although the hybrid was chosen")
	}
}

// A server with an ECDSA and an RSA certificate gets both rated.
func TestTLSBothCertificatesRated(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	addr, _ := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{p384Cert(t), tlsCert(t, rk, &rk.PublicKey)}})
	checks, _, _ := TLSChecks(addr)
	evs := collect(t, checks)
	if !hasTitle(evs, Fix, "Weak TLS certificate key") {
		t.Errorf("the RSA 2048 certificate behind the P-384 one was not rated: %v", titles(evs, Fix))
	}
}

// A mail or database server that refuses to start TLS sends everything in
// the clear: that is a finding, not a connection problem.
func TestSTARTTLSRefusedIsAFinding(t *testing.T) {
	smtp := serveSTARTTLS(t, func(c net.Conn, br *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220 mail.test ESMTP\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "250 mail.test\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "502 5.5.1 command not implemented\r\n")
		return false
	})
	pg := serveSTARTTLS(t, func(c net.Conn, br *bufio.Reader) bool {
		_, _ = io.ReadFull(br, make([]byte, 8))
		_, _ = c.Write([]byte{'N'})
		return false
	})
	for _, target := range []string{"smtp://" + smtp, "postgres://" + pg} {
		checks, _, _ := TLSChecks(target)
		evs := collect(t, checks)
		if !hasTitle(evs, Fix, "Server does not offer TLS") || hasTitle(evs, Review, "Could not connect") {
			t.Errorf("%s: %v %v", target, titles(evs, Fix), titles(evs, Review))
		}
	}
}

// DSA and P-224 keys are below the CNSA 1.0 floor.
func TestOldKeyTypesAreFix(t *testing.T) {
	var dk dsa.PrivateKey
	if err := dsa.GenerateParameters(&dk.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&dk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	for name, pub := range map[string]any{"DSA": &dk.PublicKey, "P-224": &p224.PublicKey} {
		if got := CryptoKeyInfo(pub).Rate(); got != Fix {
			t.Errorf("%s rated %s, want fix", name, got)
		}
	}
}
