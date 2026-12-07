package audit

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTLSTargetFrom(t *testing.T) {
	cases := []struct{ in, host, port, proto string }{
		{"example.com", "example.com", "443", ""},
		{"https://example.com/x", "example.com", "443", ""},
		{"mail.example.com:25", "mail.example.com", "25", "smtp"},
		{"smtp://mail.example.com", "mail.example.com", "25", "smtp"},
		{"submission://mail.example.com", "mail.example.com", "587", "smtp"},
		{"imap://mail.example.com", "mail.example.com", "143", "imap"},
		{"postgresql://db.example.com:6543/app", "db.example.com", "6543", "postgres"},
		{"mail.example.com:993", "mail.example.com", "993", ""},
	}
	for _, c := range cases {
		h, p, proto, err := tlsTargetFrom(c.in)
		if err != nil || h != c.host || p != c.port || proto != c.proto {
			t.Errorf("%q: got %q %q %q %v", c.in, h, p, proto, err)
		}
	}
	if _, _, _, err := tlsTargetFrom("gopher://x"); err == nil {
		t.Error("unknown scheme accepted")
	}
}

// serveSTARTTLS runs a fake server that speaks a protocol's preamble, then TLS.
func serveSTARTTLS(t *testing.T, preamble func(c net.Conn, br *bufio.Reader) bool) string {
	t.Helper()
	cert := httptest.NewTLSServer(nil).TLS.Certificates // a ready-made test certificate
	cfg := &tls.Config{Certificates: cert, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				if preamble(c, bufio.NewReader(c)) {
					_ = tls.Server(c, cfg).Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSTARTTLSSMTPAndPostgres(t *testing.T) {
	smtp := serveSTARTTLS(t, func(c net.Conn, br *bufio.Reader) bool {
		_, _ = io.WriteString(c, "220-mail.test ESMTP\r\n220 ready\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "EHLO") {
			return false
		}
		_, _ = io.WriteString(c, "250-mail.test\r\n250 STARTTLS\r\n")
		if l, _ := br.ReadString('\n'); !strings.HasPrefix(l, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "220 go ahead\r\n")
		return true
	})
	pg := serveSTARTTLS(t, func(c net.Conn, br *bufio.Reader) bool {
		req := make([]byte, 8)
		if _, err := io.ReadFull(br, req); err != nil {
			return false
		}
		_, _ = c.Write([]byte{'S'})
		return true
	})
	for _, target := range []string{"smtp://" + smtp, "postgres://" + pg} {
		checks, where, err := TLSChecks(target)
		if err != nil {
			t.Fatal(err)
		}
		evs := collect(t, checks)
		if hasTitle(evs, Review, "Could not connect") {
			t.Fatalf("%s: STARTTLS failed: %+v", target, evs)
		}
		if !hasTitle(evs, Plan, "TLS 1.2 still accepted") || !strings.HasPrefix(where, strings.SplitN(target, ":", 2)[0]) {
			t.Errorf("%s: unexpected results %v %v", target, titles(evs, Fix), titles(evs, Plan))
		}
	}
}
