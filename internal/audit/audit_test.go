package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// collect runs checks and returns every event.
func collect(t *testing.T, checks []Check) []Event {
	t.Helper()
	var evs []Event
	Run(context.Background(), "local", "test", checks, func(e Event) { evs = append(evs, e) })
	return evs
}

func reporter(evs *[]Event) *Reporter {
	return &Reporter{emit: func(e Event) { *evs = append(*evs, e) }, seen: map[string]bool{}, groups: map[string]Severity{}}
}

func titles(evs []Event, sev Severity) []string {
	var out []string
	for _, e := range evs {
		if e.Type == "finding" && e.Sev == sev {
			out = append(out, e.Title)
		}
	}
	return out
}

func hasTitle(evs []Event, sev Severity, sub string) bool {
	for _, t := range titles(evs, sev) {
		if strings.Contains(t, sub) {
			return true
		}
	}
	return false
}

func mustSSHPub(t *testing.T, k any) ssh.PublicKey {
	t.Helper()
	p, err := ssh.NewPublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseKeyLineAndRate(t *testing.T) {
	rsa2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		name string
		key  any
		desc string
		sev  Severity
	}{
		{"rsa2048", &rsa2048.PublicKey, "RSA 2048", Fix},
		{"rsa3072", &rsa3072.PublicKey, "RSA 3072", Plan},
		{"p256", &p256.PublicKey, "ECDSA P-256", Fix},
		{"p384", &p384.PublicKey, "ECDSA P-384", Plan},
		{"ed25519", edPub, "Ed25519", Plan},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustSSHPub(t, c.key)))) + " me@host"
			// authorized_keys options with a quoted space must not confuse the parser.
			line = `from="10.0.0.1",command="echo hi there" ` + line
			k, comment, err := ParseKeyLine(line)
			if err != nil {
				t.Fatal(err)
			}
			if k.String() != c.desc || k.Rate() != c.sev || comment != "me@host" {
				t.Errorf("got %s %s %q, want %s %s", k, k.Rate(), comment, c.desc, c.sev)
			}
		})
	}
}

func TestMLDSAKeyIsPostQuantum(t *testing.T) {
	// Built by hand: only the algorithm name matters for rating.
	alg := "ssh-mldsa44-ed25519@openssh.com"
	var blob bytes.Buffer
	blob.Write(binary.BigEndian.AppendUint32(nil, uint32(len(alg))))
	blob.WriteString(alg)
	k, err := parseSSHBlob(blob.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if k.Rate() != Pass || k.String() != "ML-DSA-44 + Ed25519" {
		t.Errorf("got %s rated %s", k, k.Rate())
	}
}

func TestParsePrivateKeyOpenSSHFormat(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	block, err := ssh.MarshalPrivateKey(p256, "")
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePrivateKey(pem.EncodeToMemory(block))
	if err != nil || k.String() != "ECDSA P-256" {
		t.Fatalf("got %v, %v", k, err)
	}
	// Encrypted OpenSSH keys still expose the public half.
	block, _ = ssh.MarshalPrivateKeyWithPassphrase(p256, "", []byte("secret"))
	if k, err := ParsePrivateKey(pem.EncodeToMemory(block)); err != nil || k.Curve != "P-256" {
		t.Fatalf("encrypted: got %v, %v", k, err)
	}
}

func TestCheckKex(t *testing.T) {
	s := algScope{who: "SSH client", where: "cfg", howTo: "set:", ordered: true}
	cases := []struct {
		list     string
		sev      Severity
		title    string
		wantPass bool
	}{
		{"curve25519-sha256,ecdh-sha2-nistp256", Fix, "No post-quantum key exchange", false},
		{"curve25519-sha256,mlkem768x25519-sha256", Review, "not preferred", false},
		{"sntrup761x25519-sha512,curve25519-sha256", Review, "not the NIST standard", false},
		{"mlkem768x25519-sha256,diffie-hellman-group14-sha1", Fix, "Weak key exchange", false},
		{"mlkem768x25519-sha256,curve25519-sha256", "", "", true},
	}
	for _, c := range cases {
		var evs []Event
		checkKex(reporter(&evs), s, c.list)
		passed := len(evs) > 0 && evs[len(evs)-1].Type == "pass"
		if c.title != "" && !hasTitle(evs, c.sev, c.title) {
			t.Errorf("%s: want %s %q, got %+v", c.list, c.sev, c.title, evs)
		}
		if passed != c.wantPass {
			t.Errorf("%s: passed=%v, want %v", c.list, passed, c.wantPass)
		}
	}
}

func TestCiphersAndMACs(t *testing.T) {
	var evs []Event
	r := reporter(&evs)
	s := algScope{who: "x", where: "w", howTo: "set:"}
	checkCiphers(r, s, "aes256-ctr,3des-cbc")
	checkMACs(r, s, "hmac-sha2-512,hmac-md5,hmac-sha1")
	if !hasTitle(evs, Fix, "Weak ciphers") || !hasTitle(evs, Fix, "Weak MACs") || !hasTitle(evs, Plan, "Legacy MACs") {
		t.Errorf("unexpected: %+v", evs)
	}
}

func TestOpenSSHVersion(t *testing.T) {
	for in, want := range map[string]int{
		"OpenSSH_10.4p1 Debian-5, OpenSSL 3.6.3": 1004,
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3":         809,
		"OpenSSH_for_Windows_9.5p1, LibreSSL":    905,
		"SSH-2.0-GitLab-SSHD":                    0,
	} {
		if _, n := opensshVersion(in); n != want {
			t.Errorf("%q: got %d, want %d", in, n, want)
		}
	}
}

func TestApacheProtocols(t *testing.T) {
	got := apacheProtocols("all -SSLv3 -TLSv1 -TLSv1.1")
	if got["1.0"] || got["1.1"] || !got["1.2"] || !got["1.3"] {
		t.Errorf("got %v", got)
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct{ in, def, host, port string }{
		{"example.com", "443", "example.com", "443"},
		{"https://example.com:8443/path", "443", "example.com", "8443"},
		{"git@github.com", "22", "github.com", "22"},
		{"ssh://git@host:2222/repo", "22", "host", "2222"},
		{"[::1]:22", "22", "::1", "22"},
		{"::1", "22", "::1", "22"},
	}
	for _, c := range cases {
		h, p, err := ParseTarget(c.in, c.def)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("%q: got %q %q %v", c.in, h, p, err)
		}
	}
	for _, bad := range []string{"", "host:99999", "a b"} {
		if _, _, err := ParseTarget(bad, "22"); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

// kexInitPacket builds a server banner and SSH_MSG_KEXINIT.
func kexInitPacket(kex, hostKey, ciphers, macs string) []byte {
	var p bytes.Buffer
	p.WriteByte(20)
	p.Write(make([]byte, 16))
	for _, l := range []string{kex, hostKey, ciphers, ciphers, macs, macs, "none", "none", "", ""} {
		p.Write(binary.BigEndian.AppendUint32(nil, uint32(len(l))))
		p.WriteString(l)
	}
	p.Write([]byte{0, 0, 0, 0, 0})
	pad := 8 - (p.Len()+5)%8 + 8
	var out bytes.Buffer
	out.WriteString("SSH-2.0-OpenSSH_8.9p1 Test\r\n")
	out.Write(binary.BigEndian.AppendUint32(nil, uint32(p.Len()+pad+1)))
	out.WriteByte(byte(pad))
	out.Write(p.Bytes())
	out.Write(make([]byte, pad))
	return out.Bytes()
}

func TestParseKexInit(t *testing.T) {
	pkt := kexInitPacket("curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519,ssh-rsa", "aes256-ctr,aes128-cbc", "hmac-sha2-256")
	k, err := parseKexInit(bufio.NewReader(bytes.NewReader(pkt)))
	if err != nil {
		t.Fatal(err)
	}
	if k.banner != "SSH-2.0-OpenSSH_8.9p1 Test" || len(k.kex) != 2 || k.hostKey[1] != "ssh-rsa" || k.ciphers[1] != "aes128-cbc" {
		t.Errorf("got %+v", k)
	}
}

func TestSSHProbeAgainstFakeServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	pkt := kexInitPacket("curve25519-sha256", "ssh-ed25519", "aes256-ctr,3des-cbc", "hmac-sha2-256")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write(pkt)
			// Read until the client hangs up before closing: closing with
			// its banner still unread makes Windows reset the connection,
			// which throws away the reply before the client reads it.
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
	}()
	checks, _, err := SSHChecks(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	evs := collect(t, checks)
	for _, want := range []struct {
		sev   Severity
		title string
	}{
		{Fix, "No post-quantum key exchange"},
		{Fix, "Weak ciphers"},
		{Review, "does not support ML-KEM"},
		{Plan, planKeysTitle},
	} {
		if !hasTitle(evs, want.sev, want.title) {
			t.Errorf("missing %s %q in %v", want.sev, want.title, titles(evs, want.sev))
		}
	}
}

func TestTLSProbe(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13} // Go servers offer ML-KEM hybrids by default
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)    // the old-version probes are refused by design
	srv.StartTLS()
	defer srv.Close()

	checks, _, err := TLSChecks(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	evs := collect(t, checks)
	var passes []string
	for _, e := range evs {
		if e.Type == "pass" {
			passes = append(passes, e.Text)
		}
	}
	joined := strings.Join(passes, "\n")
	if !strings.Contains(joined, "accepts only TLS 1.3") || !strings.Contains(joined, "CNSA 2.0 key exchange") {
		t.Errorf("passes:\n%s\nfindings: %v %v", joined, titles(evs, Fix), titles(evs, Review))
	}
	if hasTitle(evs, Fix, "Old TLS") || hasTitle(evs, Fix, "No post-quantum") {
		t.Errorf("unexpected fix findings: %v", titles(evs, Fix))
	}
}

func TestRunSummaryCountsDistinctFindings(t *testing.T) {
	checks := []Check{{"a", "A", func(_ context.Context, r *Reporter) {
		r.Fix("T", "w1", "f")
		r.Fix("T", "w2", "f")
		r.Fix("T", "w2", "f") // duplicate place, dropped
		r.Plan("P", "w", "f")
		r.Pass("ok")
	}}}
	var sum Summary
	var finds int
	Run(context.Background(), "local", "", checks, func(e Event) {
		if e.Type == "done" {
			sum = *e.Summary
		}
		if e.Type == "finding" {
			finds++
		}
	})
	if sum.Fix != 1 || sum.Plan != 1 || sum.Pass != 1 || finds != 3 {
		t.Errorf("summary %+v, %d finding events", sum, finds)
	}
}

func TestSSHServerFromConfigFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("sshd_config", "Include sshd_config.d/*.conf\nCiphers aes256-ctr\nMatch User bob\n  Ciphers 3des-cbc\n")
	write("sshd_config.d/10-kex.conf", "KexAlgorithms curve25519-sha256\nMACs +hmac-md5\n")
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	write("ssh_host_ecdsa_key", "")
	write("ssh_host_ecdsa_key.pub", string(ssh.MarshalAuthorizedKey(mustSSHPub(t, &p256.PublicKey))))

	e := &sysEnv{sshConfDir: dir}
	var evs []Event
	e.checkSSHServer(context.Background(), reporter(&evs))

	if !hasTitle(evs, Fix, "No post-quantum key exchange (SSH server)") {
		t.Errorf("included KexAlgorithms not checked: %v", titles(evs, Fix))
	}
	if !hasTitle(evs, Fix, "Weak MACs") {
		t.Errorf("+modifier list not checked: %v", titles(evs, Fix))
	}
	if hasTitle(evs, Fix, "Weak ciphers") {
		t.Error("a setting inside a Match block was treated as global")
	}
	if !hasTitle(evs, Fix, "Weak SSH server host key") {
		t.Errorf("P-256 host key not flagged: %v", titles(evs, Fix))
	}
	for _, ev := range evs {
		if ev.Title == "No post-quantum key exchange (SSH server)" && !strings.Contains(ev.Where, "10-kex.conf line 1") {
			t.Errorf("where = %q, want the included file and line", ev.Where)
		}
	}
}
