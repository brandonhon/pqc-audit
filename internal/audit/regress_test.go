package audit

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// Regression: PEM private keys were never rated, because crypto.PublicKey
// is a named type and the interface check never matched.
func TestPEMPrivateKeysAreRated(t *testing.T) {
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(p256)
	pk8, _ := x509.MarshalPKCS8PrivateKey(r2048)
	for name, block := range map[string]*pem.Block{
		"PKCS#1 RSA": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r2048)},
		"SEC1 EC":    {Type: "EC PRIVATE KEY", Bytes: ecDER},
		"PKCS#8":     {Type: "PRIVATE KEY", Bytes: pk8},
	} {
		data := pem.EncodeToMemory(block)
		k, err := ParsePrivateKey(data)
		if err != nil || k.Rate() != Fix {
			t.Errorf("%s: ParsePrivateKey = %v, %v; want a weak key", name, k, err)
		}
		path := writeFile(t, filepath.Join(t.TempDir(), "server.key"), string(data))
		pf, err := readPEMFile(path)
		if err != nil || len(pf.keys) != 1 {
			t.Errorf("%s: readPEMFile found %d keys (%v)", name, len(pf.keys), err)
		}
	}
}

// Regression: "-" lines remove algorithms, so they must not be reported as
// allowing them. "+" lines add, so weak ones they add are still flagged.
func TestSSHDRemovalListsAreNotFlagged(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sshd_config"),
		"KexAlgorithms -diffie-hellman-group14-sha1\nCiphers -aes128-cbc\nPubkeyAcceptedAlgorithms -ssh-rsa\nMACs +hmac-md5\n"+
			"Match User x\n  PubkeyAcceptedAlgorithms -ssh-dss\n")
	e := &sysEnv{sshConfDir: dir, keyUses: map[string][]string{}, seenKeys: map[string]bool{}}
	var evs []Event
	e.checkSSHServer(context.Background(), reporter(&evs))
	for _, bad := range []string{"Weak key exchange", "Weak ciphers", "RSA with SHA-1", "DSA (ssh-dss)"} {
		if hasTitle(evs, Fix, bad) {
			t.Errorf("removal list reported as %q", bad)
		}
	}
	if !hasTitle(evs, Fix, "Weak MACs") {
		t.Error("an added weak MAC was not flagged")
	}
}

func TestMultilineRepliesAndUntaggedLines(t *testing.T) {
	ftp := "220-Welcome to the server\r\nRules: be nice\r\n\r\n220 Ready\r\n"
	code, err := readSMTPReply(bufio.NewReader(strings.NewReader(ftp)))
	if err != nil || code != "220" {
		t.Errorf("FTP banner: %q %v", code, err)
	}
	// IMAP: an untagged line may come before the tagged OK.
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		br := bufio.NewReader(server)
		_, _ = io.WriteString(server, "* OK ready\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(server, "* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK go ahead\r\n")
	}()
	if err := startTLS(client, "imap"); err != nil {
		t.Errorf("IMAP with an untagged line first: %v", err)
	}
}

func TestCancelledRunSendsNoDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	checks := []Check{
		{"a", "A", func(context.Context, *Reporter) { cancel() }},
		{"b", "B", func(context.Context, *Reporter) {}},
	}
	var types []string
	Run(ctx, "local", "x", checks, func(e Event) { types = append(types, e.Type) })
	for _, ty := range types {
		if ty == "done" {
			t.Fatalf("a cancelled run sent done: %v", types)
		}
	}
}
