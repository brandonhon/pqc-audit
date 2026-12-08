package audit

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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

// OpenSSH 10's sshd -T prints mixed-case keywords; they must still be found.
func TestParseDumpIgnoresKeywordCase(t *testing.T) {
	m := parseDump("KexAlgorithms curve25519-sha256\nCiphers aes128-cbc\nhostkey /etc/ssh/k\n")
	if first(m, "kexalgorithms") != "curve25519-sha256" || first(m, "ciphers") != "aes128-cbc" || first(m, "hostkey") != "/etc/ssh/k" {
		t.Errorf("got %v", m)
	}
}

// A Match block in an included file ends with that file: settings after
// the Include are global again, as in sshd.
func TestMatchInIncludeEndsWithTheFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sshd_config"), "Include sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256 # classical only\n")
	writeFile(t, filepath.Join(dir, "sshd_config.d", "50-bob.conf"), "Match User bob\n  Ciphers aes256-ctr\n")
	conf, err := readSSHConf(filepath.Join(dir, "sshd_config"), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := first(globalSettings(conf.lines), "kexalgorithms"); got != "curve25519-sha256" {
		t.Errorf("global KexAlgorithms after an included Match = %q (the trailing comment must go too)", got)
	}
	e := &sysEnv{sshConfDir: dir}
	var evs []Event
	e.checkSSHServer(context.Background(), reporter(&evs))
	if !hasTitle(evs, Fix, "No post-quantum key exchange (SSH server)") {
		t.Errorf("classical KexAlgorithms after an included Match not flagged: %v", titles(evs, Fix))
	}
}

// An unreadable drop-in folder must not lead to a pass on the defaults.
func TestUnreadableIncludeIsReported(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user can't read")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sshd_config"), "Include sshd_config.d/*.conf\n")
	writeFile(t, filepath.Join(dir, "sshd_config.d", "10-kex.conf"), "KexAlgorithms curve25519-sha256\n")
	if err := os.Chmod(filepath.Join(dir, "sshd_config.d"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "sshd_config.d"), 0o755) })
	e := &sysEnv{sshConfDir: dir}
	var evs []Event
	e.checkSSHServer(context.Background(), reporter(&evs))
	if !hasTitle(evs, Review, "Could not read part of the SSH server config") {
		t.Errorf("unreadable include not reported: %v", titles(evs, Review))
	}
	for _, ev := range evs {
		if ev.Type == "pass" && strings.Contains(ev.Text, "key exchange") {
			t.Errorf("passed although part of the config was unreadable: %s", ev.Text)
		}
	}
}

// Unset or edited KexAlgorithms are judged against the version's defaults.
func TestKexDefaultsByVersion(t *testing.T) {
	for _, tc := range []struct {
		n         int
		v, title  string
		sev       Severity
		wantFound bool
	}{
		{1004, "", "No post-quantum key exchange", Fix, false},
		{902, "", "is not the NIST standard ML-KEM", Review, true},
		{1004, "-mlkem768x25519-sha256,sntrup*", "No post-quantum key exchange", Fix, true},
		{1004, "+diffie-hellman-group1-sha1", "Weak key exchange allowed", Fix, true},
	} {
		var evs []Event
		checkKex(reporter(&evs), algScope{who: "SSH server", ordered: true}, applyListOp(tc.v, sshdDefaultKex(tc.n)))
		if hasTitle(evs, tc.sev, tc.title) != tc.wantFound {
			t.Errorf("%d %q: %q found=%v, want %v (%v)", tc.n, tc.v, tc.title, !tc.wantFound, tc.wantFound, titles(evs, tc.sev))
		}
	}
}

// Parser edge cases found in review.
func TestLocalParserEdgeCases(t *testing.T) {
	// An EFI signature list whose header size wraps the bounds check
	// used to loop forever.
	bad := make([]byte, 28)
	binary.LittleEndian.PutUint32(bad[16:], 0)
	binary.LittleEndian.PutUint32(bad[20:], 0xFFFFFFE4)
	done := make(chan struct{})
	go func() { parseEFISignatureLists(bad); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("parseEFISignatureLists did not return")
	}

	if len(minVersions("")) != 0 {
		t.Error("an empty tls-version-min must allow nothing extra")
	}

	var evs []Event
	checkIPsecProposals(reporter(&evs), "ipsec.conf", "3des-sha1-modp1024!", true)
	found := false
	for _, e := range evs {
		found = found || strings.Contains(e.Where, "modp1024")
	}
	if !found {
		t.Errorf("modp1024 with a strict ! suffix not flagged: %+v", evs)
	}

	dir := t.TempDir()
	krb := writeFile(t, filepath.Join(dir, "krb5.conf"), "[libdefaults]\n permitted_enctypes = DEFAULT -des3 -rc4\n allow_weak_crypto = on\n")
	evs = nil
	e := &sysEnv{}
	e.checkKerberosFiles(reporter(&evs), []string{krb})
	if hasTitle(evs, Fix, "Weak Kerberos encryption types") || !hasTitle(evs, Fix, "allow_weak_crypto") {
		t.Errorf("krb5 removals or 'on' misread: %v", titles(evs, Fix))
	}

	for p, want := range map[string]bool{"/etc/nginx/nginx.conf": false, "/etc/nginx/nginx.conf.bak": true, "/etc/nginx/sites/x.conf~": true, "/etc/postfix/main.cf.rpmsave": true} {
		if inactiveConf(p) != want {
			t.Errorf("inactiveConf(%q) != %v", p, want)
		}
	}
}
