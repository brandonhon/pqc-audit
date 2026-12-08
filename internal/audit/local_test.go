package audit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func writeFile(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func keys(m map[string]bool) []string {
	var out []string
	for _, v := range allVers {
		if m[v] {
			out = append(out, v)
		}
	}
	if m["ssl"] {
		out = append(out, "ssl")
	}
	return out
}

func TestVersionSyntaxes(t *testing.T) {
	cases := []struct {
		name string
		got  map[string]bool
		want []string
	}{
		{"nginx", listVersions("TLSv1.2 TLSv1.3"), []string{"1.2", "1.3"}},
		{"mysql", listVersions("TLSv1,TLSv1.1,TLSv1.2"), []string{"1.0", "1.1", "1.2"}},
		{"dovecot min", minVersions("TLSv1.2"), []string{"1.2", "1.3"}},
		{"traefik min", minVersions("VersionTLS13"), []string{"1.3"}},
		{"caddy min", minVersions("tls1.2"), []string{"1.2", "1.3"}},
		{"haproxy min", minVersions("TLSv1.0"), allVers},
		{"postfix >=", postfixProtocols(">=TLSv1.2"), []string{"1.2", "1.3"}},
		{"postfix negations", postfixProtocols("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"), []string{"1.2", "1.3"}},
		{"postfix default-ish", postfixProtocols("!SSLv2, !SSLv3"), allVers},
		{"apache", apacheProtocols("-all +TLSv1.3"), []string{"1.3"}},
	}
	for _, c := range cases {
		if got := keys(c.got); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func source(t *testing.T, name string) tlsConfSource {
	for _, s := range tlsConfSources {
		if s.name == name {
			return s
		}
	}
	t.Fatalf("no source %s", name)
	return tlsConfSource{}
}

func TestScanTLSConf(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		src, body string
		sev       Severity
		title     string
	}{
		{"nginx", "server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n", Fix, "Old TLS versions"},
		{"nginx", "ssl_ecdh_curve X25519:secp384r1;\n", Fix, "turned off by an explicit group list"},
		{"HAProxy", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv13\n", Fix, "TLS 1.3 is turned off"},
		{"HAProxy", "  ssl-default-bind-options ssl-min-ver TLSv1.2\n", Plan, "TLS 1.2 still enabled"},
		{"Postfix", "smtpd_tls_protocols = !SSLv2, !SSLv3\n", Fix, "Old TLS versions"},
		{"Dovecot", "ssl_min_protocol = TLSv1.2\n", Plan, "TLS 1.2 still enabled"},
		{"PostgreSQL", "ssl_min_protocol_version = 'TLSv1'\n", Fix, "Old TLS versions"},
		{"Traefik", "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      curvePreferences: [CurveP521, CurveP384]\n", Fix, "explicit group list"},
		{"MySQL/MariaDB", "[mysqld]\n; tls_version = TLSv1\ntls_version = TLSv1.2,TLSv1.3\n", Plan, "TLS 1.2 still enabled"},
	}
	for i, c := range cases {
		p := writeFile(t, filepath.Join(dir, c.src, "f"+string(rune('a'+i))), c.body)
		var evs []Event
		scanTLSConf(reporter(&evs), source(t, c.src), dir, p, map[string]string{})
		if !hasTitle(evs, c.sev, c.title) {
			t.Errorf("%s %q: want %s %q, got %+v", c.src, c.body, c.sev, c.title, evs)
		}
	}
	// A commented-out setting is ignored.
	p := writeFile(t, filepath.Join(dir, "comment.conf"), "# ssl_protocols TLSv1;\n")
	var evs []Event
	if n, _ := scanTLSConf(reporter(&evs), source(t, "nginx"), dir, p, map[string]string{}); n != 0 {
		t.Errorf("comment matched: %+v", evs)
	}
}

func TestPostfixDefaultVersionsFlagged(t *testing.T) {
	var evs []Event
	source(t, "Postfix").missing(reporter(&evs), "/etc/postfix/main.cf")
	if !hasTitle(evs, Review, "default TLS versions") {
		t.Errorf("got %+v", evs)
	}
}

func TestWireGuard(t *testing.T) {
	conf := `[Interface]
PrivateKey = abc
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAA
Endpoint = vpn.example.com:51820
[Peer]
PublicKey = BBBB
PresharedKey = secret
`
	peers := parseWGConf(conf, false)
	if len(peers) != 2 || peers[0].hasPSK || !peers[1].hasPSK || peers[0].label != "peer vpn.example.com:51820" {
		t.Errorf("wg-quick: %+v", peers)
	}
	nm := "[connection]\ntype=wireguard\n[wireguard-peer.CCCCCCCCCCCCCCCCCCCC]\nendpoint=1.2.3.4:51820\npreshared-key-flags=1\n"
	peers = parseWGConf(nm, true)
	if len(peers) != 1 || !peers[0].hasPSK {
		t.Errorf("NetworkManager: %+v", peers)
	}
}

func TestIPsecProposals(t *testing.T) {
	var evs []Event
	r := reporter(&evs)
	checkIPsecProposals(r, "a", "aes256-sha256-modp1024,3des-md5-modp2048", true)
	checkIPsecProposals(r, "b", "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024", true)
	checkIPsecProposals(r, "c", "aes128-sha1", false)
	if !hasTitle(evs, Fix, "Weak Diffie-Hellman") || !hasTitle(evs, Fix, "Broken algorithms") ||
		!hasTitle(evs, Fix, "No post-quantum key exchange (IPsec IKE)") || !hasTitle(evs, Plan, "SHA-1") {
		t.Errorf("got %v %v", titles(evs, Fix), titles(evs, Plan))
	}
	for _, e := range evs {
		if e.Title == "No post-quantum key exchange (IPsec IKE)" && e.Where != "a" {
			t.Errorf("ML-KEM proposal flagged: %+v", e)
		}
	}
}

func TestOpenVPN(t *testing.T) {
	var evs []Event
	e := &sysEnv{}
	e.scanOpenVPN(reporter(&evs), "/x/client.ovpn", "tls-version-min 1.0\ncipher BF-CBC\ndata-ciphers AES-128-GCM:AES-256-GCM\nauth SHA1\nsecret static.key\n# cipher DES-CBC\n")
	for _, want := range []struct {
		sev   Severity
		title string
	}{{Fix, "Old TLS versions"}, {Fix, "Weak OpenVPN data cipher"}, {Plan, "AES-128"}, {Plan, "SHA-1"}, {Fix, "static key mode"}} {
		if !hasTitle(evs, want.sev, want.title) {
			t.Errorf("missing %s %q", want.sev, want.title)
		}
	}
}

func TestListenerParsers(t *testing.T) {
	ss := `LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=3))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=9,fd=6))`
	got := parseSS(ss)
	want := []listener{{"127.0.0.53:53", "systemd-resolve", 1}, {"127.0.0.1:22", "", 0}, {"[::1]:443", "nginx", 9}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ss: got %+v", got)
	}

	proc := "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A 00000000\n   1: 00000000:0016 00000000:0000 0A\n   2: 0100007F:0050 0200007F:9C40 01\n"
	if got := parseProcNetTCP(proc); !reflect.DeepEqual(got, []listener{{addr: "127.0.0.1:8080"}, {addr: "127.0.0.1:22"}}) {
		t.Errorf("/proc/net/tcp: got %+v", got)
	}

	lsof := "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nControlCenter 512 me 9u IPv4 0x1 0t0 TCP *:7000 (LISTEN)\nnginx 99 me 6u IPv6 0x2 0t0 TCP [::1]:8443 (LISTEN)\n"
	if got := parseLsof(lsof); !reflect.DeepEqual(got, []listener{{"127.0.0.1:7000", "ControlCenter", 512}, {"[::1]:8443", "nginx", 99}}) {
		t.Errorf("lsof: got %+v", got)
	}

	darwin := "Active Internet connections (including servers)\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n" +
		"tcp4       0      0  127.0.0.1.631          *.*                    LISTEN\n" +
		"tcp46      0      0  *.22                   *.*                    LISTEN\n" +
		"tcp6       0      0  ::1.8443               *.*                    LISTEN\n" +
		"tcp4       0      0  10.0.0.5.50000         1.2.3.4.443            ESTABLISHED\n"
	gotDarwin := parseDarwinNetstat(darwin)
	if !reflect.DeepEqual(gotDarwin, []listener{{addr: "127.0.0.1:631"}, {addr: "127.0.0.1:22"}, {addr: "[::1]:8443"}}) {
		t.Errorf("macOS netstat: got %+v", gotDarwin)
	}
	merged := withNames(gotDarwin, []listener{{"[::1]:8443", "nginx", 99}, {"127.0.0.1:7000", "ControlCenter", 512}})
	if !reflect.DeepEqual(merged, []listener{{addr: "127.0.0.1:631"}, {addr: "127.0.0.1:22"}, {"[::1]:8443", "nginx", 99}, {"127.0.0.1:7000", "ControlCenter", 512}}) {
		t.Errorf("merged: got %+v", merged)
	}

	netstat := "  Proto  Local Address  Foreign Address  State  PID\n  TCP    0.0.0.0:135    0.0.0.0:0        LISTENING  1004\n  TCP    [::]:3389      [::]:0           LISTENING  1200\n  TCP    10.0.0.5:50000 1.2.3.4:443      ESTABLISHED 9\n"
	if got := parseNetstat(netstat); !reflect.DeepEqual(got, []listener{{"127.0.0.1:135", "", 1004}, {"[::1]:3389", "", 1200}}) {
		t.Errorf("netstat: got %+v", got)
	}
}

func TestLinuxOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks, which Windows only allows with extra rights")
	}
	proc := t.TempDir()
	mk := func(pid, exe, cgroup, cmdline string) {
		dir := filepath.Join(proc, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if exe != "" {
			if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		_ = os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644)
	}
	mk("10", "/usr/sbin/nginx", "0::/system.slice/nginx.service\n", "nginx: master process")
	mk("11", "/opt/vscode/node", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tmux.scope\n", "")
	mk("12", "/usr/bin/docker-proxy", "0::/system.slice/docker.service\n",
		strings.Join([]string{"/usr/bin/docker-proxy", "-proto", "tcp", "-container-ip", "172.18.0.3", "-container-port", "443", ""}, "\x00"))
	mk("13", "", "", "") // another user's process: exe can't be read

	for _, tc := range []struct {
		pid        int
		name, want string
	}{
		{10, "nginx", "nginx, service nginx.service"},
		{11, "MainThread", "node"}, // a renamed thread; user@ is not the service
		{12, "docker-proxy", "docker-proxy, service docker.service, forwards to container 172.18.0.3:443"},
		{13, "postgres", "postgres"},
		{99, "", ""},
	} {
		if got := linuxOwner(proc, tc.pid, tc.name); got != tc.want {
			t.Errorf("pid %d: got %q, want %q", tc.pid, got, tc.want)
		}
	}
}

func TestWindowsOwner(t *testing.T) {
	procs := parseTasklist(`"System","4","N/A"
"svchost.exe","1048","RpcEptMapper,RpcSs"
"svchost.exe","2200","WinRM"
"httpd.exe","3300","N/A"
"multipassd.exe","4400","Multipass"
`)
	display := parseSCQuery(`SERVICE_NAME: RpcSs
DISPLAY_NAME: Remote Procedure Call (RPC)
        TYPE               : 20  WIN32_SHARE_PROCESS

SERVICE_NAME: WinRM
DISPLAY_NAME: Windows Remote Management (WS-Management)

SERVICE_NAME: Multipass
DISPLAY_NAME: Multipass
`)
	for pid, want := range map[int]string{
		4:    "System: HTTP.sys, used by IIS, WinRM and other Windows web services",
		1048: "svchost.exe, services RpcEptMapper, Remote Procedure Call (RPC) [RpcSs]",
		2200: "svchost.exe, service Windows Remote Management (WS-Management) [WinRM]",
		3300: "httpd.exe",
		4400: "multipassd.exe, service Multipass",
		5:    "",
	} {
		if got := windowsOwner(procs, display, pid); got != want {
			t.Errorf("pid %d: got %q, want %q", pid, got, want)
		}
	}
}

func TestOwnerText(t *testing.T) {
	for l, want := range map[listener]string{
		{addr: "127.0.0.1:443", proc: "nginx, service nginx.service"}: " — nginx, service nginx.service",
		{addr: "[::1]:6443"}:     " — program not visible; this port is usually the Kubernetes API",
		{addr: "127.0.0.1:9999"}: " — program not visible",
	} {
		if got := ownerText(l); got != want {
			t.Errorf("%+v: got %q, want %q", l, got, want)
		}
	}
}

// On macOS, check the netstat parser against the real tool: it must see a
// port this test listens on.
func TestDarwinNetstatSeesOurPort(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS only")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	out, err := run(context.Background(), "netstat", "-an", "-p", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	want := ln.Addr().String()
	for _, l := range parseDarwinNetstat(out) {
		if l.addr == want {
			return
		}
	}
	t.Errorf("%s not found in netstat output:\n%s", want, out)
}

func TestServicesFindsLocalTLS(t *testing.T) {
	if _, err := listListeners(context.Background()); err != nil {
		t.Skip("can't list ports here:", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	var evs []Event
	e := &sysEnv{}
	e.checkServices(context.Background(), reporter(&evs))
	found := false
	for _, ev := range evs {
		if ev.Type == "finding" && ev.Title == "No post-quantum key exchange" && strings.HasPrefix(ev.Where, addr) {
			found = true
		}
	}
	if !found {
		t.Errorf("TLS server at %s without ML-KEM was not flagged: %v", addr, titles(evs, Fix))
	}
}

func selfSigned(t *testing.T, key any, pub any) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestParseEFISignatureLists(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	c := selfSigned(t, k, &k.PublicKey)
	sig := append(make([]byte, 16), c.Raw...) // owner GUID + certificate
	list := append([]byte{}, efiCertX509...)
	list = binary.LittleEndian.AppendUint32(list, uint32(28+len(sig)))
	list = binary.LittleEndian.AppendUint32(list, 0)
	list = binary.LittleEndian.AppendUint32(list, uint32(len(sig)))
	list = append(list, sig...)
	other := append(make([]byte, 16), 0, 0, 0, 0) // a non-X.509 list (e.g. SHA-256 hashes)
	other = binary.LittleEndian.AppendUint32(other[:16], 28+32)
	other = binary.LittleEndian.AppendUint32(other, 0)
	other = binary.LittleEndian.AppendUint32(other, 32)
	other = append(other, make([]byte, 32)...)

	certs := parseEFISignatureLists(append(other, list...))
	if len(certs) != 1 || certs[0].Subject.CommonName != "Test CA" {
		t.Fatalf("got %d certs", len(certs))
	}
}

func TestParseGPGColons(t *testing.T) {
	out := `pub:-:2048:1:AAAA:1:::-:::scESC::::::23::0:
fpr:::::::::FPR1:
uid:-::::1::H::Old Key <a@b>::::::::::0:
pub:e:4096:1:BBBB:1:::-:::scESC::::::23::0:
fpr:::::::::FPR2:
pub:-:255:22:CCCC:1:::-:::scESC:::::ed25519:23::0:
fpr:::::::::FPR3:
uid:-::::1::H::New Key <c@d>::::::::::0:
sub:-:255:18:DDDD:1:::::e:::::cv25519::
`
	got := parseGPGColons(out)
	if len(got) != 2 || got[0].k.String() != "RSA 2048" || got[0].uid != "Old Key <a@b>" || got[1].k.Family != "ED25519" || got[1].fpr != "FPR3" {
		t.Errorf("got %+v", got)
	}
}

func TestGitHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"git@github.com:me/repo.git":          "github.com",
		"github-work:me/repo.git":             "github-work",
		"ssh://git@gitlab.example.com:2222/x": "gitlab.example.com:2222",
		"ssh://git@gitlab.example.com:22/x":   "gitlab.example.com",
		"git@[::1]:repo.git":                  "::1",
		"ssh://git@[2001:db8::1]:2222/r":      "[2001:db8::1]:2222",
		"https://github.com/me/repo.git":      "",
		`C:\repos\thing`:                      "",
		"/srv/git/repo.git":                   "",
	} {
		if got := sshHostFromURL(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a", ".git", "config"), "[core]\n\tsshCommand = ssh -o KexAlgorithms=curve25519-sha256\n[remote \"origin\"]\n\turl = git@git.example.com:x/y.git\n")
	writeFile(t, filepath.Join(dir, "deep", "b", ".git", "config"), "[remote \"origin\"]\n\turl = https://example.com/x.git\n")
	writeFile(t, filepath.Join(dir, "node_modules", "c", ".git", "config"), "")
	repos, cut := findRepos(context.Background(), dir, 6, 100, time.Minute)
	if cut || len(repos) != 2 {
		t.Fatalf("repos %v cut %v", repos, cut)
	}

	e := &sysEnv{home: dir, gitHosts: map[string][]string{}, seenKeys: map[string]bool{}}
	var evs []Event
	e.checkGitConfig(reporter(&evs), repos[0], filepath.Join(dir, "a"), parseGitConfig(repos[0], filepath.Join(dir, "a"), dir), nil)
	if !hasTitle(evs, Fix, "No post-quantum key exchange (git)") || len(e.gitHosts["git.example.com"]) != 1 {
		t.Errorf("findings %v hosts %v", titles(evs, Fix), e.gitHosts)
	}
}

func TestSSHKeysAuthorizedKeysFileAndKnownHosts(t *testing.T) {
	home := t.TempDir()
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(mustSSHPub(t, &p256.PublicKey))))
	// AuthorizedKeysFile with %u, outside ~/.ssh.
	writeFile(t, filepath.Join(home, "keys", "alice"), line+" alice@laptop\n")
	writeFile(t, filepath.Join(home, ".ssh", "known_hosts"), "old.example.com "+line+"\n@revoked gone.example.com "+line+"\n")

	e := &sysEnv{users: []userHome{{"alice", home}}, authKeysFiles: []string{"keys/%u"},
		sshConfDir: t.TempDir(), keyUses: map[string][]string{}, seenKeys: map[string]bool{}}
	var evs []Event
	e.checkSSHKeys(context.Background(), reporter(&evs))
	if !hasTitle(evs, Fix, "Weak key allowed to log in") {
		t.Errorf("AuthorizedKeysFile %%u not followed: %v", titles(evs, Fix))
	}
	n := 0
	for _, ev := range evs {
		if strings.Contains(ev.Title, "known_hosts") {
			n++
			if !strings.Contains(ev.Where, "old.example.com") {
				t.Errorf("unexpected where %q", ev.Where)
			}
		}
	}
	if n != 1 {
		t.Errorf("want 1 known_hosts finding (revoked skipped), got %d", n)
	}
}

func TestMatchBlockPubkeyAlgorithms(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "sshd_config"), "PubkeyAcceptedAlgorithms ssh-ed25519\nMatch User legacy\n  PubkeyAcceptedAlgorithms +ssh-rsa\n  AuthorizedKeysFile /etc/ssh/keys/%u\n")
	e := &sysEnv{sshConfDir: dir, keyUses: map[string][]string{}, seenKeys: map[string]bool{}}
	var evs []Event
	e.checkSSHServer(context.Background(), reporter(&evs))
	found := false
	for _, ev := range evs {
		if strings.HasPrefix(ev.Title, "RSA with SHA-1") && strings.Contains(ev.Where, "in Match User legacy") {
			found = true
		}
	}
	if !found {
		t.Errorf("Match block not checked: %+v", evs)
	}
	if !slices.Contains(e.authKeysFiles, "/etc/ssh/keys/%u") {
		t.Errorf("Match AuthorizedKeysFile not recorded: %v", e.authKeysFiles)
	}
}

func TestRateTLSLib(t *testing.T) {
	for v, want := range map[string]Severity{
		"OpenSSL 1.1.1w  11 Sep 2023": Fix,
		"OpenSSL 3.0.13 30 Jan 2024":  Review,
		"OpenSSL/3.5.1":               Pass,
		"LibreSSL 3.3.6":              Review,
	} {
		var evs []Event
		rateTLSLib(reporter(&evs), "x", v)
		got := Pass
		if len(evs) > 0 && evs[0].Type == "finding" {
			got = evs[0].Sev
		}
		if got != want {
			t.Errorf("%q: got %s, want %s", v, got, want)
		}
	}
}

func TestJavaSecurityProp(t *testing.T) {
	text := "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, \\\n    DTLSv1.0, RC4\nother=x\n"
	if got := javaSecurityProp(text, "jdk.tls.disabledAlgorithms"); got != "SSLv3, TLSv1, TLSv1.1, DTLSv1.0, RC4" {
		t.Errorf("got %q", got)
	}
}

func TestAgeAndSOPS(t *testing.T) {
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".config", "sops", "age", "keys.txt"),
		"# created\nAGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\nAGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n")
	repo := filepath.Join(home, "repo")
	writeFile(t, filepath.Join(repo, ".sops.yaml"), "creation_rules:\n  - age: >-\n      age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq,\n      age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n")
	e := &sysEnv{users: []userHome{{"me", home}}, gitRepos: []string{repo}}
	var evs []Event
	e.checkAge(context.Background(), reporter(&evs))
	if !hasTitle(evs, Plan, "age keys that are not quantum-safe") || !hasTitle(evs, Review, "SOPS secrets encrypted to classical age keys") {
		t.Errorf("got %v / %v", titles(evs, Plan), titles(evs, Review))
	}
	pq, counted := false, false
	for _, ev := range evs {
		pq = pq || (ev.Type == "pass" && strings.Contains(ev.Text, "Post-quantum age key"))
		counted = counted || strings.Contains(ev.Where, "1 of 2 age recipients")
	}
	if !pq || !counted {
		t.Errorf("PQ identity recognised %v, recipients counted %v: %+v", pq, counted, evs)
	}
}

// Git signing settings split across the global config and an included
// file are judged together, and an included gitdir config is followed.
func TestGitSigningAcrossIncludes(t *testing.T) {
	dir := t.TempDir()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := writeFile(t, filepath.Join(dir, "keys", "rsa.pub"), string(ssh.MarshalAuthorizedKey(mustSSHPub(t, &rk.PublicKey))))
	writeFile(t, filepath.Join(dir, ".gitconfig"), "[gpg]\n\tformat = ssh\n[includeIf \"gitdir:"+dir+"/work/\"]\n\tpath = work.inc\n")
	writeFile(t, filepath.Join(dir, "work.inc"), "[user]\n\tsigningkey = "+pub+"\n")
	writeFile(t, filepath.Join(dir, "work", "proj", ".git", "config"), "[core]\n\tbare = false\n")

	repo := filepath.Join(dir, "work", "proj")
	global := parseGitConfig(filepath.Join(dir, ".gitconfig"), "", dir)
	cfg := parseGitConfig(filepath.Join(dir, ".gitconfig"), repo, dir) // what the repository sees from global config
	if last(cfg["user.signingkey"]) != pub || last(global["user.signingkey"]) != "" {
		t.Fatalf("includeIf gitdir: repo %v, global %v", cfg, global)
	}
	e := &sysEnv{home: dir, gitHosts: map[string][]string{}, seenKeys: map[string]bool{}}
	var evs []Event
	e.checkGitConfig(reporter(&evs), filepath.Join(repo, ".git", "config"), repo, map[string][]string{"user.signingkey": {pub}}, global)
	if !hasTitle(evs, Fix, "") {
		t.Errorf("RSA 2048 signing key set in an include not rated: %+v", evs)
	}
}
