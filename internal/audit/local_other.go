package audit

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Git
// ---------------------------------------------------------------------------

var kexOpt = regexp.MustCompile(`(?i)KexAlgorithms[= ]+([^ "']+)`)
var identOpt = regexp.MustCompile(`-i\s+([^ "']+)`)

func (e *sysEnv) checkGit(ctx context.Context, r *Reporter) {
	if e.git == "" {
		r.Note("Git is not installed.")
		return
	}
	files := []string{
		filepath.Join(e.home, ".gitconfig"),
		filepath.Join(e.home, ".config", "git", "config"),
	}
	if runtime.GOOS != "windows" {
		files = append(files, "/etc/gitconfig")
	}
	sshDir := filepath.Join(e.home, ".ssh") + string(filepath.Separator)
	expand := func(p string) string {
		if strings.HasPrefix(p, "~/") {
			return filepath.Join(e.home, p[2:])
		}
		return p
	}
	checked := 0
	for _, gc := range files {
		if _, err := os.Stat(gc); err != nil {
			continue
		}
		checked++
		get := func(key string) string {
			v, _ := run(ctx, e.git, "config", "--file", gc, "--get", key)
			return v
		}
		if sc := get("core.sshCommand"); sc != "" {
			if m := kexOpt.FindStringSubmatch(sc); m != nil {
				checkKex(r, algScope{who: "git", where: gc + " (core.sshCommand)", ordered: true, recKex: e.recKex,
					howTo: "Remove the -o KexAlgorithms=... option from core.sshCommand so git uses the ssh client defaults, or set:"}, m[1])
			}
			if m := identOpt.FindStringSubmatch(sc); m != nil {
				idf := expand(m[1])
				if !strings.HasPrefix(idf, sshDir) { // keys in ~/.ssh are covered by the SSH keys check
					if _, err := os.Stat(idf + ".pub"); err == nil {
						e.checkKeyFile(r, "user", idf+".pub")
					}
				}
			}
		}
		if get("gpg.format") == "ssh" {
			sk := get("user.signingkey")
			switch {
			case sk == "":
			case strings.HasPrefix(sk, "key::"):
				if k, _, err := ParseKeyLine(strings.TrimPrefix(sk, "key::")); err == nil {
					e.reportKey(r, "signing", gc+" (user.signingkey, inline "+k.String()+" key)", k)
				}
			default:
				p := expand(sk)
				if _, err := os.Stat(p + ".pub"); err == nil {
					p += ".pub"
				}
				b, err := os.ReadFile(p)
				if err != nil {
					r.Review("Git signing key file is missing", gc+" (user.signingkey = "+sk+")",
						"Point user.signingkey at an existing key, or remove the setting.")
					break
				}
				if k, _, err := ParseKeyLine(string(b)); err == nil {
					if strings.HasPrefix(p, sshDir) && k.Rate() != Fix {
						r.Note("Git signing key " + p + " (" + k.String() + ") is rated under SSH keys.")
					} else {
						e.reportKey(r, "signing", keyWhere(p, k, "")+", git signing key", k)
					}
				}
			}
		}
	}
	if v := os.Getenv("GIT_SSH_COMMAND"); v != "" {
		if m := kexOpt.FindStringSubmatch(v); m != nil {
			checkKex(r, algScope{who: "git", where: "GIT_SSH_COMMAND environment variable", ordered: true, recKex: e.recKex,
				howTo: "Remove the KexAlgorithms option from GIT_SSH_COMMAND, or set:"}, m[1])
		}
	}
	if checked == 0 {
		r.Note("No git config files found.")
	} else {
		r.Note("Git commit signing over OpenPGP is covered by the GPG check.")
	}
}

// ---------------------------------------------------------------------------
// GPG
// ---------------------------------------------------------------------------

func (e *sysEnv) checkGPG(ctx context.Context, r *Reporter) {
	if e.gpg == "" {
		r.Note("GnuPG is not installed.")
		return
	}
	args := []string{"--batch", "--list-secret-keys", "--with-colons"}
	if e.admin && os.Getenv("SUDO_USER") != "" {
		args = append([]string{"--homedir", filepath.Join(e.home, ".gnupg")}, args...)
	}
	out, err := run(ctx, e.gpg, args...)
	if err != nil && out == "" {
		r.Note("Could not list GPG keys.")
		return
	}
	n := 0
	var keyID, uid string
	type pending struct {
		k  KeyInfo
		id string
		pq bool
	}
	var keys []pending
	flush := func() {
		for _, p := range keys {
			where := "GPG key " + p.id
			if uid != "" {
				where += " (" + uid + ")"
			}
			where += ": " + p.k.String()
			switch {
			case p.pq:
				r.Pass(where + " is post-quantum")
			case p.k.Rate() == Fix:
				r.Fix("Weak GPG key (DSA, ElGamal, RSA under 3072, or NIST P-256)", where,
					"Create a new key and move signing and encryption to it:\n    gpg --quick-gen-key 'Name <email>' rsa3072 sign,cert 2y\n"+
						"GnuPG 2.5+ adds post-quantum (Kyber/ML-KEM) encryption keys. Publish the new key, then revoke the old one.")
			default:
				r.Plan("GPG keys that are fine today but not quantum-safe", where,
					"Keep these on your migration list. GnuPG 2.5+ supports post-quantum (Kyber/ML-KEM) encryption subkeys.")
			}
		}
		keys = nil
		uid = ""
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 10 {
			continue
		}
		switch f[0] {
		case "sec":
			flush()
			n++
			keyID = f[4]
			fallthrough
		case "ssb":
			if f[1] == "r" || f[1] == "e" { // revoked or expired
				continue
			}
			bits, _ := strconv.Atoi(f[2])
			curve := ""
			if len(f) > 16 {
				curve = strings.ToLower(f[16])
			}
			id := keyID
			if f[0] == "ssb" {
				id = keyID + " subkey " + f[4]
			}
			keys = append(keys, pending{gpgKeyInfo(f[3], bits, curve), id, strings.Contains(curve, "ky") || strings.Contains(curve, "mlkem")})
		case "uid":
			if uid == "" {
				uid = f[9]
			}
		}
	}
	flush()
	if n == 0 {
		r.Note("No GPG secret keys found.")
	}
}

func gpgKeyInfo(algo string, bits int, curve string) KeyInfo {
	switch algo {
	case "1", "2", "3":
		return KeyInfo{Family: "RSA", Bits: bits}
	case "16", "20":
		return KeyInfo{Family: "DSA"} // ElGamal: same treatment as DSA
	case "17":
		return KeyInfo{Family: "DSA"}
	case "18", "19":
		switch {
		case strings.Contains(curve, "25519"), strings.Contains(curve, "448"):
			return KeyInfo{Family: "ED25519"}
		case strings.Contains(curve, "p256"), strings.Contains(curve, "256"):
			return KeyInfo{Family: "ECDSA", Curve: "P-256"}
		case strings.Contains(curve, "384"):
			return KeyInfo{Family: "ECDSA", Curve: "P-384"}
		case strings.Contains(curve, "521"):
			return KeyInfo{Family: "ECDSA", Curve: "P-521"}
		}
	case "22":
		return KeyInfo{Family: "ED25519"}
	}
	return KeyInfo{Family: "UNKNOWN", Name: "algorithm " + algo + " " + curve}
}

// ---------------------------------------------------------------------------
// TLS libraries and system policy
// ---------------------------------------------------------------------------

var opensslVer = regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)\.(\d+)`)

func (e *sysEnv) checkTLSLibs(ctx context.Context, r *Reporter) {
	if e.openssl != "" {
		v, _ := run(ctx, e.openssl, "version")
		where := e.openssl + ": " + v
		switch m := opensslVer.FindStringSubmatch(v); {
		case strings.HasPrefix(v, "LibreSSL"):
			r.Review("TLS library without ML-KEM support (LibreSSL)", where,
				"LibreSSL has no NIST post-quantum TLS groups. Tools linked against it can't use post-quantum key exchange; install OpenSSL 3.5+ where that matters.")
		case m == nil:
		case atoi(m[1]) < 3:
			r.Fix("OpenSSL is end-of-life and has no post-quantum support", where,
				"Upgrade to OpenSSL 3.5 or newer (the first release with ML-KEM and the X25519MLKEM768 TLS group).")
		default:
			if atoi(m[1]) == 3 && atoi(m[2]) < 5 {
				r.Review("OpenSSL does not support ML-KEM", where,
					"Upgrade to OpenSSL 3.5 or newer for ML-KEM and hybrid TLS groups (X25519MLKEM768, SecP384r1MLKEM1024).")
			} else if kems, _ := run(ctx, e.openssl, "list", "-kem-algorithms"); strings.Contains(kems, "MLKEM") || strings.Contains(kems, "ML-KEM") {
				r.Pass(where + " supports ML-KEM")
			}
		}
	} else {
		r.Note("No openssl command on PATH.")
	}

	// RHEL, Fedora and friends: system-wide crypto policy.
	if p := lookPath("update-crypto-policies"); p != "" {
		pol, _ := run(ctx, p, "--show")
		switch {
		case strings.HasPrefix(pol, "LEGACY"):
			r.Fix("System crypto policy allows legacy algorithms", "update-crypto-policies: "+pol,
				"Switch back to the default policy (or FUTURE):\n    update-crypto-policies --set DEFAULT")
		case pol != "":
			r.Pass("System crypto policy is " + pol)
		}
	}

	if runtime.GOOS == "windows" {
		e.checkSchannel(ctx, r)
	}
}

// checkSchannel reads the Windows TLS protocol switches.
func (e *sysEnv) checkSchannel(ctx context.Context, r *Reporter) {
	const base = `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`
	enabled := func(proto, side string) (bool, bool) {
		out, err := run(ctx, "reg", "query", base+proto+`\`+side, "/v", "Enabled")
		if err != nil {
			return false, false // not set: Windows default applies
		}
		return strings.Contains(out, "0x1") || strings.Contains(strings.ToLower(out), "0xffffffff"), true
	}
	for _, p := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"} {
		for _, side := range []string{"Server", "Client"} {
			if on, set := enabled(p, side); set && on {
				r.Fix("Old TLS versions turned on in Windows (Schannel)", p+" "+side,
					"Set the Enabled value to 0 under:\n    "+base+p+`\`+side+"\nthen restart.")
			}
		}
	}
	if on, set := enabled("TLS 1.3", "Server"); set && !on {
		r.Fix("TLS 1.3 is turned off in Windows (Schannel)", "TLS 1.3 Server",
			"Set Enabled to 1 (or delete the value) under:\n    "+base+`TLS 1.3\Server`)
	}
	r.Note("Windows post-quantum TLS (ML-KEM in Schannel) is not checked.")
}

// ---------------------------------------------------------------------------
// Web server TLS configs and their certificates
// ---------------------------------------------------------------------------

var (
	nginxDirs  = []string{"/etc/nginx", "/usr/local/etc/nginx", "/opt/homebrew/etc/nginx"}
	apacheDirs = []string{"/etc/apache2", "/etc/httpd", "/usr/local/etc/httpd", "/opt/homebrew/etc/httpd"}
	directive  = regexp.MustCompile(`(?i)^\s*(ssl_protocols|ssl_ecdh_curve|ssl_certificate|SSLProtocol|SSLCertificateFile|SSLOpenSSLConfCmd)\s+(.+?);?\s*$`)
)

func (e *sysEnv) checkWebTLS(ctx context.Context, r *Reporter) {
	found, settings := 0, 0
	certs := map[string]bool{}
	for _, set := range []struct {
		dirs []string
		kind string
	}{{nginxDirs, "nginx"}, {apacheDirs, "apache"}} {
		for _, root := range set.dirs {
			if _, err := os.Stat(root); err != nil {
				continue
			}
			found++
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil || ctx.Err() != nil {
					return nil
				}
				if d.IsDir() {
					if strings.Count(strings.TrimPrefix(p, root), string(filepath.Separator)) > 3 {
						return filepath.SkipDir
					}
					return nil
				}
				if fi, err := d.Info(); err != nil || fi.Size() > 1<<20 || strings.HasSuffix(p, ".types") {
					return nil
				}
				settings += e.scanWebConf(r, root, p, certs)
				return nil
			})
		}
	}
	live, _ := filepath.Glob("/etc/letsencrypt/live/*/cert.pem")
	for _, c := range live {
		certs[c] = true
	}
	for c := range certs {
		checkCertFile(r, c)
	}
	switch {
	case found == 0 && len(live) == 0:
		r.Note("No nginx or Apache configuration found.")
	case found > 0 && settings == 0:
		r.Note("Found nginx or Apache, but no TLS settings in its configuration.")
	}
}

// scanWebConf checks one config file and returns how many TLS settings it has.
func (e *sysEnv) scanWebConf(r *Reporter, root, path string, certs map[string]bool) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n := 0
	for i, line := range strings.Split(string(b), "\n") {
		if c := strings.Index(line, "#"); c >= 0 {
			line = line[:c]
		}
		m := directive.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n++
		where := path + " line " + strconv.Itoa(i+1)
		key, val := strings.ToLower(m[1]), strings.TrimSpace(m[2])
		switch key {
		case "ssl_protocols":
			reportTLSVersions(r, where, nginxProtocols(val), "ssl_protocols TLSv1.3;")
		case "sslprotocol":
			reportTLSVersions(r, where, apacheProtocols(val), "SSLProtocol -all +TLSv1.3")
		case "ssl_ecdh_curve":
			reportGroups(r, where, val, "ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;")
		case "sslopensslconfcmd":
			if f := strings.Fields(val); len(f) == 2 && (strings.EqualFold(f[0], "Groups") || strings.EqualFold(f[0], "Curves")) {
				reportGroups(r, where, f[1], "SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1")
			}
		case "ssl_certificate", "sslcertificatefile":
			p := strings.Trim(val, `"'`)
			if strings.Contains(p, "$") || strings.HasPrefix(p, "data:") {
				continue
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(root, p)
			}
			certs[p] = true
		}
	}
	return n
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func nginxProtocols(v string) map[string]bool {
	set := map[string]bool{}
	for _, p := range strings.Fields(v) {
		set[p] = true
	}
	return set
}

// apacheProtocols applies SSLProtocol's all/+/- syntax.
func apacheProtocols(v string) map[string]bool {
	set := map[string]bool{}
	all := []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
	for _, p := range strings.Fields(v) {
		op := byte(0)
		if p[0] == '+' || p[0] == '-' {
			op, p = p[0], p[1:]
		}
		names := []string{p}
		if strings.EqualFold(p, "all") {
			names = all
		}
		for _, n := range names {
			if op == '-' {
				delete(set, n)
			} else {
				set[n] = true
			}
		}
	}
	return set
}

func reportTLSVersions(r *Reporter, where string, set map[string]bool, rec string) {
	if set["SSLv3"] || set["TLSv1"] || set["TLSv1.1"] {
		r.Fix("Old TLS versions enabled (TLS 1.0/1.1 or SSL)", where, "Allow only TLS 1.3 (and 1.2 while clients still need it):\n    "+rec)
	}
	switch {
	case !set["TLSv1.3"]:
		r.Fix("TLS 1.3 is not enabled", where, "NSA calls for TLS 1.3 with post-quantum key exchange:\n    "+rec)
	case set["TLSv1.2"]:
		r.Plan("TLS 1.2 still enabled", where,
			"TLS 1.2 has no post-quantum key exchange, so clients can fall back to classical crypto. Turn it off once clients allow:\n    "+rec)
	default:
		r.Pass("TLS 1.3 only: " + where)
	}
}

func reportGroups(r *Reporter, where, val, rec string) {
	if strings.Contains(strings.ToUpper(val), "MLKEM") {
		r.Pass("Post-quantum TLS groups listed: " + where)
		return
	}
	r.Fix("Post-quantum TLS key exchange turned off by an explicit group list", where+": "+val,
		"A fixed group list replaces OpenSSL's defaults, which include ML-KEM. Put the hybrids first (needs OpenSSL 3.5+):\n    "+rec)
}

func checkCertFile(r *Reporter, path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		r.Note("Could not read certificate " + path + ".")
		return
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return
	}
	reportCert(r, c, path)
}
