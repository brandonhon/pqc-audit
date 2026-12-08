package audit

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A tlsConfRule finds one setting in a server's config. Group 1 of re is
// the value; kind says how to read it.
type tlsConfRule struct {
	re   *regexp.Regexp
	kind string // list | apache | postfix | min | groups | cert | no13
	rec  string // the setting to suggest
}

// tlsConfSource is one server program: where its config lives and what to read.
type tlsConfSource struct {
	name      string
	paths     []string // directories (walked) or file globs
	comments  string   // characters that start a comment
	rules     []tlsConfRule
	missing   func(r *Reporter, file string) // when no version setting was found
	every     bool                           // read every location, not just the first that exists
	continued bool                           // a line starting with white space continues the one before (Postfix)
}

// rule builds a case-insensitive tlsConfRule.
func rule(re, kind, rec string) tlsConfRule {
	return tlsConfRule{regexp.MustCompile(`(?i)` + re), kind, rec}
}

// recGroups is the recommended TLS group list: post-quantum hybrids first.
const recGroups = "X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1"

// tlsConfSources are the servers whose TLS settings are read.
var tlsConfSources = []tlsConfSource{
	{name: "nginx", comments: "#",
		paths: []string{"/etc/nginx", "/usr/local/etc/nginx", "/opt/homebrew/etc/nginx"},
		rules: []tlsConfRule{
			rule(`^\s*ssl_protocols\s+([^;]+)`, "list", "ssl_protocols TLSv1.3;"),
			rule(`^\s*ssl_ecdh_curve\s+([^;]+)`, "groups", "ssl_ecdh_curve "+recGroups+";"),
			rule(`^\s*ssl_certificate\s+([^;]+)`, "cert", ""),
		}},
	{name: "Apache", comments: "#",
		paths: []string{"/etc/apache2", "/etc/httpd", "/usr/local/etc/httpd", "/opt/homebrew/etc/httpd"},
		rules: []tlsConfRule{
			rule(`^\s*SSLProtocol\s+(.+)`, "apache", "SSLProtocol -all +TLSv1.3"),
			rule(`^\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(\S+)`, "groups", "SSLOpenSSLConfCmd Groups "+recGroups),
			rule(`^\s*SSLCertificateFile\s+(\S+)`, "cert", ""),
		}},
	{name: "HAProxy", comments: "#",
		paths: []string{"/etc/haproxy", "/usr/local/etc/haproxy", "/opt/homebrew/etc/haproxy"},
		rules: []tlsConfRule{
			rule(`ssl-min-ver\s+(\S+)`, "min", "ssl-default-bind-options ssl-min-ver TLSv1.3"),
			rule(`\b(no-tlsv13)\b`, "no13", "remove no-tlsv13"),
			rule(`(?:ssl-default-bind-curves|\bcurves)\s+(\S+)`, "groups", "ssl-default-bind-curves "+recGroups),
			rule(`\bcrt\s+(\S+)`, "cert", ""),
		}},
	{name: "Caddy", comments: "#",
		paths: []string{"/etc/caddy", "/usr/local/etc/caddy", "/opt/homebrew/etc/caddy"},
		rules: []tlsConfRule{
			rule(`^\s*protocols\s+(\S+)`, "min", "protocols tls1.3"),
			rule(`^\s*curves\s+(.+)`, "groups", "curves x25519mlkem768 x25519 secp384r1"),
		}},
	{name: "Traefik", comments: "#",
		paths: []string{"/etc/traefik"},
		rules: []tlsConfRule{
			rule(`minVersion\s*[:=]\s*"?(VersionTLS1\d)`, "min", "minVersion: VersionTLS13"),
			rule(`curvePreferences\s*[:=]\s*\[([^\]]+)\]`, "groups", "curvePreferences: [X25519MLKEM768, X25519, CurveP384]"),
			rule(`certFile\s*[:=]\s*"?([^"\s]+)`, "cert", ""),
		}},
	{name: "Postfix", comments: "#", continued: true,
		paths: []string{"/etc/postfix/main.cf", "/usr/local/etc/postfix/main.cf", "/opt/homebrew/etc/postfix/main.cf"},
		rules: []tlsConfRule{
			rule(`^\s*(?:smtpd|smtp|lmtp)_tls_(?:mandatory_)?protocols\s*=\s*(.+)`, "postfix", "smtpd_tls_protocols = >=TLSv1.3"),
			rule(`^\s*tls_eecdh_auto_curves\s*=\s*(.+)`, "groups", "tls_eecdh_auto_curves = X25519MLKEM768 X25519 secp384r1"),
			rule(`^\s*smtpd_tls_cert_file\s*=\s*(\S+)`, "cert", ""),
			rule(`^\s*smtpd_tls_chain_files\s*=\s*(.+)`, "cert", ""),
		},
		missing: func(r *Reporter, file string) {
			r.Review("Postfix uses its default TLS versions, which allow TLS 1.0 and 1.1", file,
				"Set the versions explicitly. Mail servers usually keep TLS 1.2 for other servers' sake:\n    smtpd_tls_protocols = >=TLSv1.2\n    smtp_tls_protocols = >=TLSv1.2")
		}},
	{name: "Dovecot", comments: "#",
		paths: []string{"/etc/dovecot", "/usr/local/etc/dovecot", "/opt/homebrew/etc/dovecot"},
		rules: []tlsConfRule{
			rule(`^\s*ssl_min_protocol\s*=\s*(\S+)`, "min", "ssl_min_protocol = TLSv1.3"),
			rule(`^\s*ssl_curve_list\s*=\s*(\S+)`, "groups", "ssl_curve_list = "+recGroups),
			rule(`^\s*ssl_(?:server_)?cert(?:_file)?\s*=\s*<?(\S+)`, "cert", ""),
		}},
	{name: "PostgreSQL", comments: "#",
		paths: []string{
			"/etc/postgresql/*/main/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf",
			"/var/lib/postgresql/data/postgresql.conf", "/usr/local/var/postgres*/postgresql.conf", "/opt/homebrew/var/postgres*/postgresql.conf",
			`C:\Program Files\PostgreSQL\*\data\postgresql.conf`,
		},
		rules: []tlsConfRule{
			rule(`^\s*ssl_min_protocol_version\s*=\s*'?([^'\s]+)`, "min", "ssl_min_protocol_version = 'TLSv1.3'"),
			rule(`^\s*(?:ssl_groups|ssl_ecdh_curve)\s*=\s*'?([^'\s]+)`, "groups", "ssl_groups = '"+recGroups+"'"),
			rule(`^\s*ssl_cert_file\s*=\s*'?([^'\s]+)`, "cert", ""),
		}},
	{name: "MySQL/MariaDB", comments: "#;", every: true,
		paths: []string{"/etc/mysql", "/etc/my.cnf", "/etc/my.cnf.d", "/usr/local/etc/my.cnf", "/opt/homebrew/etc/my.cnf"},
		rules: []tlsConfRule{
			rule(`^\s*tls[_-]version\s*=\s*(.+)`, "list", "tls_version = TLSv1.3"),
			rule(`^\s*ssl[_-]cert\s*=\s*(\S+)`, "cert", ""),
		}},
}

// normVer maps the many spellings of a protocol version (TLSv1.2, tls1.2,
// VersionTLS12, TLSv1_2, 1.2) to "1.0".."1.3", or "ssl" for SSLv2/v3.
func normVer(s string) string {
	s = strings.ToLower(strings.Trim(s, `"' ;`))
	if strings.HasPrefix(s, "ssl") {
		return "ssl"
	}
	s = strings.TrimPrefix(s, "version")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "tlsv"), "tls")
	s = strings.ReplaceAll(s, "_", ".")
	switch s {
	case "1", "1.0", "10":
		return "1.0"
	case "1.1", "11":
		return "1.1"
	case "1.2", "12":
		return "1.2"
	case "1.3", "13":
		return "1.3"
	}
	return ""
}

// allVers are the TLS versions, oldest first.
var allVers = []string{"1.0", "1.1", "1.2", "1.3"}

// splitVals splits a setting on spaces, tabs, commas and colons.
func splitVals(v string) []string {
	return strings.FieldsFunc(v, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' || c == ':' })
}

// listVersions: the versions named are the ones enabled.
func listVersions(v string) map[string]bool {
	set := map[string]bool{}
	for _, t := range splitVals(v) {
		if n := normVer(t); n != "" {
			set[n] = true
		}
	}
	return set
}

// minVersions: everything from the named version up.
func minVersions(v string) map[string]bool {
	set := map[string]bool{}
	f := strings.Fields(v)
	if len(f) == 0 {
		return set
	}
	min := normVer(f[0])
	on := false
	for _, n := range allVers {
		on = on || n == min
		if on {
			set[n] = true
		}
	}
	return set
}

// apacheProtocols applies SSLProtocol's all/+/- syntax.
func apacheProtocols(v string) map[string]bool {
	set := map[string]bool{}
	for _, p := range strings.Fields(v) {
		op := byte(0)
		if p[0] == '+' || p[0] == '-' {
			op, p = p[0], p[1:]
		}
		names := []string{normVer(p)}
		if strings.EqualFold(p, "all") {
			names = allVers
		}
		for _, n := range names {
			if op == '-' {
				delete(set, n)
			} else if n != "" {
				set[n] = true
			}
		}
	}
	return set
}

// postfixProtocols reads ">=TLSv1.2", "<=TLSv1.3", "!SSLv3, !TLSv1" and plain lists.
func postfixProtocols(v string) map[string]bool {
	var plain []string
	lo, hi := "1.0", "1.3"
	not := map[string]bool{}
	for _, t := range splitVals(v) {
		switch {
		case strings.HasPrefix(t, ">="):
			lo = normVer(t[2:])
		case strings.HasPrefix(t, "<="):
			hi = normVer(t[2:])
		case strings.HasPrefix(t, "!"):
			not[normVer(t[1:])] = true
		default:
			plain = append(plain, normVer(t))
		}
	}
	set := map[string]bool{}
	if len(plain) > 0 {
		for _, n := range plain {
			set[n] = true
		}
	} else {
		for _, n := range allVers {
			if n >= lo && n <= hi {
				set[n] = true
			}
		}
	}
	for n := range not {
		delete(set, n)
	}
	return set
}

// reportTLSVersions rates the set of enabled versions: TLS 1.0/1.1 must go,
// TLS 1.3 must be on, and TLS 1.2 is a classical fallback to plan away.
func reportTLSVersions(r *Reporter, where string, set map[string]bool, rec string) {
	if set["ssl"] || set["1.0"] || set["1.1"] {
		r.Fix("Old TLS versions enabled (TLS 1.0/1.1 or SSL)", where, "Allow only TLS 1.3 (and 1.2 while clients still need it):\n    "+rec)
	}
	switch {
	case !set["1.3"]:
		r.Fix("TLS 1.3 is not enabled", where, "Enable it:\n    "+rec)
	case set["1.2"]:
		r.Plan("TLS 1.2 still enabled", where, "Turn TLS 1.2 off once your clients no longer need it:\n    "+rec)
	default:
		r.Pass("TLS 1.3 only: " + where)
	}
}

// reportGroups rates an explicit key exchange group list. Leaving it unset
// is fine: current libraries put ML-KEM in their defaults.
func reportGroups(r *Reporter, where, val, rec string) {
	if strings.EqualFold(strings.TrimSpace(val), "auto") { // the library's defaults
		return
	}
	if strings.Contains(strings.ToUpper(val), "MLKEM") {
		r.Pass("Post-quantum TLS groups listed: " + where)
		return
	}
	r.Fix("Post-quantum TLS key exchange turned off by an explicit group list", where+": "+strings.TrimSpace(val),
		"Put the post-quantum hybrids first (needs OpenSSL 3.5+ or Go 1.24+), or remove the line to use the library's defaults:\n    "+rec)
}

// inactiveConf reports whether a config file is a backup or package copy
// that the server doesn't load.
func inactiveConf(p string) bool {
	for _, s := range []string{".types", ".dpkg-dist", ".dpkg-old", ".dpkg-new", ".rpmsave", ".rpmnew", ".rpmorig",
		".bak", ".orig", ".old", ".save", ".disabled", "~"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

// scanTLSConf applies a source's rules to one file. It returns how many
// settings matched and whether one of them set the protocol versions.
func scanTLSConf(r *Reporter, src tlsConfSource, root, path string, certs map[string]string) (int, bool) {
	b, err := readSmall(path, 1<<20)
	if err != nil {
		return 0, false
	}
	n, versions := 0, false
	lines := strings.Split(string(b), "\n")
	if src.continued {
		// Join continuation lines onto their setting; the line number stays
		// the setting's. Emptied lines keep the numbering right.
		for i := len(lines) - 1; i > 0; i-- {
			if l := lines[i]; l != "" && (l[0] == ' ' || l[0] == '\t') && strings.TrimSpace(l) != "" {
				lines[i-1] += " " + strings.TrimSpace(l)
				lines[i] = ""
			}
		}
	}
	for i, line := range lines {
		if t := strings.TrimSpace(line); t != "" && strings.ContainsRune(src.comments, rune(t[0])) {
			continue
		}
		if c := strings.Index(line, " #"); c >= 0 {
			line = line[:c]
		}
		where := path + " line " + strconv.Itoa(i+1)
		for _, ru := range src.rules {
			for _, m := range ru.re.FindAllStringSubmatch(line, -1) {
				n++
				val := strings.TrimSpace(m[1])
				switch ru.kind {
				case "list":
					versions = true
					reportTLSVersions(r, where, listVersions(val), ru.rec)
				case "min":
					versions = true
					reportTLSVersions(r, where, minVersions(val), ru.rec)
				case "apache":
					versions = true
					reportTLSVersions(r, where, apacheProtocols(val), ru.rec)
				case "postfix":
					versions = true
					reportTLSVersions(r, where, postfixProtocols(val), ru.rec)
				case "groups":
					reportGroups(r, where, val, ru.rec)
				case "no13":
					r.Fix("TLS 1.3 is turned off", where, "NSA calls for TLS 1.3 with post-quantum key exchange: "+ru.rec+".")
				case "cert":
					for _, p := range splitVals(strings.ReplaceAll(val, ",", " ")) {
						addCertPath(certs, strings.Trim(p, `"'`), root, filepath.Dir(path), src.name)
					}
				}
			}
		}
	}
	return n, versions
}

// addCertPath resolves a certificate path from a config: relative paths are
// tried against the config root, then the file's own directory.
func addCertPath(certs map[string]string, p, root, dir, user string) {
	if p == "" || strings.ContainsAny(p, "$%{") || strings.HasPrefix(p, "data:") {
		return
	}
	cands := []string{p}
	if !filepath.IsAbs(p) {
		cands = []string{filepath.Join(root, p), filepath.Join(dir, p)}
	}
	for _, c := range cands {
		fi, err := os.Stat(c)
		switch {
		case err != nil:
			continue
		case fi.IsDir(): // HAProxy crt can name a directory of PEM files
			ms, _ := filepath.Glob(filepath.Join(c, "*.pem"))
			for _, m := range ms {
				certs[m] = user
			}
		default:
			certs[c] = user
		}
		return
	}
}

// checkServerTLS is the "Server TLS settings" check: each known server's
// config, then the certificates those configs point at.
func (e *sysEnv) checkServerTLS(ctx context.Context, r *Reporter) {
	certs := map[string]string{} // path -> the server that uses it
	var found []string
	for _, src := range tlsConfSources {
		var roots []string
		for _, pat := range src.paths {
			matches, _ := filepath.Glob(pat)
			roots = append(roots, matches...)
			if len(matches) > 0 && !src.every {
				break // the first location that exists is the one in use
			}
		}
		if len(roots) == 0 {
			continue
		}
		found = append(found, src.name)
		for _, root := range roots {
			dir := root
			if fi, err := os.Stat(root); err == nil && !fi.IsDir() {
				dir = filepath.Dir(root)
			}
			versionSet := false
			walkFiles(ctx, root, 4, func(p string) {
				// Debian keeps turned-off sites and modules in *-available;
				// the ones in use are linked from *-enabled.
				if strings.Contains(p, "-available"+string(filepath.Separator)) || inactiveConf(p) {
					return
				}
				_, v := scanTLSConf(r, src, dir, p, certs)
				versionSet = versionSet || v
			})
			if !versionSet && src.missing != nil {
				src.missing(r, root)
			}
		}
	}
	paths := make([]string, 0, len(certs))
	for c := range certs {
		paths = append(paths, c)
	}
	sort.Strings(paths)
	for _, c := range paths {
		checkCertFileAs(r, c, c+", used by "+certs[c])
	}
	if len(found) == 0 {
		r.Note("No nginx, Apache, HAProxy, Caddy, Traefik, Postfix, Dovecot, PostgreSQL or MySQL/MariaDB configuration found.")
	} else {
		r.Note("Read the TLS settings of: " + strings.Join(found, ", ") + ". Settings left at their defaults depend on the server's version and TLS library.")
	}
}

// checkCertFileAs rates the first certificate in a PEM file; where
// describes it in findings (often just the path).
func checkCertFileAs(r *Reporter, path, where string) {
	b, err := readSmall(path, 1<<20)
	if err != nil {
		r.Note("Could not read certificate " + path + ".")
		return
	}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			return
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			reportCert(r, c, where)
		}
		return
	}
}
