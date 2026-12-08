package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// checkGPG rates the secret keys in the user's GnuPG keyring. Their uid
// line comes after the key lines, so keys are held until it is read.
func (e *sysEnv) checkGPG(ctx context.Context, r *Reporter) {
	if e.gpg == "" {
		r.Note(notFound("GnuPG", "gpg", "gpg2"))
		return
	}
	args := []string{"--batch", "--list-secret-keys", "--with-colons"}
	var out string
	var err error
	if e.admin && runtime.GOOS != "windows" && os.Getenv("SUDO_USER") != "" {
		// Under sudo, run gpg as that user: as root it would read their
		// gpg.conf, which can name a program to start, so the user could
		// make root run anything.
		out, err = run(ctx, "sudo", append([]string{"-n", "-u", e.user, e.gpg, "--homedir", filepath.Join(e.home, ".gnupg")}, args...)...)
	} else {
		out, err = run(ctx, e.gpg, args...)
	}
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
			r.Asset(keyAsset(p.k, where, "gpg"))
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

// gpgKeyInfo maps GnuPG's algorithm numbers (RFC 4880) to a KeyInfo.
// ElGamal is treated like DSA: both are old discrete-log keys.
func gpgKeyInfo(algo string, bits int, curve string) KeyInfo {
	switch algo {
	case "1", "2", "3":
		return KeyInfo{Family: "RSA", Bits: bits}
	case "16", "17", "20":
		return KeyInfo{Family: "DSA"}
	case "18", "19":
		switch {
		case strings.Contains(curve, "25519"), strings.Contains(curve, "448"):
			return KeyInfo{Family: "ED25519"}
		case strings.Contains(curve, "256"):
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

var (
	leadingDigits = regexp.MustCompile(`^\d+`)
	opensslVer    = regexp.MustCompile(`OpenSSL[ /](\d+)\.(\d+)\.(\d+)`)
	inParens      = regexp.MustCompile(`\([^)]*\)`)
	curlTLS       = regexp.MustCompile(`(OpenSSL|LibreSSL|BoringSSL|GnuTLS|wolfSSL|mbedTLS|Schannel|SecureTransport|rustls|AWS-LC)[/ ]?(\S*)`)
	javaProp      = regexp.MustCompile(`(?m)^\s*(java\.home|java\.version) = (.+)$`)
)

// libName finds a TLS library and its version in a version banner.
var libName = regexp.MustCompile(`(OpenSSL|LibreSSL|BoringSSL|AWS-LC)[ /]?(\d[\w.]*)?`)

// shortLib trims a version banner ("OpenSSL 3.6.3 9 Jun 2026 (Library: ...)")
// to the library and version ("OpenSSL 3.6.3").
func shortLib(v string) string {
	if m := libName.FindStringSubmatch(v); m != nil {
		return strings.TrimSpace(m[1] + " " + m[2])
	}
	return v
}

// rateTLSLib grades the TLS library a program uses, from its version
// string such as "OpenSSL 3.0.13". It returns false when the library isn't
// one it knows how to grade.
func rateTLSLib(r *Reporter, program, v string) bool {
	where := program + " uses " + shortLib(v)
	switch m := opensslVer.FindStringSubmatch(v); {
	case strings.Contains(v, "LibreSSL"):
		r.Review("TLS library without ML-KEM support (LibreSSL)", where,
			"LibreSSL has no NIST post-quantum TLS groups. Programs linked against it can't use post-quantum key exchange; use OpenSSL 3.5+ builds where that matters.")
	case strings.Contains(v, "BoringSSL"), strings.Contains(v, "AWS-LC"):
		r.Pass(where + ", which supports ML-KEM")
	case m == nil:
		return false
	case atoi(m[1]) < 3:
		r.Fix("OpenSSL is end-of-life and has no post-quantum support", where,
			"Upgrade to OpenSSL 3.5 or newer (the first release with ML-KEM and the X25519MLKEM768 TLS group).")
	case atoi(m[1]) == 3 && atoi(m[2]) < 5:
		r.Review("OpenSSL does not support ML-KEM", where,
			"Upgrade to OpenSSL 3.5 or newer for ML-KEM and hybrid TLS groups (X25519MLKEM768, SecP384r1MLKEM1024).")
	default:
		r.Pass(where + ", which supports ML-KEM")
	}
	return true
}

// checkTLSLibs is the "TLS libraries and runtimes" check.
func (e *sysEnv) checkTLSLibs(ctx context.Context, r *Reporter) {
	if e.openssl != "" {
		v, _ := run(ctx, e.openssl, "version")
		rateTLSLib(r, "The openssl command ("+e.openssl+")", v)
	} else {
		r.Note(notFound("The openssl command", "openssl"))
	}

	// Programs bundle or link their own TLS library, which may differ from
	// the openssl command.
	for _, py := range []string{"python3", "python"} {
		if p := lookPath(py); p != "" {
			// -I: ignore the environment and the current folder, so no
			// other module named ssl can be imported.
			if v, err := run(ctx, p, "-I", "-c", "import ssl; print(ssl.OPENSSL_VERSION)"); err == nil {
				rateTLSLib(r, "Python ("+p+")", v)
			}
			break
		}
	}
	if p := lookPath("node"); p != "" {
		if v, err := run(ctx, p, "-p", "process.versions.openssl"); err == nil && v != "" && v != "undefined" {
			rateTLSLib(r, "Node.js ("+p+")", "OpenSSL "+v)
		}
	}
	if p := lookPath("curl"); p != "" {
		if out, err := run(ctx, p, "--version"); err == nil {
			first, _, _ := strings.Cut(out, "\n")
			// A TLS library in parentheses is one curl was built with but
			// doesn't use by default.
			first = inParens.ReplaceAllString(first, "")
			if m := curlTLS.FindStringSubmatch(first); m != nil {
				lib := strings.TrimSpace(m[1] + " " + m[2])
				if !rateTLSLib(r, "curl ("+p+")", strings.Replace(lib, "/", " ", 1)) {
					r.Note(p + " uses " + lib + ", which this audit can't grade for ML-KEM.")
				}
			}
		}
	}
	e.checkJava(ctx, r)

	// RHEL, Fedora and friends: system-wide crypto policy.
	if p := lookPath("update-crypto-policies"); p != "" {
		pol, _ := run(ctx, p, "--show")
		up := strings.ToUpper(pol)
		switch {
		// LEGACY, or a subpolicy that turns SHA-1 or RC4 back on.
		case strings.HasPrefix(up, "LEGACY") || strings.Contains(up, ":SHA1") || strings.Contains(up, ":AD-SUPPORT"):
			r.Fix("System crypto policy allows legacy algorithms", "update-crypto-policies: "+pol,
				"Switch back to the default policy (or FUTURE), without the SHA1 or AD-SUPPORT subpolicies:\n    update-crypto-policies --set DEFAULT")
		case strings.HasPrefix(up, "FUTURE") || strings.Contains(up, "PQ"):
			r.Pass("System crypto policy is " + pol)
		case pol != "":
			r.Note("System crypto policy is " + pol + ". Whether it includes ML-KEM depends on the OS release (RHEL 10 and Fedora 42 do).")
		}
	}

	if runtime.GOOS == "windows" {
		e.checkSchannel(ctx, r)
	}
}

// checkJava looks at the Java on PATH: whether it has ML-KEM, and whether
// its security policy still allows TLS 1.0/1.1.
func (e *sysEnv) checkJava(ctx context.Context, r *Reporter) {
	java := lookPath("java")
	if java == "" {
		return
	}
	out, _ := run(ctx, java, "-XshowSettings:properties", "-version")
	props := map[string]string{}
	for _, m := range javaProp.FindAllStringSubmatch(out, -1) {
		props[m[1]] = strings.TrimSpace(m[2])
	}
	ver, home := props["java.version"], props["java.home"]
	if ver == "" {
		return
	}
	major := atoi(leadingDigits.FindString(strings.TrimPrefix(ver, "1.")))
	where := "Java " + ver + " (" + java + ")"
	if major < 24 {
		r.Review("Java does not support ML-KEM", where,
			"JDK 24 added ML-KEM and ML-DSA (JEPs 496 and 497). Upgrade to a current JDK; hybrid post-quantum TLS needs a recent release too.")
	} else {
		r.Pass(where + " supports ML-KEM")
	}
	for _, f := range []string{filepath.Join(home, "conf", "security", "java.security"), filepath.Join(home, "lib", "security", "java.security")} {
		b, err := readSmall(f, 1<<20)
		if err != nil {
			continue
		}
		disabled := javaSecurityProp(string(b), "jdk.tls.disabledAlgorithms")
		var allowed []string
		for _, v := range []string{"SSLv3", "TLSv1", "TLSv1.1"} {
			if !slices.Contains(splitVals(strings.ReplaceAll(disabled, ",", " ")), v) {
				allowed = append(allowed, v)
			}
		}
		if len(allowed) > 0 {
			r.Fix("Java allows old TLS versions", f+": "+strings.Join(allowed, ", ")+" not in jdk.tls.disabledAlgorithms",
				"Add them back to jdk.tls.disabledAlgorithms (current JDKs disable them by default):\n    jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, ...")
		} else {
			r.Pass("Java turns off TLS 1.0 and 1.1 (" + f + ")")
		}
		break
	}
}

// javaSecurityProp reads a property from java.security, joining lines
// continued with a trailing backslash.
func javaSecurityProp(text, key string) string {
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, l := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == key {
			return strings.Join(strings.Fields(v), " ")
		}
	}
	return ""
}

// krbEnctypes finds the krb5.conf settings that choose encryption types.
var krbEnctypes = regexp.MustCompile(`(?i)^\s*(allow_weak_crypto|permitted_enctypes|default_tkt_enctypes|default_tgs_enctypes|supported_enctypes)\s*=\s*(.+)$`)

// checkKerberos rates krb5.conf. Kerberos is symmetric crypto, so the
// quantum concern is key length: CNSA wants AES-256.
func (e *sysEnv) checkKerberos(ctx context.Context, r *Reporter) {
	files := []string{"/etc/krb5.conf", "/usr/local/etc/krb5.conf", "/opt/homebrew/etc/krb5.conf",
		`C:\ProgramData\MIT\Kerberos5\krb5.ini`}
	more, _ := filepath.Glob("/etc/krb5.conf.d/*")
	if e.checkKerberosFiles(r, append(files, more...)) == 0 {
		r.Note("No Kerberos configuration found.")
	}
}

// checkKerberosFiles rates the encryption settings in each krb5 file and
// returns how many could be read.
func (e *sysEnv) checkKerberosFiles(r *Reporter, files []string) int {
	n := 0
	for _, f := range files {
		b, err := readSmall(f, 1<<20)
		if err != nil {
			continue
		}
		n++
		for i, l := range strings.Split(string(b), "\n") {
			m := krbEnctypes.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			where := fmt.Sprintf("%s line %d", f, i+1)
			key, val := strings.ToLower(m[1]), strings.ToLower(m[2])
			if key == "allow_weak_crypto" {
				if v := strings.TrimSpace(val); slices.Contains([]string{"true", "t", "yes", "y", "on", "1"}, v) {
					r.Fix("Kerberos allows weak encryption (allow_weak_crypto)", where, "Remove the line or set:\n    allow_weak_crypto = false")
				}
				continue
			}
			var weak, aes128 []string
			for _, t := range splitVals(val) {
				switch {
				case strings.HasPrefix(t, "-"): // removes the type (krb5 1.18+)
				case strings.Contains(t, "des") || strings.Contains(t, "rc4") || strings.Contains(t, "arcfour"):
					weak = append(weak, t)
				case strings.Contains(t, "aes128"):
					aes128 = append(aes128, t)
				}
			}
			if len(weak) > 0 {
				r.Fix("Weak Kerberos encryption types allowed (DES, 3DES, RC4)", where+": "+strings.Join(weak, ", "),
					"Allow only AES-256 types:\n    "+key+" = aes256-cts-hmac-sha384-192 aes256-cts-hmac-sha1-96")
			}
			if len(aes128) > 0 {
				r.Plan("Kerberos allows AES-128", where+": "+strings.Join(aes128, ", "),
					"CNSA requires AES-256. Remove the aes128 types once every client and KDC supports AES-256.")
			}
		}
	}
	return n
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

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }
