package audit

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Recommended settings, CNSA-leaning: AES-256 and SHA-2 MACs first.
const (
	recKexDefault = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
	recCiphers    = "aes256-gcm@openssh.com,aes256-ctr,chacha20-poly1305@openssh.com"
	recMACs       = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
	p256Algs      = "ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
)

// hasAlg reports whether a comma list holds any of names exactly.
func hasAlg(list string, names ...string) bool {
	for _, a := range splitList(list) {
		if slices.Contains(names, a) {
			return true
		}
	}
	return false
}

// isPQKex reports whether an SSH key exchange is post-quantum.
func isPQKex(a string) bool { return strings.Contains(a, "mlkem") || strings.Contains(a, "sntrup") }

// splitList splits a comma-separated algorithm list.
func splitList(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// algScope says whose algorithm list is checked and how to change it.
type algScope struct {
	who     string // "SSH server", "SSH client", "git", or a remote host
	where   string
	howTo   string // how to apply a setting, e.g. "Set this in /etc/ssh/sshd_config:"
	after   string // a command to run after changing it, e.g. reloading sshd
	ordered bool   // the list's order is the preference order (client side)
	partial bool   // a +/- modifier list: only look for weak entries
	recKex  string
}

// fix is the fix text for changing a setting in this scope.
func (s algScope) fix(setting string) string {
	f := s.howTo + "\n    " + setting
	if s.after != "" {
		f += "\nThen run:\n    " + s.after
	}
	return f
}

// sshdDefaultKex is the KexAlgorithms list sshd uses when it isn't set,
// for an OpenSSH version given as major*100+minor. 10.0 made ML-KEM the
// default; 9.0 made sntrup761 the default; 9.9 added ML-KEM after it.
func sshdDefaultKex(n int) string {
	const classical = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"
	const dh = ",diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	switch {
	case n >= 1000:
		return "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," + classical
	case n >= 909:
		return "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256," + classical + dh
	case n >= 900:
		return "sntrup761x25519-sha512@openssh.com," + classical + dh
	}
	return classical + dh
}

// applyListOp works out a KexAlgorithms-style value the way OpenSSH does:
// "+list" appends to the defaults, "^list" puts it first, "-list" removes
// what matches (wildcards allowed), and anything else replaces them.
func applyListOp(v, defaults string) string {
	if v == "" {
		return defaults
	}
	switch v[0] {
	case '+':
		return defaults + "," + v[1:]
	case '^':
		return v[1:] + "," + defaults
	case '-':
		var keep []string
		for _, a := range splitList(defaults) {
			removed := false
			for _, pat := range splitList(v[1:]) {
				if ok, _ := path.Match(pat, a); ok {
					removed = true
				}
			}
			if !removed {
				keep = append(keep, a)
			}
		}
		return strings.Join(keep, ",")
	}
	return v
}

// checkKex rates a key exchange list: weak entries, no post-quantum one, a
// post-quantum one that isn't preferred, or only sntrup761 (not NIST's ML-KEM).
func checkKex(r *Reporter, s algScope, list string) {
	algs := splitList(list)
	if len(algs) == 0 {
		return
	}
	rec := s.recKex
	if rec == "" {
		rec = recKexDefault
	}
	pq, mlkem, weak := false, false, false
	for _, a := range algs {
		if isPQKex(a) {
			pq = true
		}
		if strings.Contains(a, "mlkem") {
			mlkem = true
		}
		if strings.Contains(a, "sha1") || strings.HasPrefix(a, "diffie-hellman-group1-") {
			weak = true
			r.Fix("Weak key exchange allowed ("+s.who+")", s.where+": "+a,
				"Remove "+a+" from KexAlgorithms. "+s.fix("KexAlgorithms "+rec))
		}
	}
	if s.partial {
		return
	}
	switch {
	case !pq:
		r.Fix("No post-quantum key exchange ("+s.who+")", s.where, s.fix("KexAlgorithms "+rec))
	case s.ordered && !isPQKex(algs[0]):
		r.Review("Post-quantum key exchange is enabled but not preferred ("+s.who+")", s.where+" (first choice: "+algs[0]+")",
			"Put the post-quantum algorithm first.\n"+s.fix("KexAlgorithms "+rec))
	case !mlkem:
		r.Review("Post-quantum key exchange is not the NIST standard ML-KEM ("+s.who+")", s.where+" (sntrup761 only)",
			"Add ML-KEM first (needs OpenSSH 9.9 or newer). "+s.fix("KexAlgorithms "+rec))
	case weak:
		// The weak entries are already reported; no pass while they remain.
	default:
		first := algs[0]
		if !s.ordered {
			for _, a := range algs {
				if strings.Contains(a, "mlkem") {
					first = a
					break
				}
			}
		}
		r.Pass(fmt.Sprintf("%s key exchange is post-quantum: %s (%s)", s.who, first, s.where))
	}
}

// checkSigAlgs rates a signature algorithm list such as PubkeyAcceptedAlgorithms.
func checkSigAlgs(r *Reporter, s algScope, setting, list string) {
	var sha1, dss, p256 bool
	for _, a := range splitList(list) {
		switch {
		case a == "ssh-rsa" || a == "ssh-rsa-cert-v01@openssh.com":
			sha1 = true
		case strings.HasPrefix(a, "ssh-dss"):
			dss = true
		case strings.Contains(a, "nistp256"):
			p256 = true
		}
	}
	if sha1 {
		r.Fix("RSA with SHA-1 signatures (ssh-rsa) allowed ("+s.who+")", s.where,
			"Remove ssh-rsa from "+setting+", or delete the line to use the OpenSSH defaults (8.8+ excludes it).")
	}
	if dss {
		r.Fix("DSA (ssh-dss) allowed ("+s.who+")", s.where, "Remove ssh-dss from "+setting+".")
	}
	if p256 && !s.partial {
		r.Plan("ECDSA P-256 keys still accepted ("+s.who+")", s.where,
			"Once no one uses P-256 keys anymore, turn them off:\n    "+setting+" -"+p256Algs)
	}
	if !sha1 && !dss && !p256 && !s.partial {
		r.Pass(s.who + " " + setting + " OK: " + s.where)
	}
}

// checkCiphers flags CBC, 3DES and other outdated ciphers.
func checkCiphers(r *Reporter, s algScope, list string) {
	var bad []string
	for _, a := range splitList(list) {
		for _, w := range []string{"cbc", "3des", "arcfour", "blowfish", "cast128", "none"} {
			if strings.Contains(a, w) {
				bad = append(bad, a)
				break
			}
		}
	}
	if len(bad) > 0 {
		r.Fix("Weak ciphers allowed ("+s.who+")", s.where+": "+strings.Join(bad, ", "), s.fix("Ciphers "+recCiphers))
	} else if !s.partial && list != "" {
		r.Pass(s.who + " ciphers OK: " + s.where)
	}
}

// checkMACs flags broken MACs, and SHA-1 ones as plan-for-later.
func checkMACs(r *Reporter, s algScope, list string) {
	var bad, old []string
	for _, a := range splitList(list) {
		switch {
		case strings.Contains(a, "md5") || strings.Contains(a, "ripemd") || strings.Contains(a, "-96"):
			bad = append(bad, a)
		case strings.HasPrefix(a, "hmac-sha1") || strings.HasPrefix(a, "umac-64"):
			old = append(old, a)
		}
	}
	if len(bad) > 0 {
		r.Fix("Weak MACs allowed ("+s.who+")", s.where+": "+strings.Join(bad, ", "), s.fix("MACs "+recMACs))
	}
	if len(old) > 0 && !s.partial {
		r.Plan("Legacy MACs still enabled ("+s.who+")", s.where+": "+strings.Join(old, ", "),
			"Remove them once nothing needs them. "+s.fix("MACs "+recMACs))
	}
	if len(bad) == 0 && len(old) == 0 && !s.partial && list != "" {
		r.Pass(s.who + " MACs OK: " + s.where)
	}
}

// opensshVer finds the OpenSSH version in `ssh -V` output or a server banner.
var opensshVer = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)[^\s,]*`)

// opensshVersion returns e.g. ("OpenSSH_9.6p1", 906) or ("", 0).
func opensshVersion(s string) (string, int) {
	m := opensshVer.FindStringSubmatch(s)
	if m == nil {
		return "", 0
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	return m[0], maj*100 + min
}

// checkOpenSSHVersion rates an OpenSSH version: 9.9 added ML-KEM, and
// anything before 8.5 has no post-quantum key exchange at all.
func checkOpenSSHVersion(r *Reporter, who, raw, upgradeWhere string) {
	v, n := opensshVersion(raw)
	switch {
	case n == 0:
		return
	case n < 805:
		r.Fix("OpenSSH is too old for post-quantum key exchange", who+": "+v,
			"Upgrade OpenSSH"+upgradeWhere+" to 9.9 or newer (8.5 is the bare minimum for any post-quantum option).")
	case n < 909:
		r.Review("OpenSSH does not support ML-KEM (the NIST post-quantum standard)", who+": "+v,
			"Upgrade OpenSSH"+upgradeWhere+" to 9.9 or newer. Until then, sntrup761 is the post-quantum option available.")
	default:
		r.Pass("OpenSSH " + strings.Replace(strings.TrimPrefix(v, "OpenSSH_"), "for_Windows_", "for Windows ", 1) + " (" + who + ") supports ML-KEM")
	}
}
