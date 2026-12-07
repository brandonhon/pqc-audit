package audit

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

// wgPSKTitle and wgPSKFix describe a WireGuard peer without a preshared key.
const wgPSKTitle = "WireGuard peer without a preshared key (no post-quantum protection)"
const wgPSKFix = "Add a preshared key to each peer: it mixes in a secret a quantum computer can't recover. Make one per peer and use it on both ends:\n" +
	"    wg genpsk\n" +
	"    PresharedKey = <the output>   (in that peer's [Peer] section, on both sides)"

// wgPeer is one [Peer] from a WireGuard config.
type wgPeer struct {
	label  string
	line   int
	hasPSK bool
}

// parseWGConf reads a wg-quick config, or a NetworkManager profile when nm is set.
func parseWGConf(data string, nm bool) []wgPeer {
	var peers []wgPeer
	var cur *wgPeer
	for i, l := range strings.Split(data, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' {
			sec := strings.Trim(l, "[]")
			cur = nil
			switch {
			case !nm && strings.EqualFold(sec, "Peer"):
				peers = append(peers, wgPeer{line: i + 1})
				cur = &peers[len(peers)-1]
			case nm && strings.HasPrefix(sec, "wireguard-peer."):
				peers = append(peers, wgPeer{line: i + 1, label: "peer " + short(strings.TrimPrefix(sec, "wireguard-peer."))})
				cur = &peers[len(peers)-1]
			}
			continue
		}
		if cur == nil {
			continue
		}
		k, v, _ := strings.Cut(l, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "presharedkey", "preshared-key":
			cur.hasPSK = v != ""
		case "preshared-key-flags":
			cur.hasPSK = cur.hasPSK || (v != "" && v != "0" && v != "4") // stored in a secret agent
		case "endpoint":
			cur.label = "peer " + v
		case "publickey":
			if cur.label == "" {
				cur.label = "peer " + short(v)
			}
		}
	}
	return peers
}

// short trims a long key to something readable.
func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

// checkWireGuard checks every WireGuard peer for a preshared key, the only
// post-quantum protection WireGuard has. It returns how many configs it read.
func (e *sysEnv) checkWireGuard(r *Reporter) int {
	var files []string
	for _, g := range []string{"/etc/wireguard/*.conf", "/usr/local/etc/wireguard/*.conf", "/opt/homebrew/etc/wireguard/*.conf"} {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	nmFiles, _ := filepath.Glob("/etc/NetworkManager/system-connections/*")
	for _, d := range []string{"/etc/wireguard"} {
		if _, err := os.ReadDir(d); errors.Is(err, fs.ErrPermission) {
			e.permNote(r, d)
		}
	}
	n := 0
	check := func(path string, nm bool) {
		b, err := readSmall(path, 256<<10)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				e.permNote(r, path)
			}
			return
		}
		if nm && !strings.Contains(string(b), "type=wireguard") {
			return
		}
		n++
		for _, p := range parseWGConf(string(b), nm) {
			where := fmt.Sprintf("%s line %d (%s)", path, p.line, p.label)
			if p.hasPSK {
				r.Pass("WireGuard " + p.label + " has a preshared key: " + path)
			} else {
				r.Fix(wgPSKTitle, where, wgPSKFix)
			}
		}
	}
	for _, f := range files {
		check(f, false)
	}
	for _, f := range nmFiles {
		check(f, true)
	}
	return n
}

// ---------------------------------------------------------------------------
// IPsec: strongSwan (swanctl and ipsec.conf) and Libreswan
// ---------------------------------------------------------------------------

var (
	ipsecLine = regexp.MustCompile(`(?i)^\s*(proposals|esp_proposals|ah_proposals|ike|esp|phase2alg)\s*=\s*(.+)$`)
	ipsecConn = regexp.MustCompile(`(?m)^conn\s+\S`)
)

// checkIPsecProposals rates one proposal list. ike says whether it is the
// IKE (key exchange) proposal, where post-quantum matters.
func checkIPsecProposals(r *Reporter, where, val string, ike bool) {
	var weakDH, weakEnc, md5, sha1 []string
	pq := false
	for _, prop := range splitVals(strings.ReplaceAll(val, ";", ",")) {
		for _, alg := range strings.FieldsFunc(strings.ToLower(prop), func(c rune) bool { return c == '-' || c == '+' }) {
			switch {
			case strings.Contains(alg, "mlkem"):
				pq = true
			case alg == "modp768" || alg == "modp1024" || alg == "modp1536" || alg == "dh1" || alg == "dh2" || alg == "dh5":
				weakDH = append(weakDH, alg)
			case alg == "des" || alg == "3des" || alg == "blowfish" || strings.HasPrefix(alg, "cast"):
				weakEnc = append(weakEnc, alg)
			case alg == "md5" || alg == "prfmd5":
				md5 = append(md5, alg)
			case alg == "sha1" || alg == "sha" || alg == "prfsha1":
				sha1 = append(sha1, alg)
			}
		}
	}
	if len(weakDH) > 0 {
		r.Fix("Weak Diffie-Hellman groups in IPsec proposals", where+": "+strings.Join(dedupe(weakDH), ", "),
			"Remove MODP groups under 2048 bits. Use ecp384 (and ML-KEM, below) instead.")
	}
	if len(weakEnc) > 0 || len(md5) > 0 {
		r.Fix("Broken algorithms in IPsec proposals (DES, 3DES, Blowfish, MD5)", where+": "+strings.Join(dedupe(append(weakEnc, md5...)), ", "),
			"Use AES-256-GCM with SHA-384, for example:\n    esp_proposals = aes256gcm16-ecp384")
	}
	if len(sha1) > 0 {
		r.Plan("SHA-1 still allowed in IPsec proposals", where,
			"Low risk today, but CNSA wants SHA-384. Move to prfsha384/sha384 when convenient.")
	}
	if ike {
		if pq {
			r.Pass("IPsec IKE proposals include ML-KEM: " + where)
		} else {
			r.Fix("No post-quantum key exchange (IPsec IKE)", where,
				"Add ML-KEM as an extra key exchange (strongSwan 6.0+):\n"+
					"    proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024")
		}
	}
}

// dedupe drops repeats, keeping order.
func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// checkIPsec reads strongSwan and Libreswan configs. It returns how many
// configs with connections it found.
func (e *sysEnv) checkIPsec(ctx context.Context, r *Reporter) int {
	roots := []string{
		"/etc/swanctl", "/etc/strongswan/swanctl", "/usr/local/etc/swanctl",
		"/etc/ipsec.conf", "/etc/ipsec.d", "/etc/strongswan/ipsec.conf", "/usr/local/etc/ipsec.conf",
	}
	n := 0
	for _, root := range roots {
		walkFiles(ctx, root, 3, func(p string) {
			if !strings.HasSuffix(p, ".conf") {
				return
			}
			b, err := readSmall(p, 1<<20)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					e.permNote(r, p)
				}
				return
			}
			text := string(b)
			hasConn := strings.Contains(text, "connections {") || strings.Contains(text, "connections{") ||
				ipsecConn.MatchString(text)
			ikeSet := false
			for i, l := range strings.Split(text, "\n") {
				if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") {
					continue
				}
				m := ipsecLine.FindStringSubmatch(l)
				if m == nil {
					continue
				}
				key := strings.ToLower(m[1])
				ike := key == "proposals" || key == "ike"
				ikeSet = ikeSet || ike
				checkIPsecProposals(r, fmt.Sprintf("%s line %d (%s)", p, i+1, m[1]), m[2], ike)
			}
			if hasConn {
				n++
				if !ikeSet {
					r.Fix("No post-quantum key exchange (IPsec IKE)", p+" (default proposals)",
						"These connections use the default IKE proposals, which are classical. Add ML-KEM (strongSwan 6.0+):\n"+
							"    proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024")
				}
			}
		})
	}
	return n
}

// ---------------------------------------------------------------------------
// OpenVPN
// ---------------------------------------------------------------------------

// inlineCert finds a certificate embedded in an .ovpn file.
var inlineCert = regexp.MustCompile(`(?s)<cert>(.*?)</cert>`)

// checkOpenVPN reads OpenVPN configs and returns how many it read.
func (e *sysEnv) checkOpenVPN(ctx context.Context, r *Reporter) int {
	roots := []string{"/etc/openvpn", "/usr/local/etc/openvpn", "/opt/homebrew/etc/openvpn",
		`C:\Program Files\OpenVPN\config`, filepath.Join(e.home, "OpenVPN", "config")}
	n := 0
	for _, root := range roots {
		walkFiles(ctx, root, 3, func(p string) {
			if !strings.HasSuffix(p, ".conf") && !strings.HasSuffix(p, ".ovpn") {
				return
			}
			b, err := readSmall(p, 1<<20)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					e.permNote(r, p)
				}
				return
			}
			n++
			e.scanOpenVPN(r, p, string(b))
		})
	}
	return n
}

// scanOpenVPN rates one OpenVPN config.
func (e *sysEnv) scanOpenVPN(r *Reporter, path, text string) {
	for i, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		where := fmt.Sprintf("%s line %d", path, i+1)
		arg := ""
		if len(f) > 1 {
			arg = f[1]
		}
		switch strings.ToLower(f[0]) {
		case "tls-version-min":
			reportTLSVersions(r, where, minVersions(arg), "tls-version-min 1.3")
		case "tls-groups":
			reportGroups(r, where, arg, "tls-groups "+recGroups)
		case "cipher", "data-ciphers", "ncp-ciphers", "data-ciphers-fallback":
			var weak, aes128 []string
			for _, c := range strings.Split(strings.ToUpper(arg), ":") {
				switch {
				case strings.HasPrefix(c, "BF-"), strings.HasPrefix(c, "DES"), strings.HasPrefix(c, "CAST"), strings.HasPrefix(c, "RC2"), c == "NONE":
					weak = append(weak, c)
				case strings.HasPrefix(c, "AES-128"):
					aes128 = append(aes128, c)
				}
			}
			if len(weak) > 0 {
				r.Fix("Weak OpenVPN data cipher", where+": "+strings.Join(weak, ", "), "Use AES-256-GCM:\n    data-ciphers AES-256-GCM:CHACHA20-POLY1305")
			}
			if len(aes128) > 0 {
				r.Plan("OpenVPN allows AES-128", where+": "+strings.Join(aes128, ", "),
					"CNSA requires AES-256. When convenient:\n    data-ciphers AES-256-GCM:CHACHA20-POLY1305")
			}
		case "auth":
			switch strings.ToUpper(arg) {
			case "MD5", "NONE":
				r.Fix("Weak OpenVPN HMAC", where+": "+arg, "Use SHA-384 or better:\n    auth SHA384")
			case "SHA1":
				r.Plan("OpenVPN HMAC uses SHA-1", where, "Low risk, but CNSA wants SHA-384:\n    auth SHA384")
			}
		case "secret":
			r.Fix("OpenVPN static key mode (no forward secrecy)", where,
				"Move to TLS mode with certificates (and tls-crypt). Static key mode is removed in OpenVPN 2.7.")
		case "cert":
			addVPNCert(r, path, arg)
		}
	}
	for _, m := range inlineCert.FindAllStringSubmatch(text, -1) {
		if block, _ := pem.Decode([]byte(m[1])); block != nil && block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				reportCert(r, c, path+" (inline <cert>)")
			}
		}
	}
}

// addVPNCert rates a certificate file named in an OpenVPN config.
func addVPNCert(r *Reporter, conf, p string) {
	p = strings.Trim(p, `"'`)
	if p == "" || p == "[inline]" {
		return
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(filepath.Dir(conf), p)
	}
	checkCertFile(r, p)
}

// checkVPN is the "VPN and IPsec" check.
func (e *sysEnv) checkVPN(ctx context.Context, r *Reporter) {
	wg := e.checkWireGuard(r)
	ipsec := e.checkIPsec(ctx, r)
	ovpn := e.checkOpenVPN(ctx, r)
	if wg+ipsec+ovpn == 0 {
		r.Note("No WireGuard, strongSwan, Libreswan or OpenVPN configuration found.")
		return
	}
	r.Note(fmt.Sprintf("Read %d WireGuard, %d IPsec and %d OpenVPN configurations.", wg, ipsec, ovpn))
}
