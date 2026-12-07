package audit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// KeyInfo describes a public key: Family is RSA, DSA, ECDSA, ECDSA-SK,
// ED25519, ED25519-SK, MLDSA or UNKNOWN.
type KeyInfo struct {
	Family string
	Bits   int    // RSA and DSA
	Curve  string // P-256, P-384, P-521 for ECDSA
	Name   string // the original algorithm name, for MLDSA and UNKNOWN
	FP     string // SHA-256 of the SSH wire blob, when known; spots the same key twice
}

// String describes the key for people, e.g. "RSA 2048" or "ECDSA P-256".
func (k KeyInfo) String() string {
	switch k.Family {
	case "RSA":
		return fmt.Sprintf("RSA %d", k.Bits)
	case "DSA":
		return "DSA"
	case "ECDSA":
		return "ECDSA " + k.Curve
	case "ECDSA-SK":
		return "ECDSA P-256 hardware key"
	case "ED25519":
		return "Ed25519"
	case "ED25519-SK":
		return "Ed25519 hardware key"
	case "MLDSA":
		return mldsaName(k.Name)
	}
	return k.Name
}

// mldsaName turns ssh-mldsa44-ed25519@openssh.com into "ML-DSA-44 + Ed25519".
func mldsaName(n string) string {
	n = strings.TrimPrefix(strings.TrimSuffix(n, "@openssh.com"), "ssh-")
	n = strings.TrimSuffix(n, "-cert-v01")
	parts := strings.Split(n, "-")
	out := "ML-DSA"
	if len(parts) > 0 && strings.HasPrefix(parts[0], "mldsa") {
		out += "-" + strings.TrimPrefix(parts[0], "mldsa")
	}
	if len(parts) > 1 {
		out += " + " + map[string]string{"ed25519": "Ed25519"}[parts[1]]
	}
	return strings.TrimSuffix(out, " + ")
}

// Rate grades a public key against CNSA 1.0 (interim floor) and 2.0.
func (k KeyInfo) Rate() Severity {
	switch k.Family {
	case "DSA", "ECDSA-SK":
		return Fix
	case "RSA":
		if k.Bits < 3072 {
			return Fix
		}
		return Plan
	case "ECDSA":
		switch k.Curve {
		case "P-256":
			return Fix
		case "P-384", "P-521":
			return Plan
		}
		return Review
	case "ED25519", "ED25519-SK":
		return Plan
	case "MLDSA":
		return Pass
	}
	return Review
}

// sshKeyInfo maps an SSH key algorithm name (and its wire blob, for sizes).
func sshKeyInfo(alg string, blob []byte) KeyInfo {
	base := strings.TrimSuffix(strings.TrimSuffix(alg, "@openssh.com"), "-cert-v01")
	cert := strings.Contains(alg, "-cert-v01@")
	switch {
	case strings.Contains(alg, "mldsa"):
		return KeyInfo{Family: "MLDSA", Name: alg}
	case base == "ssh-rsa" || strings.HasPrefix(base, "rsa-sha2-"):
		return KeyInfo{Family: "RSA", Bits: rsaBits(blob, cert)}
	case base == "ssh-dss":
		return KeyInfo{Family: "DSA"}
	case base == "sk-ecdsa-sha2-nistp256":
		return KeyInfo{Family: "ECDSA-SK", Curve: "P-256"}
	case strings.HasPrefix(base, "ecdsa-sha2-nistp"):
		return KeyInfo{Family: "ECDSA", Curve: "P-" + strings.TrimPrefix(base, "ecdsa-sha2-nistp")}
	case base == "ssh-ed25519":
		return KeyInfo{Family: "ED25519"}
	case base == "sk-ssh-ed25519":
		return KeyInfo{Family: "ED25519-SK"}
	}
	return KeyInfo{Family: "UNKNOWN", Name: alg}
}

// wire reads SSH wire-format strings.
type wire []byte

// str reads one length-prefixed string; false means the data ran out.
func (w *wire) str() ([]byte, bool) {
	if len(*w) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(*w)
	if uint64(len(*w)-4) < uint64(n) {
		return nil, false
	}
	s := (*w)[4 : 4+n]
	*w = (*w)[4+n:]
	return s, true
}

// rsaBits reads the modulus size from an ssh-rsa key (or certificate) blob.
func rsaBits(blob []byte, cert bool) int {
	w := wire(blob)
	w.str() // algorithm name
	if cert {
		w.str() // nonce
	}
	w.str() // e
	n, ok := w.str()
	if !ok {
		return 0
	}
	return new(big.Int).SetBytes(n).BitLen()
}

// parseSSHBlob reads a key's wire blob; the algorithm is its first field.
func parseSSHBlob(blob []byte) (KeyInfo, error) {
	w := wire(blob)
	alg, ok := w.str()
	if !ok || len(alg) == 0 {
		return KeyInfo{}, errors.New("not an SSH key")
	}
	k := sshKeyInfo(string(alg), blob)
	sum := sha256.Sum256(blob)
	k.FP = base64.RawStdEncoding.EncodeToString(sum[:])
	return k, nil
}

// splitFields splits on whitespace, keeping double-quoted parts together
// (authorized_keys options can hold quoted spaces).
func splitFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for _, c := range s {
		switch {
		case c == '"':
			inQ = !inQ
			cur.WriteRune(c)
		case (c == ' ' || c == '\t') && !inQ:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// ParseKeyLine reads a public key line (id_x.pub, authorized_keys, git
// "key::" values): [options] type base64 [comment].
func ParseKeyLine(line string) (KeyInfo, string, error) {
	f := splitFields(strings.TrimSpace(line))
	for i := 0; i+1 < len(f); i++ {
		t := f[i]
		if !strings.HasPrefix(t, "ssh-") && !strings.HasPrefix(t, "ecdsa-") && !strings.HasPrefix(t, "sk-") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil {
			continue
		}
		k, err := parseSSHBlob(blob)
		if err != nil {
			continue
		}
		return k, strings.Join(f[i+2:], " "), nil
	}
	return KeyInfo{}, "", errors.New("no public key found")
}

// ParsePrivateKey reads the public half of a private key file without a
// passphrase: OpenSSH-format keys store it in the clear; old PEM keys are
// read when unencrypted.
func ParsePrivateKey(data []byte) (KeyInfo, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return KeyInfo{}, errors.New("not a PEM key")
	}
	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		const magic = "openssh-key-v1\x00"
		if !bytes.HasPrefix(block.Bytes, []byte(magic)) {
			return KeyInfo{}, errors.New("bad OpenSSH key")
		}
		w := wire(block.Bytes[len(magic):])
		w.str() // cipher
		w.str() // kdf
		w.str() // kdf options
		if len(w) < 4 {
			return KeyInfo{}, errors.New("bad OpenSSH key")
		}
		w = w[4:] // number of keys
		pub, ok := w.str()
		if !ok {
			return KeyInfo{}, errors.New("bad OpenSSH key")
		}
		return parseSSHBlob(pub)
	case "DSA PRIVATE KEY":
		return KeyInfo{Family: "DSA"}, nil
	}
	if block.Headers["Proc-Type"] != "" {
		return KeyInfo{}, errors.New("encrypted key")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return KeyInfo{}, fmt.Errorf("unsupported key type %q", block.Type)
	}
	if err != nil {
		return KeyInfo{}, err
	}
	if s, ok := key.(crypto.Signer); ok {
		return CryptoKeyInfo(s.Public()), nil
	}
	return KeyInfo{}, errors.New("unsupported key")
}

// CryptoKeyInfo describes a Go public key (from a certificate or SSH host key).
func CryptoKeyInfo(pub any) KeyInfo {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return KeyInfo{Family: "RSA", Bits: k.N.BitLen()}
	case *ecdsa.PublicKey:
		return KeyInfo{Family: "ECDSA", Curve: k.Curve.Params().Name}
	case ed25519.PublicKey:
		return KeyInfo{Family: "ED25519"}
	}
	return KeyInfo{Family: "UNKNOWN", Name: fmt.Sprintf("%T", pub)}
}
