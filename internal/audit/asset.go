package audit

import (
	"crypto/x509"
	"strings"
	"time"
)

// Asset is one piece of cryptography found during an audit: a key, a
// certificate, or a protocol endpoint and what it offers.
type Asset struct {
	Kind      string `json:"kind"` // key | certificate | protocol
	Location  string `json:"location"`
	Algorithm string `json:"algorithm,omitempty"` // RSA, ECDSA, Ed25519, DSA, ML-DSA-44+Ed25519, ...
	Size      int    `json:"size,omitempty"`      // key bits
	Curve     string `json:"curve,omitempty"`     // P-256, P-384, ...
	Use       string `json:"use,omitempty"`       // ssh, signing, host, package, firmware, tls, gpg, ...
	SHA256    string `json:"sha256,omitempty"`    // fingerprint of an SSH key's wire blob

	// certificate
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	NotBefore string `json:"notBefore,omitempty"`
	NotAfter  string `json:"notAfter,omitempty"`
	SigAlg    string `json:"signatureAlgorithm,omitempty"`

	// protocol
	Protocol    string   `json:"protocol,omitempty"` // tls | ssh | ipsec
	Versions    []string `json:"versions,omitempty"`
	KeyExchange []string `json:"keyExchange,omitempty"`
	Ciphers     []string `json:"ciphers,omitempty"`
}

// algName is the algorithm's name for the inventory.
func (k KeyInfo) algName() string {
	switch k.Family {
	case "ED25519", "ED25519-SK":
		return "Ed25519"
	case "ECDSA-SK":
		return "ECDSA"
	case "MLDSA":
		return strings.ReplaceAll(mldsaName(k.Name), " + ", "+")
	case "UNKNOWN":
		return k.Name
	}
	return k.Family
}

// keyAsset is the inventory record of a key.
func keyAsset(k KeyInfo, location, use string) Asset {
	return Asset{Kind: "key", Location: location, Algorithm: k.algName(), Size: k.Bits, Curve: k.Curve, Use: use, SHA256: k.FP}
}

// certAsset is the inventory record of a certificate and its key.
func certAsset(c *x509.Certificate, location string) Asset {
	k := CryptoKeyInfo(c.PublicKey)
	return Asset{
		Kind: "certificate", Location: location, Algorithm: k.algName(), Size: k.Bits, Curve: k.Curve, Use: "tls",
		Subject: c.Subject.String(), Issuer: c.Issuer.String(), SigAlg: c.SignatureAlgorithm.String(),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
	}
}
