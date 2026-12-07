package audit

import (
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

const (
	weakCertTitle = "Weak TLS certificate key (RSA under 3072 or ECDSA P-256)"
	weakCertFix   = "Reissue the certificate with an ECDSA P-384 key (or RSA 3072 or more). With OpenSSL, make a new key and request:\n" +
		"    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout server.key -out server.csr\n" +
		"With certbot, add these options:\n" +
		"    --key-type ecdsa --elliptic-curve secp384r1"
	planCertTitle = "TLS certificates that are fine today but not quantum-safe"
	planCertFix   = "Public CAs do not issue post-quantum certificates yet. CNSA 2.0 calls for ML-DSA-87 once they do.\n" +
		"Keep these on your migration list and make sure your PKI can issue ML-DSA certificates."
)

// reportCert rates a certificate's key, signature and validity.
func reportCert(r *Reporter, c *x509.Certificate, where string) {
	r.Asset(certAsset(c, where))
	k := CryptoKeyInfo(c.PublicKey)
	name := c.Subject.CommonName
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	desc := fmt.Sprintf("%s (%s", where, k)
	if name != "" {
		desc += ", " + name
	}
	desc += ")"

	switch k.Rate() {
	case Fix:
		r.Fix(weakCertTitle, desc, weakCertFix)
	case Plan:
		r.Plan(planCertTitle, desc, planCertFix)
	case Pass:
		r.Pass(desc + " has a post-quantum key")
	default:
		r.Review("Certificate with an unrecognized key type", desc, "Check what this certificate is and whether it is still used.")
	}

	sig := c.SignatureAlgorithm.String()
	if strings.Contains(sig, "SHA1") || strings.Contains(sig, "MD5") || strings.Contains(sig, "MD2") {
		r.Fix("Certificate signed with SHA-1 or MD5", desc+": "+sig,
			"Reissue the certificate. CNSA requires SHA-384 or stronger; every CA signs with SHA-256 or better today.")
	}
	left := time.Until(c.NotAfter)
	switch {
	case left < 0:
		r.Fix("Certificate has expired", desc+": expired "+c.NotAfter.Format("2006-01-02"), "Renew the certificate. Use a P-384 key while you do.")
	case left < 30*24*time.Hour:
		r.Review("Certificate expires within 30 days", desc+": expires "+c.NotAfter.Format("2006-01-02"),
			"Renew it soon. Use a P-384 key while you do.")
	}
}
