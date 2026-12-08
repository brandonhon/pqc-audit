package audit

import "strings"

// Who can act on a finding. The UI shows these as tags so findings you can
// fix yourself aren't buried among ones only a CA or vendor can.
const (
	WhoYou       = "you"       // this machine's or this server's owner
	WhoCA        = "ca"        // the certificate authority
	WhoPublisher = "publisher" // a package repository's publisher
	WhoVendor    = "vendor"    // the hardware or firmware vendor
	WhoOthers    = "others"    // someone else's server
)

// explanation is one row of the table below.
type explanation struct {
	prefix, why, who string
}

const (
	whyHNDL    = "Traffic recorded today could be decrypted once a large quantum computer exists (\"harvest now, decrypt later\")."
	whyFloor   = "Below the CNSA 1.0 floor (RSA 3072, ECDSA P-384, SHA-384) that NSA set as the interim minimum."
	whyLater   = "Secure against today's computers, but a large quantum computer could break it. CNSA 2.0 replaces it with ML-DSA or ML-KEM."
	whyOldTLS  = "TLS 1.0 and 1.1 have known weaknesses and no post-quantum key exchange; NSA calls for TLS 1.3."
	whyTLS12   = "TLS 1.2 can't carry post-quantum key exchange, so clients that fall back to it use classical crypto only."
	whyNoMLKEM = "ML-KEM is the NIST post-quantum standard (FIPS 203) that CNSA 2.0 requires; without it, key exchange stays classical."
	whyRead    = "Part of the audit couldn't run, so the results may be missing something."
)

// Matched in order by title prefix; the first match wins.
var explanations = []explanation{
	{"Post-quantum key exchange is not the NIST standard ML-KEM (git server)", "sntrup761 is post-quantum but not a NIST standard; CNSA 2.0 requires ML-KEM.", WhoOthers},
	{"No post-quantum key exchange (git server)", whyHNDL, WhoOthers},
	{"Weak key exchange allowed (git server)", "SHA-1 and 1024-bit groups are broken or close to it, even before quantum computers.", WhoOthers},
	{"Servers you trust that use weak host keys", "These servers prove their identity with keys below the CNSA 1.0 floor. Only their admins can change that.", WhoOthers},
	{"Weak key in the certificate chain", "The CA's own keys are below the CNSA 1.0 floor, so the chain is only as strong as them.", WhoCA},
	{"Package signing keys below", "Updates are only as trustworthy as the key that signs them, and this one is below the CNSA 1.0 floor.", WhoPublisher},
	{"Package signing keys that are not quantum-safe", whyLater, WhoPublisher},
	{"Firmware Secure Boot keys below", "Secure Boot trusts what these keys sign; they are below the CNSA 1.0 floor.", WhoVendor},
	{"Firmware Secure Boot keys that are not quantum-safe", "CNSA 2.0 wants firmware signed with LMS or XMSS, which needs new firmware from the vendor.", WhoVendor},

	{"No post-quantum key exchange", whyHNDL, WhoYou},
	{"Post-quantum TLS key exchange turned off", "A fixed group list overrides the TLS library's defaults, which already include ML-KEM.", WhoYou},
	{"WireGuard peer without a preshared key", whyHNDL, WhoYou},
	{"Post-quantum key exchange is not the NIST standard ML-KEM", "sntrup761 is post-quantum but not a NIST standard; CNSA 2.0 requires ML-KEM.", WhoYou},
	{"Post-quantum key exchange is enabled but not preferred", "Clients use the first algorithm both sides support, so classical key exchange still wins.", WhoYou},
	{"Post-quantum key exchange below the CNSA 2.0 level", "CNSA 2.0 calls for ML-KEM-1024; ML-KEM-768 is post-quantum but a lower security level.", WhoYou},
	{"OpenSSH is too old", whyNoMLKEM, WhoYou},
	{"OpenSSH does not support ML-KEM", whyNoMLKEM, WhoYou},
	{"OpenSSL does not support ML-KEM", whyNoMLKEM, WhoYou},
	{"OpenSSL is end-of-life", "No security fixes and no ML-KEM: everything linked against it stays classical.", WhoYou},
	{"Java does not support ML-KEM", whyNoMLKEM, WhoYou},
	{"TLS library without ML-KEM", whyNoMLKEM, WhoYou},

	{"Old TLS versions", whyOldTLS, WhoYou},
	{"TLS 1.3 is", "NSA calls for TLS 1.3; every post-quantum option for TLS needs it.", WhoYou},
	{"TLS 1.2 still", whyTLS12, WhoYou},
	{"Java allows old TLS", whyOldTLS, WhoYou},
	{"Postfix uses its default TLS versions", whyOldTLS, WhoYou},
	{"Cipher suites without forward secrecy", "Anyone who later gets the server's private key can decrypt every recorded session.", WhoYou},
	{"Broken ciphers", "RC4 and 3DES are broken today, quantum computer or not.", WhoYou},
	{"Broken algorithms in IPsec", "DES, 3DES, Blowfish and MD5 are broken today, quantum computer or not.", WhoYou},
	{"CBC cipher suites", "CBC suites have a history of padding attacks; AEAD suites (GCM, ChaCha20) avoid them.", WhoYou},
	{"Weak ciphers allowed", "CBC, 3DES and similar ciphers are outdated; CNSA wants AES-256.", WhoYou},
	{"Weak MACs allowed", "MD5 and truncated MACs are weak today.", WhoYou},
	{"Legacy MACs still enabled", "SHA-1 MACs are still safe in practice, but CNSA wants SHA-384 or better.", WhoYou},
	{"Weak key exchange allowed", "SHA-1 and 1024-bit groups are broken or close to it, even before quantum computers.", WhoYou},
	{"Weak Diffie-Hellman groups", "Groups under 2048 bits are within reach of well-funded attackers today.", WhoYou},
	{"RSA with SHA-1 signatures", "SHA-1 signatures can be forged with collision attacks.", WhoYou},
	{"Remote server signs with RSA SHA-1", "SHA-1 signatures can be forged with collision attacks.", WhoYou},
	{"DSA (ssh-dss) allowed", "DSA keys are 1024-bit and deprecated.", WhoYou},
	{"System crypto policy allows legacy", "LEGACY turns old algorithms back on for every program that follows the system policy.", WhoYou},
	{"Kerberos allows weak", "Weak Kerberos encryption lets attackers crack tickets offline.", WhoYou},
	{"Weak Kerberos", "DES, 3DES and RC4 tickets can be cracked offline.", WhoYou},
	{"Kerberos allows AES-128", "Quantum search halves symmetric key strength, so CNSA requires AES-256.", WhoYou},
	{"OpenVPN allows AES-128", "Quantum search halves symmetric key strength, so CNSA requires AES-256.", WhoYou},
	{"Weak OpenVPN", "Weak data ciphers and HMACs undermine the tunnel regardless of key exchange.", WhoYou},
	{"OpenVPN HMAC uses SHA-1", "SHA-1 HMAC is still safe in practice, but CNSA wants SHA-384.", WhoYou},
	{"OpenVPN static key mode", "Static keys have no key exchange: one leaked key decrypts everything, past and future.", WhoYou},
	{"SHA-1 still allowed in IPsec", "SHA-1 is still safe for HMAC in practice, but CNSA wants SHA-384.", WhoYou},
	{"ECDSA P-256 keys still accepted", "P-256 is below the CNSA 1.0 floor; accepting it keeps weak keys working.", WhoYou},
	{"SOPS secrets encrypted to classical age keys", "Encrypted files in git can be copied today and decrypted once a quantum computer exists.", WhoYou},

	{"Certificate has expired", "Clients reject it, or worse, users learn to click through warnings.", WhoYou},
	{"Certificate expires within 30 days", "An expired certificate breaks every client that connects.", WhoYou},
	{"Certificate is not trusted", "Clients can't verify who they're talking to.", WhoYou},
	{"Certificate signed with SHA-1 or MD5", "SHA-1 and MD5 signatures can be forged.", WhoYou},
	{"Weak ", whyFloor, WhoYou}, // every other "Weak … key" finding
	{"Remote server uses a weak host key", whyFloor, WhoYou},

	{"Server does not offer TLS", "Everything it carries, passwords included, crosses the network in the clear.", WhoYou},
	{"Could not", whyRead, WhoYou},
	{"Key file could not be read", whyRead, WhoYou},
	{"sshd config could not be read", whyRead, WhoYou},
	{"ssh client config could not be read", whyRead, WhoYou},
	{"Server sent no certificate", "Without a certificate, clients can't verify the server.", WhoYou},
	{"Git signing key file is missing", "Commits can't be signed until the key path is fixed.", WhoYou},
	{"Unrecognized", "This tool doesn't know the algorithm, so it couldn't rate it.", WhoYou},
	{"Certificate with an unrecognized key type", "This tool doesn't know the algorithm, so it couldn't rate it.", WhoYou},
	{"age plugin identity", "The plugin decides the algorithm; check it's not below the CNSA 1.0 floor.", WhoYou},
}

// explain returns the one-line reason a finding matters and who can fix it.
func explain(title string) (why, who string) {
	for _, e := range explanations {
		if strings.HasPrefix(title, e.prefix) {
			return e.why, e.who
		}
	}
	if strings.Contains(title, "not quantum-safe") || strings.Contains(title, "fine today") {
		return whyLater, WhoYou
	}
	return "", WhoYou
}
