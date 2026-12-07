package audit

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// Where servers and tools keep their own certificates and keys. CA
// bundles (/etc/ssl/certs) are left out: those are public trust anchors.
var certDirs = []string{
	"/etc/ssl/private", "/etc/pki/tls/certs", "/etc/pki/tls/private", "/etc/letsencrypt/live",
	"/etc/kubernetes/pki", "/var/lib/rancher/k3s/server/tls", "/etc/docker", "/etc/containerd",
	"/etc/ipsec.d/certs", "/etc/ipsec.d/private", "/etc/swanctl/x509", "/etc/swanctl/private",
	"/etc/pki/libvirt", "/etc/cockpit/ws-certs.d", "/usr/local/etc/ssl/private",
}

// certExt lists the file extensions worth opening as PEM ("" for none).
var certExt = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".key": true, ".cert": true, "": true}

const (
	weakKeyTitle = "Weak private key on disk (DSA, RSA under 3072, or ECDSA P-256)"
	weakKeyFix   = "Replace it with an ECDSA P-384 (or RSA 3072+) key, reissue whatever uses it, then delete the old key:\n" +
		"    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out new.key"
	planKeyTitle = "Private keys on disk that are fine today but not quantum-safe"
	planKeyFix   = "Keep these on your migration list. Replace them with ML-DSA keys once the software that uses them supports it."
)

// pubID identifies a public key, so a certificate and its private key are
// reported once.
func pubID(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return base64.RawStdEncoding.EncodeToString(sum[:])
}

// pemFile is what one PEM file holds.
type pemFile struct {
	path   string
	certs  []*x509.Certificate
	keys   []any // public halves of private keys
	bundle bool
}

// readPEMFile reads the certificates and unencrypted private keys in a file.
func readPEMFile(path string) (*pemFile, error) {
	b, err := readSmall(path, 512<<10)
	if err != nil {
		return nil, err
	}
	pf := &pemFile{path: path}
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				pf.certs = append(pf.certs, c)
			}
		case strings.HasSuffix(block.Type, "PRIVATE KEY") && block.Type != "ENCRYPTED PRIVATE KEY":
			if pub := privatePublic(block); pub != nil {
				pf.keys = append(pf.keys, pub)
			}
		}
	}
	pf.bundle = len(pf.certs) > 3 // a CA bundle, not a server's own chain
	return pf, nil
}

// privatePublic returns the public half of an unencrypted private key, or
// nil. Encrypted keys are skipped: there is no passphrase to use.
func privatePublic(block *pem.Block) any {
	if block.Headers["Proc-Type"] != "" {
		return nil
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
		return nil
	}
	if err != nil {
		return nil
	}
	if s, ok := key.(crypto.Signer); ok {
		return s.Public()
	}
	return nil
}

// kubeCertData finds the client certificates embedded in a kubeconfig.
var kubeCertData = regexp.MustCompile(`(?m)^\s*client-certificate-data:\s*(\S+)`)

// checkCertsOnDisk is the "Certificates and keys on disk" check: it rates
// the certificates and keys servers and tools keep in the usual folders.
func (e *sysEnv) checkCertsOnDisk(ctx context.Context, r *Reporter) {
	var files []*pemFile
	denied := map[string]bool{}
	for _, dir := range certDirs {
		if _, err := os.ReadDir(dir); errors.Is(err, fs.ErrPermission) {
			denied[dir] = true
			continue
		}
		walkFiles(ctx, dir, 4, func(p string) {
			if !certExt[strings.ToLower(filepath.Ext(p))] {
				return
			}
			pf, err := readPEMFile(p)
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					denied[filepath.Dir(p)] = true
				}
				return
			}
			files = append(files, pf)
		})
	}
	for _, u := range e.users {
		walkFiles(ctx, filepath.Join(u.home, ".docker"), 3, func(p string) {
			if pf, err := readPEMFile(p); err == nil {
				files = append(files, pf)
			}
		})
		e.checkKubeconfig(r, filepath.Join(u.home, ".kube", "config"))
	}

	// Certificates first, then keys that don't belong to a certificate
	// already reported.
	seen := map[string]bool{}
	nCerts, nKeys, bundles := 0, 0, 0
	for _, f := range files {
		if f.bundle {
			bundles++
			continue
		}
		if len(f.certs) > 0 {
			nCerts++
			reportCert(r, f.certs[0], f.path)
			seen[pubID(f.certs[0].PublicKey)] = true
		}
	}
	for _, f := range files {
		for _, pub := range f.keys {
			id := pubID(pub)
			if seen[id] {
				continue
			}
			seen[id] = true
			nKeys++
			k := CryptoKeyInfo(pub)
			where := f.path + " (" + k.String() + " private key)"
			r.Asset(keyAsset(k, f.path, "private-key"))
			switch k.Rate() {
			case Fix:
				r.Fix(weakKeyTitle, where, weakKeyFix)
			case Plan:
				r.Plan(planKeyTitle, where, planKeyFix)
			}
		}
	}

	switch runtime.GOOS {
	case "windows":
		nCerts += e.checkWindowsCertStore(ctx, r)
	case "darwin":
		nCerts += e.checkKeychains(ctx, r)
	}

	for d := range denied {
		e.permNote(r, d)
	}
	msg := fmt.Sprintf("Found %d certificates and %d other private keys.", nCerts, nKeys)
	if bundles > 0 {
		msg += fmt.Sprintf(" Skipped %d CA bundles.", bundles)
	}
	r.Note(msg)
}

// checkKubeconfig rates client certificates embedded in a kubeconfig.
func (e *sysEnv) checkKubeconfig(r *Reporter, path string) {
	b, err := readSmall(path, 2<<20)
	if err != nil {
		return
	}
	for _, m := range kubeCertData.FindAllStringSubmatch(string(b), -1) {
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(raw); block != nil && block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				reportCert(r, c, path+" (client certificate)")
			}
		}
	}
}

// checkWindowsCertStore rates the machine's and user's personal certificates.
func (e *sysEnv) checkWindowsCertStore(ctx context.Context, r *Reporter) int {
	const ps = `Get-ChildItem Cert:\LocalMachine\My,Cert:\CurrentUser\My | ForEach-Object { ($_.PSParentPath -split '::')[-1] + '|' + [Convert]::ToBase64String($_.RawData) }`
	out, err := run(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	if err != nil {
		r.Note("Could not read the Windows certificate store.")
		return 0
	}
	n := 0
	for _, l := range strings.Split(out, "\n") {
		store, b64, ok := strings.Cut(strings.TrimSpace(l), "|")
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		if c, err := x509.ParseCertificate(raw); err == nil {
			n++
			reportCert(r, c, `Cert:\`+store)
		}
	}
	return n
}

// checkKeychains rates certificates in the login and System keychains.
func (e *sysEnv) checkKeychains(ctx context.Context, r *Reporter) int {
	n := 0
	for _, kc := range []struct{ path, name string }{
		{filepath.Join(e.home, "Library", "Keychains", "login.keychain-db"), "login keychain"},
		{"/Library/Keychains/System.keychain", "System keychain"},
	} {
		out, err := run(ctx, "security", "find-certificate", "-a", "-p", kc.path)
		if err != nil {
			continue
		}
		b := []byte(out)
		for {
			var block *pem.Block
			block, b = pem.Decode(b)
			if block == nil {
				break
			}
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				n++
				reportCert(r, c, kc.name)
			}
		}
	}
	return n
}
