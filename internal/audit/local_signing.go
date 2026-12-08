package audit

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// pkgKeyGlobs is where APT and RPM keep repository signing keys.
var pkgKeyGlobs = []string{
	"/etc/apt/trusted.gpg", "/etc/apt/trusted.gpg.d/*", "/etc/apt/keyrings/*", "/usr/share/keyrings/*",
	"/etc/pki/rpm-gpg/*",
}

// pgpKey is a signing key from `gpg --with-colons`.
type pgpKey struct {
	k        KeyInfo
	fpr, uid string
}

// parseGPGColons reads the primary keys and signing subkeys from
// `gpg --with-colons` output, skipping revoked and expired ones. APT and
// RPM accept signatures from either.
func parseGPGColons(out string) []pgpKey {
	var keys []pgpKey
	var cur *pgpKey
	primaryUID := ""
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 10 {
			continue
		}
		switch f[0] {
		case "pub", "sub":
			cur = nil
			if f[0] == "pub" {
				primaryUID = ""
			}
			// Field 12 holds the capabilities; a subkey without "s" can't sign.
			if f[1] == "r" || f[1] == "e" || (f[0] == "sub" && (len(f) < 12 || !strings.Contains(f[11], "s"))) {
				continue
			}
			bits, _ := strconv.Atoi(f[2])
			curve := ""
			if len(f) > 16 {
				curve = strings.ToLower(f[16])
			}
			k := pgpKey{k: gpgKeyInfo(f[3], bits, curve)}
			if f[0] == "sub" {
				k.uid = primaryUID + " (signing subkey)"
			}
			keys = append(keys, k)
			cur = &keys[len(keys)-1]
		case "fpr":
			if cur != nil && cur.fpr == "" {
				cur.fpr = f[9]
			}
		case "uid":
			if primaryUID == "" {
				primaryUID = f[9]
			}
			if cur != nil && cur.uid == "" {
				cur.uid = f[9]
			}
		}
	}
	return keys
}

// checkPackageKeys rates repository signing keys. They belong to the
// publishers, so weak ones are "review", not "fix".
func (e *sysEnv) checkPackageKeys(ctx context.Context, r *Reporter) {
	var files []string
	for _, g := range pkgKeyGlobs {
		m, _ := filepath.Glob(g)
		for _, f := range m {
			if fi, err := os.Stat(f); err == nil && fi.Mode().IsRegular() && !strings.Contains(filepath.Base(f), "removed") {
				files = append(files, f)
			}
		}
	}
	if len(files) == 0 {
		return
	}
	if e.gpg == "" {
		r.Note("Found package signing keys, but GnuPG is needed to read them.")
		return
	}
	seen := map[string]bool{}
	for _, f := range files {
		out, _ := run(ctx, e.gpg, "--batch", "--no-default-keyring", "--show-keys", "--with-colons", f)
		for _, pk := range parseGPGColons(out) {
			if pk.fpr != "" && seen[pk.fpr] {
				continue
			}
			seen[pk.fpr] = true
			where := fmt.Sprintf("%s: %s (%s)", f, pk.uid, pk.k)
			r.Asset(keyAsset(pk.k, where, "package-signing"))
			switch pk.k.Rate() {
			case Fix:
				r.Review("Package signing keys below the CNSA 1.0 floor", where,
					"Remove repositories you no longer use. For the rest, check whether the publisher offers a stronger key.")
			case Plan:
				r.Plan("Package signing keys that are not quantum-safe", where,
					"Nothing to do yet: package managers can't use post-quantum signatures. Watch for publishers moving to ML-DSA or SLH-DSA keys.")
			case Pass:
				r.Pass(where + " is post-quantum")
			}
		}
	}
	r.Note(fmt.Sprintf("Read %d package keyring files.", len(files)))
}

// EFI_CERT_X509_GUID, as stored on disk (mixed-endian).
var efiCertX509 = []byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

// parseEFISignatureLists pulls the X.509 certificates out of a UEFI
// signature database (db, KEK, MokListRT).
func parseEFISignatureLists(b []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for len(b) >= 28 {
		listSize := binary.LittleEndian.Uint32(b[16:20])
		hdrSize := binary.LittleEndian.Uint32(b[20:24])
		sigSize := binary.LittleEndian.Uint32(b[24:28])
		if uint64(listSize) < 28+uint64(hdrSize) || uint64(listSize) > uint64(len(b)) { // uint64: no wraparound
			break
		}
		list := b[:listSize]
		if bytes.Equal(list[:16], efiCertX509) && sigSize > 16 {
			for sigs := list[28+hdrSize:]; len(sigs) >= int(sigSize); sigs = sigs[sigSize:] {
				if c, err := x509.ParseCertificate(sigs[16:sigSize]); err == nil { // skip the owner GUID
					certs = append(certs, c)
				}
			}
		}
		b = b[listSize:]
	}
	return certs
}

// efiVars is where Linux exposes UEFI variables.
const efiVars = "/sys/firmware/efi/efivars/"

// readEFIVar reads a Linux efivarfs variable, dropping its 4 attribute bytes.
func readEFIVar(name string) ([]byte, error) {
	b, err := os.ReadFile(efiVars + name)
	if err != nil {
		return nil, err
	}
	if len(b) < 4 {
		return nil, fmt.Errorf("%s is too short", name)
	}
	return b[4:], nil
}

// secureBootPlanFix is shared by firmware db keys and Machine Owner Keys:
// findings with one title show one fix text.
const secureBootPlanFix = "Keep these on your migration list. Post-quantum firmware signing (LMS/XMSS, which CNSA 2.0 calls for) needs firmware and boot-chain support from the vendor."

// checkSecureBoot rates the UEFI Secure Boot database (vendor keys) and the
// Machine Owner Keys (keys the machine's owner enrolled, e.g. for DKMS).
func (e *sysEnv) checkSecureBoot(ctx context.Context, r *Reporter) {
	var db, mok []byte
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat(efiVars); err != nil {
			r.Note("No UEFI firmware variables here (legacy BIOS boot, a VM without UEFI, or WSL), so Secure Boot keys were not checked.")
			return
		}
		if sb, err := readEFIVar("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"); err == nil && len(sb) > 0 {
			if sb[0] == 1 {
				r.Note("Secure Boot is on.")
			} else {
				r.Note("Secure Boot is off, so the firmware does not check what it boots.")
			}
		}
		db, _ = readEFIVar("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
		mok, _ = readEFIVar("MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23")
	case "windows":
		out, err := run(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"[Convert]::ToBase64String((Get-SecureBootUEFI -Name db).Bytes)")
		if err != nil {
			r.Note("Could not read the Secure Boot database (needs administrator and UEFI).")
			return
		}
		db, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	default:
		return
	}
	for _, c := range parseEFISignatureLists(db) {
		k := CryptoKeyInfo(c.PublicKey)
		where := fmt.Sprintf("UEFI db: %s (%s)", c.Subject.CommonName, k)
		a := certAsset(c, where)
		a.Use = "firmware"
		r.Asset(a)
		if k.Rate() == Fix {
			r.Review("Firmware Secure Boot keys below the CNSA 1.0 floor", where,
				"These certificates come from Microsoft and your hardware vendor. Install firmware and Secure Boot (db/dbx) updates\n"+
					"as vendors roll them out. Post-quantum firmware signing (LMS, XMSS, ML-DSA) will need new firmware or hardware.")
		} else {
			r.Plan("Firmware Secure Boot keys that are not quantum-safe", where, secureBootPlanFix)
		}
	}
	for _, c := range parseEFISignatureLists(mok) {
		k := CryptoKeyInfo(c.PublicKey)
		where := fmt.Sprintf("Machine Owner Key: %s (%s)", c.Subject.CommonName, k)
		a := certAsset(c, where)
		a.Use = "firmware"
		r.Asset(a)
		switch k.Rate() {
		case Fix:
			r.Fix("Weak Machine Owner Key (used to sign kernel modules)", where,
				"Make a new key, enroll it, sign modules with it, then remove the old one:\n"+
					"    openssl req -new -x509 -newkey rsa:3072 -nodes -days 3650 -subj '/CN=Module signing/' -keyout mok.key -outform DER -out mok.der\n"+
					"    mokutil --import mok.der\n"+
					"Reboot to confirm the enrollment, then remove the old key with mokutil --delete.")
		default:
			r.Plan("Firmware Secure Boot keys that are not quantum-safe", where, secureBootPlanFix)
		}
	}
}

// checkSigning is the "Package and firmware signing" check.
func (e *sysEnv) checkSigning(ctx context.Context, r *Reporter) {
	e.checkPackageKeys(ctx, r)
	e.checkSecureBoot(ctx, r)
}
