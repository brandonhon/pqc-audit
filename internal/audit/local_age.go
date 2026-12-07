package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var (
	ageIdentity  = regexp.MustCompile(`(?m)^(AGE-SECRET-KEY-PQ-1|AGE-SECRET-KEY-1|AGE-PLUGIN-[A-Z0-9-]+?-1)[0-9A-Z]+`)
	ageRecipient = regexp.MustCompile(`\bage1(pq1)?[0-9a-z]{50,}`)
)

// ageKeyFiles lists where age identities usually live for a user.
func ageKeyFiles(home string) []string {
	files := []string{filepath.Join(home, ".config", "sops", "age", "keys.txt")}
	switch runtime.GOOS {
	case "darwin":
		files = append(files, filepath.Join(home, "Library", "Application Support", "sops", "age", "keys.txt"))
	case "windows":
		files = append(files, filepath.Join(home, "AppData", "Roaming", "sops", "age", "keys.txt"))
	}
	if f := os.Getenv("SOPS_AGE_KEY_FILE"); f != "" {
		files = append(files, f)
	}
	return files
}

// checkAgeIdentities rates age identity files: X25519 keys protect
// encrypted files only until a quantum computer exists.
func (e *sysEnv) checkAgeIdentities(r *Reporter) int {
	n := 0
	seen := map[string]bool{}
	for _, u := range e.users {
		for _, f := range ageKeyFiles(u.home) {
			if seen[f] {
				continue
			}
			seen[f] = true
			b, err := readSmall(f, 1<<20)
			if err != nil {
				continue
			}
			for _, m := range ageIdentity.FindAllStringSubmatch(string(b), -1) {
				n++
				switch m[1] {
				case "AGE-SECRET-KEY-PQ-1":
					r.Asset(Asset{Kind: "key", Location: f, Algorithm: "ML-KEM-768+X25519", Use: "age"})
					r.Pass("Post-quantum age key (ML-KEM-768 + X25519): " + f)
				case "AGE-SECRET-KEY-1":
					r.Asset(Asset{Kind: "key", Location: f, Algorithm: "X25519", Use: "age"})
					r.Plan("age keys that are not quantum-safe (X25519)", f,
						"Anything encrypted to these keys can be decrypted later by a quantum computer. age 1.3+ makes post-quantum keys:\n"+
							"    age-keygen -pq -o key.txt\n"+
							"Then re-encrypt your files to the new age1pq1... recipient (for SOPS: update .sops.yaml and run sops updatekeys).")
				default:
					r.Review("age plugin identity (algorithm unknown)", f+" ("+strings.TrimSuffix(m[1], "-1")+")",
						"Check which algorithm the plugin uses. The YubiKey plugin uses ECDSA P-256, which is below the CNSA 1.0 floor.")
				}
			}
		}
	}
	return n
}

// checkSOPSConfigs looks at .sops.yaml in the repositories the git check
// found. Encrypted secrets committed to git can be copied now and decrypted
// later, so classical recipients there are worth fixing early.
func (e *sysEnv) checkSOPSConfigs(r *Reporter) int {
	n := 0
	for _, repo := range e.gitRepos {
		for _, name := range []string{".sops.yaml", ".sops.yml"} {
			f := filepath.Join(repo, name)
			b, err := readSmall(f, 1<<20)
			if err != nil {
				continue
			}
			n++
			classical, pq := 0, 0
			for _, m := range ageRecipient.FindAllStringSubmatch(string(b), -1) {
				if m[1] != "" {
					pq++
				} else {
					classical++
				}
			}
			switch {
			case classical > 0:
				r.Review("SOPS secrets encrypted to classical age keys", fmt.Sprintf("%s (%d of %d age recipients)", f, classical, classical+pq),
					"Encrypted files in git can be copied today and decrypted once a quantum computer exists. Move to post-quantum recipients:\n"+
						"    age-keygen -pq -o key.txt\n"+
						"Replace the age1... recipients with age1pq1... ones in .sops.yaml, then re-encrypt:\n"+
						"    sops updatekeys <file>")
			case pq > 0:
				r.Pass("SOPS uses post-quantum age recipients: " + f)
			}
		}
	}
	return n
}

func (e *sysEnv) checkAge(_ context.Context, r *Reporter) {
	ids := e.checkAgeIdentities(r)
	cfgs := e.checkSOPSConfigs(r)
	if ids+cfgs == 0 {
		r.Note("No age keys or SOPS configuration found.")
	}
}
