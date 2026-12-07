package audit

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every finding title in the code gets a reason. Titles are found by
// scanning the source for the Reporter calls and title constants.
func TestEveryFindingIsExplained(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	lit := regexp.MustCompile(`r\.(?:Fix|Review|Plan)\("([^"]+)"|Title\s*=\s*"([^"]+)"|return "([A-Z][^"]+)",\n`)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range lit.FindAllStringSubmatch(string(b), -1) {
			title := m[1] + m[2] + m[3]
			if len(title) < 4 {
				continue // a test-only "T"
			}
			n++
			if why, _ := explain(title); why == "" {
				t.Errorf("%s: no explanation for %q", f, title)
			}
		}
	}
	if n < 60 {
		t.Errorf("only found %d titles; the scan is broken", n)
	}
}

func TestWhoCanFix(t *testing.T) {
	for title, want := range map[string]string{
		"Weak key in the certificate chain":                                      WhoCA,
		"Package signing keys below the CNSA 1.0 floor":                          WhoPublisher,
		"Post-quantum key exchange is not the NIST standard ML-KEM (git server)": WhoOthers,
		"Post-quantum key exchange is not the NIST standard ML-KEM (SSH server)": WhoYou,
		"Weak SSH server host key":                                               WhoYou,
	} {
		if _, who := explain(title); who != want {
			t.Errorf("%q: who %q, want %q", title, who, want)
		}
	}
}
