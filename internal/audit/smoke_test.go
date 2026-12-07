package audit

import (
	"context"
	"os"
	"strings"
	"testing"
)

// TestLocalAuditSmoke runs the real local audit on this machine. It is off
// by default (results depend on the machine); CI turns it on with
// PQC_SMOKE=1 on Linux, macOS and Windows so each platform's code runs.
func TestLocalAuditSmoke(t *testing.T) {
	if os.Getenv("PQC_SMOKE") == "" {
		t.Skip("set PQC_SMOKE=1 to run the local audit on this machine")
	}
	checks := LocalChecks(LocalOptions{})
	var evs []Event
	var sum Summary
	Run(context.Background(), "local", "smoke", checks, func(e Event) {
		evs = append(evs, e)
		if e.Type == "done" {
			sum = *e.Summary
		}
	})
	done := 0
	for _, e := range evs {
		if e.Type == "check" && e.State == "done" {
			done++
		}
		if e.Type == "note" && strings.HasPrefix(e.Text, "This check stopped early") {
			t.Errorf("check %s crashed: %s", e.Check, e.Text)
		}
		if e.Type == "note" {
			t.Logf("note (%s): %s", e.Check, e.Text)
		}
	}
	if done != len(checks) {
		t.Errorf("%d of %d checks finished", done, len(checks))
	}
	t.Logf("summary: %+v", sum)
}
