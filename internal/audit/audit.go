// Package audit runs post-quantum readiness checks and streams what it finds
// as events, so the UI can show results while the audit is still running.
//
// Severities follow the NSA push toward CNSA 2.0, with CNSA 1.0 as the
// interim floor:
//   - fix:    below the CNSA 1.0 floor, or no post-quantum key exchange
//   - review: needs a look (unreadable files, PQ enabled but not preferred)
//   - plan:   fine today but quantum-vulnerable; on the migration list
//   - pass:   meets the guidance
package audit

import (
	"context"
	"fmt"
	"time"
)

// Severity is how urgent a finding is, or Pass for a check that met the guidance.
type Severity string

const (
	Fix    Severity = "fix"
	Review Severity = "review"
	Plan   Severity = "plan"
	Pass   Severity = "pass"
)

// Event is one line of the audit stream.
type Event struct {
	Type    string      `json:"type"`           // start | check | finding | pass | note | asset | done
	Kind    string      `json:"kind,omitempty"` // local | ssh | tls (type=start)
	Check   string      `json:"check,omitempty"`
	State   string      `json:"state,omitempty"` // running | done (type=check)
	Sev     Severity    `json:"sev,omitempty"`
	Title   string      `json:"title,omitempty"`
	Where   string      `json:"where,omitempty"`
	Fix     string      `json:"fix,omitempty"`
	Why     string      `json:"why,omitempty"` // one line on why it matters (type=finding)
	Who     string      `json:"who,omitempty"` // who can fix it: you, ca, publisher, vendor, others
	Text    string      `json:"text,omitempty"`
	Target  string      `json:"target,omitempty"`
	Checks  []CheckInfo `json:"checks,omitempty"`
	Summary *Summary    `json:"summary,omitempty"`
	Asset   *Asset      `json:"asset,omitempty"`
}

// CheckInfo names a check in the start event, so the page can list them.
type CheckInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// Summary counts distinct findings (same severity and title count once,
// however many places they were found) and passed checks.
type Summary struct {
	Fix     int    `json:"fix"`
	Review  int    `json:"review"`
	Plan    int    `json:"plan"`
	Pass    int    `json:"pass"`
	Elapsed string `json:"elapsed"`
}

// Count adds one issue of severity sev. Passes are counted separately.
func (s *Summary) Count(sev Severity) {
	switch sev {
	case Fix:
		s.Fix++
	case Review:
		s.Review++
	case Plan:
		s.Plan++
	}
}

// Check is one part of an audit, such as "SSH server settings".
type Check struct {
	ID    string
	Title string
	Run   func(ctx context.Context, r *Reporter)
}

// Reporter is what a check uses to report. Checks run one at a time.
type Reporter struct {
	emit   func(Event)
	check  string
	seen   map[string]bool
	groups map[string]Severity
	passes int
}

// finding reports one place where a problem was found. The same problem in
// the same place is reported once; its reason and owner come from explain.
func (r *Reporter) finding(sev Severity, title, where, fix string) {
	where = capText(where)
	k := string(sev) + "|" + title + "|" + where
	if r.seen[k] {
		return
	}
	r.seen[k] = true
	r.groups[string(sev)+"|"+title] = sev
	why, who := explain(title)
	r.emit(Event{Type: "finding", Check: r.check, Sev: sev, Title: title, Where: where, Fix: fix, Why: why, Who: who})
}

// Fix, Review and Plan report a finding at that severity.
func (r *Reporter) Fix(title, where, fix string)    { r.finding(Fix, title, where, fix) }
func (r *Reporter) Review(title, where, fix string) { r.finding(Review, title, where, fix) }
func (r *Reporter) Plan(title, where, fix string)   { r.finding(Plan, title, where, fix) }

// Pass reports a check that meets the guidance.
func (r *Reporter) Pass(text string) {
	text = capText(text)
	k := "pass|" + text
	if r.seen[k] {
		return
	}
	r.seen[k] = true
	r.passes++
	r.emit(Event{Type: "pass", Check: r.check, Text: text})
}

// Asset records a piece of cryptography that was found, whatever its
// rating, for the inventory (CBOM) export. The UI doesn't show assets.
func (r *Reporter) Asset(a Asset) {
	k := "asset|" + a.Kind + "|" + a.Location + "|" + a.Algorithm + "|" + a.Subject + "|" + a.SHA256
	if r.seen[k] {
		return
	}
	r.seen[k] = true
	r.emit(Event{Type: "asset", Check: r.check, Asset: &a})
}

// Note is context that is neither a finding nor a pass, such as a skipped part.
func (r *Reporter) Note(text string) {
	r.emit(Event{Type: "note", Check: r.check, Text: capText(text)})
}

// capText shortens text that came from scanned systems (certificate names,
// banners, key comments). A certificate name alone can be 200 KB.
func capText(s string) string {
	const max = 1000
	if len(s) <= max {
		return s
	}
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max]) + "…"
}

// Run runs checks in order, streaming events to emit, and returns the summary.
func Run(ctx context.Context, kind, target string, checks []Check, emit func(Event)) Summary {
	start := time.Now()
	infos := make([]CheckInfo, len(checks))
	for i, c := range checks {
		infos[i] = CheckInfo{c.ID, c.Title}
	}
	emit(Event{Type: "start", Kind: kind, Target: target, Checks: infos})

	r := &Reporter{emit: emit, seen: map[string]bool{}, groups: map[string]Severity{}}
	for _, c := range checks {
		if ctx.Err() != nil {
			break
		}
		r.check = c.ID
		emit(Event{Type: "check", Check: c.ID, State: "running"})
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.Review("Could not finish this check", fmt.Sprintf("%s: %v", c.Title, p),
						"Its results are incomplete. Please report this at https://github.com/brandonhon/pqc-audit/issues.")
				}
			}()
			c.Run(ctx, r)
		}()
		emit(Event{Type: "check", Check: c.ID, State: "done"})
	}

	s := Summary{Pass: r.passes, Elapsed: time.Since(start).Round(100 * time.Millisecond).String()}
	for _, sev := range r.groups {
		s.Count(sev)
	}
	// A cancelled audit sends no "done": readers then know it is incomplete.
	if ctx.Err() == nil {
		emit(Event{Type: "done", Summary: &s})
	}
	return s
}
