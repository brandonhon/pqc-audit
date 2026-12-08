// Package report turns audit event streams into a report and renders it as
// text, Markdown, JSON or a CycloneDX CBOM.
package report

import (
	"sort"
	"time"

	"github.com/brandonhon/pqc-audit/internal/audit"
)

// Finding is one problem and every place it was found.
type Finding struct {
	Severity audit.Severity `json:"severity"`
	Title    string         `json:"title"`
	Check    string         `json:"check"`
	Where    []string       `json:"where"`
	Fix      string         `json:"fix"`
	Why      string         `json:"why,omitempty"`
	Who      string         `json:"who,omitempty"`
}

// Pass is a check that met the guidance.
type Pass struct {
	Check string `json:"check"`
	Text  string `json:"text"`
}

// CheckResult is a check and its notes.
type CheckResult struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	Notes []string `json:"notes,omitempty"`
}

// Run is one audit of one target.
type Run struct {
	Kind     string         `json:"kind"`
	Target   string         `json:"target"`
	Summary  audit.Summary  `json:"summary"`
	Checks   []*CheckResult `json:"checks"`
	Findings []*Finding     `json:"findings"`
	Passes   []Pass         `json:"passes"`
	Assets   []audit.Asset  `json:"assets"`
	Complete bool           `json:"complete"` // false if stopped early

	byKey   map[string]*Finding
	byCheck map[string]*CheckResult
}

// Report is one or more runs, as shown in one report.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Host      string    `json:"host"`
	Runs      []*Run    `json:"runs"`
}

// sevOrder sorts findings: must fix first.
var sevOrder = map[audit.Severity]int{audit.Fix: 0, audit.Review: 1, audit.Plan: 2}

// New starts an empty report.
func New(version, host string) *Report {
	return &Report{Tool: "pqc-audit", Version: version, Generated: time.Now().UTC(), Host: host}
}

// AddRun builds a run from one target's events, in order.
func (rep *Report) AddRun(events []audit.Event) *Run {
	// Empty lists, not nil, so JSON has [] rather than null.
	run := &Run{Checks: []*CheckResult{}, Findings: []*Finding{}, Passes: []Pass{}, Assets: []audit.Asset{},
		byKey: map[string]*Finding{}, byCheck: map[string]*CheckResult{}}
	for _, e := range events {
		run.add(e)
	}
	sort.SliceStable(run.Findings, func(i, j int) bool {
		return sevOrder[run.Findings[i].Severity] < sevOrder[run.Findings[j].Severity]
	})
	if !run.Complete {
		run.recount()
	}
	rep.Runs = append(rep.Runs, run)
	return run
}

// add folds one event into the run.
func (run *Run) add(e audit.Event) {
	switch e.Type {
	case "start":
		run.Kind, run.Target = e.Kind, e.Target
		for _, c := range e.Checks {
			cr := &CheckResult{ID: c.ID, Title: c.Title}
			run.Checks = append(run.Checks, cr)
			run.byCheck[c.ID] = cr
		}
	case "finding":
		k := string(e.Sev) + "|" + e.Title
		f := run.byKey[k]
		if f == nil {
			f = &Finding{Severity: e.Sev, Title: e.Title, Check: e.Check, Fix: e.Fix, Why: e.Why, Who: e.Who}
			run.byKey[k] = f
			run.Findings = append(run.Findings, f)
		}
		f.Where = append(f.Where, e.Where)
	case "pass":
		run.Passes = append(run.Passes, Pass{e.Check, e.Text})
	case "note":
		if c := run.byCheck[e.Check]; c != nil {
			c.Notes = append(c.Notes, e.Text)
		}
	case "asset":
		if e.Asset != nil {
			run.Assets = append(run.Assets, *e.Asset)
		}
	case "done":
		if e.Summary != nil {
			run.Summary = *e.Summary
			run.Complete = true
		}
	}
}

// recount fills the summary of a run that never sent its done event.
func (run *Run) recount() {
	run.Summary = audit.Summary{Pass: len(run.Passes)}
	for _, f := range run.Findings {
		run.Summary.Count(f.Severity)
	}
}

// Totals adds up the summaries of every run.
func (rep *Report) Totals() audit.Summary {
	var t audit.Summary
	for _, r := range rep.Runs {
		t.Fix += r.Summary.Fix
		t.Review += r.Summary.Review
		t.Plan += r.Summary.Plan
		t.Pass += r.Summary.Pass
	}
	return t
}

// Unreachable reports whether a remote run couldn't connect at all.
func (run *Run) Unreachable() bool {
	for _, f := range run.Findings {
		if f.Title == "Could not reach the SSH server" || f.Title == "Could not connect over TLS" {
			return true
		}
	}
	return false
}

// TargetLabel describes a run's target for headings.
func (run *Run) TargetLabel() string {
	switch run.Kind {
	case "local":
		return run.Target + " (this computer)"
	case "ssh":
		return run.Target + " (SSH server)"
	}
	return run.Target
}
