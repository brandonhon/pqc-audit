package report

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/brandonhon/pqc-audit/internal/audit"
)

// The PDF report puts what matters first. Page 1 answers "how bad is it and
// what do I do first": the verdict, the counts, anything the audit could
// not see, and the must-fix issues in priority order. The full details
// follow, then passed checks and notes as an appendix.

// Light theme colors: they print well.
var (
	cInk     = hex("#1C2430")
	cMuted   = hex("#5B6676")
	cLine    = hex("#D5DBE3")
	cSurface = hex("#F4F6F9")
	cCode    = hex("#ECEFF4")
	cAccent  = hex("#3D4FD6")
	cAmberBg = hex("#FFF6E5")
	sevMark  = map[audit.Severity]rgb{audit.Fix: hex("#B3261E"), audit.Review: hex("#D99100"), audit.Plan: hex("#3E63DD"), audit.Pass: hex("#2F8F4E")}
	sevText  = map[audit.Severity]rgb{audit.Fix: hex("#B3261E"), audit.Review: hex("#8A5A00"), audit.Plan: hex("#3651C4"), audit.Pass: hex("#22703F")}
)

// style is a text style: font, size and color.
type style struct {
	f     pdfFont
	size  float64
	color rgb
}

func (s style) lead() float64 { return s.size * 1.38 }

// decor is drawn behind each line of a block: a severity bar down the left
// of a finding, a shaded box behind a command.
type decor struct {
	bar   *rgb    // bar color
	barX  float64 // bar position
	bg    *rgb    // background color
	bgPad float64 // background padding beyond the text
	boxX  float64 // with boxW: a fixed background box instead of padding
	boxW  float64
	hang  float64 // extra indent for wrapped lines, so list entries stand apart
	keep  bool    // break by width only, keeping spaces (commands)
}

// background draws the line's background, if it has one.
func (d *pdfDoc) background(dc decor, x, w, lh float64) {
	switch {
	case dc.bg == nil:
	case dc.boxW > 0:
		d.rect(dc.boxX, d.y, dc.boxW, lh, *dc.bg)
	default:
		d.rect(x-dc.bgPad, d.y, w+2*dc.bgPad, lh, *dc.bg)
	}
}

// lines writes s wrapped to w at x, one line at a time, so a block can
// continue on the next page with its decoration intact.
func (d *pdfDoc) lines(st style, x, w float64, s string, dc decor) {
	ls := wrap(st.f, st.size, w-dc.hang, s)
	if dc.keep {
		ls = breakWord(st.f, st.size, w-dc.hang, s)
	}
	for i, l := range ls {
		lh := st.lead()
		d.need(lh)
		top := d.y
		d.y -= lh
		d.background(dc, x, w, lh)
		if dc.bar != nil {
			d.rect(dc.barX, d.y, 3, lh, *dc.bar)
		}
		lx := x
		if i > 0 {
			lx += dc.hang
		}
		d.text(st.f, st.size, st.color, lx, top-lh+lh*0.3, l)
	}
}

// space moves down, continuing a block's bar and box across the gap.
func (d *pdfDoc) space(h float64, dc decor) {
	if d.y-h >= margin+footerSpace {
		if dc.boxW > 0 && dc.bg != nil {
			d.rect(dc.boxX, d.y-h, dc.boxW, h, *dc.bg)
		}
		if dc.bar != nil {
			d.rect(dc.barX, d.y-h, 3, h, *dc.bar)
		}
	}
	d.gap(h)
}

// coverageNote matches notes that say part of an audit was skipped.
var coverageNote = regexp.MustCompile(`^(Not running as administrator|Could not read)`)

// kindNoun names several targets of a kind.
var kindNoun = map[string]string{"tls": "sites", "ssh": "SSH servers", "local": "computers"}

// issueCounts counts distinct issues across targets, as the app does: the
// same problem on four sites is one thing to fix. Passed checks are summed.
func issueCounts(rep *Report) audit.Summary {
	var t audit.Summary
	seen := map[string]bool{}
	for _, run := range rep.Runs {
		t.Pass += run.Summary.Pass
		for _, f := range run.Findings {
			k := string(f.Severity) + "|" + f.Title
			if seen[k] {
				continue
			}
			seen[k] = true
			t.Count(f.Severity)
		}
	}
	return t
}

// verdict is the report's headline, the same as the app's.
func verdict(rep *Report) (string, string) {
	t := issueCounts(rep)
	name, on := "", "on"
	if len(rep.Runs) == 1 {
		name = rep.Runs[0].Target
	} else {
		name, on = fmt.Sprintf("%d %s", len(rep.Runs), kindNoun[rep.Runs[0].Kind]), "across"
	}
	complete, unreachable := true, 0
	for _, r := range rep.Runs {
		complete = complete && r.Complete
		if r.Unreachable() {
			unreachable++
		}
	}
	var s string
	switch {
	case unreachable == len(rep.Runs) && len(rep.Runs) == 1:
		return "Could not audit " + name + ".", name
	case unreachable == len(rep.Runs):
		return "None of the " + name + " could be checked.", name
	case !complete:
		s = "Partial results for " + name + "."
	case t.Fix > 0:
		s = fmt.Sprintf("%d %s to fix %s %s.", t.Fix, plural(t.Fix, "thing", "things"), on, name)
	case t.Review > 0:
		s = fmt.Sprintf("Nothing urgent %s %s. %d to review.", on, name, t.Review)
	default:
		s = name + " meets the guidance today."
	}
	if unreachable > 0 {
		s += fmt.Sprintf(" %d of %d could not be checked.", unreachable, len(rep.Runs))
	}
	return s, name
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// priority is one issue in the "Fix these first" list, merged across targets.
type priority struct {
	f       *Finding
	targets []string
	places  int
}

// priorities orders the issues at sev: post-quantum key exchange first
// (it is what recorded traffic depends on), then the widest reaching.
func priorities(rep *Report, sev audit.Severity) []*priority {
	byTitle := map[string]*priority{}
	var out []*priority
	for _, run := range rep.Runs {
		for _, f := range run.Findings {
			if f.Severity != sev {
				continue
			}
			p := byTitle[f.Title]
			if p == nil {
				p = &priority{f: f}
				byTitle[f.Title] = p
				out = append(out, p)
			}
			p.targets = append(p.targets, run.Target)
			p.places += len(f.Where)
		}
	}
	pq := func(p *priority) bool { return strings.Contains(p.f.Title, "post-quantum key exchange") }
	sort.SliceStable(out, func(i, j int) bool {
		if pq(out[i]) != pq(out[j]) {
			return pq(out[i])
		}
		if len(out[i].targets) != len(out[j].targets) {
			return len(out[i].targets) > len(out[j].targets)
		}
		return out[i].places > out[j].places
	})
	return out
}

// PDF writes the report as a PDF document.
func PDF(w io.Writer, rep *Report) error {
	headline, name := verdict(rep)
	d := &pdfDoc{footer: "PQC Audit report for " + name + ", " + rep.Generated.Format("2 January 2006")}
	d.newPage()
	d.summaryPage(rep, headline)
	d.details(rep)
	d.appendix(rep)
	d.pages = append(d.pages, d.cur.Bytes())
	return d.write(w, cMuted)
}

// summaryPage is page 1.
func (d *pdfDoc) summaryPage(rep *Report, headline string) {
	// Brand bar.
	top := d.y
	d.mark(margin, top-18, 18, cAccent, sevMark[audit.Fix])
	d.text(fBold, 12, cInk, margin+26, top-13.5, "PQC Audit")
	label := "Post-quantum readiness report"
	d.text(fRegular, 9, cMuted, pageW-margin-width(fRegular, 9, label), top-13.5, label)
	d.y = top - 30
	d.line(margin, d.y, pageW-margin, d.y, 0.6, cLine)
	d.gap(30)

	// Verdict and context.
	d.lines(style{fBold, 24, cInk}, margin, textW, headline, decor{})
	d.gap(4)
	var targets []string
	for _, r := range rep.Runs {
		targets = append(targets, r.TargetLabel())
	}
	when := rep.Generated.Local().Format("2 January 2006 at 15:04 MST")
	by := fmt.Sprintf("%s %s", rep.Tool, rep.Version)
	if len(rep.Runs) != 1 || rep.Runs[0].Kind != "local" {
		by += " on " + rep.Host
	}
	d.lines(style{fRegular, 10, cMuted}, margin, textW,
		fmt.Sprintf("Audited %s on %s with %s. Rated against NSA's CNSA 2.0 guidance, with CNSA 1.0 as the interim floor.",
			strings.Join(targets, ", "), when, by), decor{})
	d.gap(18)

	// Four stat boxes.
	t := issueCounts(rep)
	const gapX, boxH = 10.0, 56.0
	boxW := (textW - 3*gapX) / 4
	d.need(boxH)
	y := d.y - boxH
	for i, s := range []struct {
		sev   audit.Severity
		n     int
		label string
	}{{audit.Fix, t.Fix, "Must fix"}, {audit.Review, t.Review, "Should review"}, {audit.Plan, t.Plan, "Plan for later"}, {audit.Pass, t.Pass, "Passed"}} {
		x := margin + float64(i)*(boxW+gapX)
		d.roundRect(x, y, boxW, boxH, 6, cSurface)
		d.icon(string(s.sev), x+12, y+boxH-26, 11, sevMark[s.sev])
		numColor := cInk
		if s.n == 0 {
			numColor = cMuted
		}
		d.text(fBold, 22, numColor, x+29, y+boxH-29, fmt.Sprint(s.n))
		d.text(fRegular, 9, cMuted, x+12, y+12, s.label)
	}
	d.y = y
	d.gap(20)

	d.coverage(rep)
	if len(rep.Runs) > 1 {
		d.targetsTable(rep)
		d.gap(22)
	}

	// What to do first.
	first, sev := priorities(rep, audit.Fix), audit.Fix
	heading := "Fix these first"
	if len(first) == 0 {
		first, sev, heading = priorities(rep, audit.Review), audit.Review, "Nothing must be fixed. Review these"
	}
	if len(first) > 0 {
		d.need(60)
		d.lines(style{fBold, 14, cInk}, margin, textW, heading, decor{})
		d.gap(6)
		for i, p := range first {
			d.priorityItem(i+1, p, sev, len(rep.Runs) > 1)
		}
	}
}

// coverage is the "Partial audit" box: anything the audit could not see.
func (d *pdfDoc) coverage(rep *Report) {
	var items []string
	seen := map[string]bool{}
	for _, run := range rep.Runs {
		prefix := ""
		if len(rep.Runs) > 1 {
			prefix = run.Target + ": "
		}
		if !run.Complete {
			items = append(items, prefix+"the audit was stopped before it finished.")
		}
		if run.Unreachable() {
			items = append(items, prefix+"could not connect, so nothing was checked.")
		}
		for _, ch := range run.Checks {
			for _, n := range ch.Notes {
				if coverageNote.MatchString(n) && !seen[prefix+n] {
					seen[prefix+n] = true
					items = append(items, prefix+n)
				}
			}
		}
	}
	if len(items) == 0 {
		return
	}
	amber := sevMark[audit.Review]
	dc := decor{bar: &amber, barX: margin, bg: &cAmberBg, boxX: margin, boxW: textW}
	d.need(60)
	d.space(9, dc)
	d.lines(style{fBold, 10.5, cInk}, margin+16, textW-32, "Partial audit: some things could not be checked, so problems there would not show up here.", dc)
	d.space(2, dc)
	for _, it := range items {
		d.lines(style{fRegular, 9.5, cMuted}, margin+16, textW-32, "•  "+it, dc)
	}
	d.space(9, dc)
	d.gap(20)
}

// priorityItem is one numbered entry in "Fix these first".
func (d *pdfDoc) priorityItem(n int, p *priority, sev audit.Severity, multi bool) {
	d.need(46)
	top := d.y
	d.circle(margin+8, top-9, 8, sevMark[sev])
	num := fmt.Sprint(n)
	d.text(fBold, 9, rgb{1, 1, 1}, margin+8-width(fBold, 9, num)/2, top-12.2, num)
	x, w := margin+24, textW-24
	d.lines(style{fBold, 11, cInk}, x, w, p.f.Title, decor{})
	where := fmt.Sprintf("%d %s", p.places, plural(p.places, "place", "places"))
	if multi {
		where += " on " + strings.Join(p.targets, ", ")
	}
	who := "you"
	if l := whoLabel[p.f.Who]; l != "" {
		who = l
	}
	d.lines(style{fRegular, 9, cMuted}, x, w, where+". Who can fix it: "+who+".", decor{})
	if p.f.Why != "" {
		d.lines(style{fRegular, 9.5, cInk}, x, w, p.f.Why, decor{})
	}
	d.gap(10)
}

// targetsTable lists several targets, worst first.
func (d *pdfDoc) targetsTable(rep *Report) {
	runs := append([]*Run{}, rep.Runs...)
	sort.SliceStable(runs, func(i, j int) bool {
		a, b := runs[i].Summary, runs[j].Summary
		if a.Fix != b.Fix {
			return a.Fix > b.Fix
		}
		return a.Review > b.Review
	})
	d.need(60)
	d.lines(style{fBold, 14, cInk}, margin, textW, "Targets, worst first", decor{})
	d.gap(6)
	cols := []float64{margin, margin + 250, margin + 315, margin + 395, margin + 475}
	d.need(20)
	d.y -= 12
	for i, h := range []string{"Target", "Must fix", "Should review", "Plan for later", "Passed"} {
		d.text(fBold, 8.5, cMuted, cols[i], d.y, h)
	}
	d.gap(6)
	d.line(margin, d.y, pageW-margin, d.y, 0.5, cLine)
	for _, run := range runs {
		d.need(18)
		d.y -= 15
		name := []rune(run.Target)
		for width(fRegular, 10, string(name)) > 240 && len(name) > 4 {
			name = append(name[:len(name)-4], '…')
		}
		d.text(fRegular, 10, cInk, cols[0], d.y, string(name))
		if run.Unreachable() {
			d.text(fRegular, 9.5, sevText[audit.Review], cols[1], d.y, "Could not connect")
		} else {
			s := run.Summary
			for i, v := range []int{s.Fix, s.Review, s.Plan, s.Pass} {
				c := cMuted
				if v > 0 {
					c = sevText[[]audit.Severity{audit.Fix, audit.Review, audit.Plan, audit.Pass}[i]]
				}
				d.text(fBold, 10, c, cols[i+1], d.y, fmt.Sprint(v))
			}
		}
		d.gap(5)
		d.line(margin, d.y, pageW-margin, d.y, 0.3, cLine)
	}
}

// details lists every finding, most urgent first.
func (d *pdfDoc) details(rep *Report) {
	// Page 1 stands alone when the summary fits on it; if the summary
	// already ran over, the details follow on rather than leave a mostly
	// empty page.
	if len(d.pages) == 0 {
		d.newPage()
	} else {
		d.gap(28)
		d.need(160)
	}
	d.lines(style{fBold, 18, cInk}, margin, textW, "Details", decor{})
	d.lines(style{fRegular, 9.5, cMuted}, margin, textW,
		"Every finding, most urgent first: why it matters, who can fix it, everywhere it was found, and the exact change.", decor{})
	for _, run := range rep.Runs {
		if len(rep.Runs) > 1 {
			d.gap(16)
			d.need(70)
			d.lines(style{fBold, 15, cInk}, margin, textW, run.TargetLabel(), decor{})
			d.line(margin, d.y-3, pageW-margin, d.y-3, 0.5, cLine)
			d.gap(4)
		}
		if len(run.Findings) == 0 {
			d.gap(6)
			d.lines(style{fRegular, 10, cMuted}, margin, textW, "No findings.", decor{})
		}
		for _, sev := range []audit.Severity{audit.Fix, audit.Review, audit.Plan} {
			first := true
			for _, f := range run.Findings {
				if f.Severity != sev {
					continue
				}
				if first {
					d.gap(16)
					d.need(80)
					top := d.y
					d.icon(string(sev), margin, top-13, 11, sevMark[sev])
					d.text(fBold, 13, sevText[sev], margin+17, top-12, sevLabel[sev])
					d.y = top - 18
					first = false
				}
				d.findingCard(f, sev)
			}
		}
	}
}

// findingCard is one finding, with its severity bar down the left.
func (d *pdfDoc) findingCard(f *Finding, sev audit.Severity) {
	bar := sevMark[sev]
	dc := decor{bar: &bar, barX: margin}
	x, w := margin+14, textW-14
	d.gap(10)
	d.need(70) // don't strand a title at the bottom of a page
	d.lines(style{fBold, 11, cInk}, x, w, f.Title, dc)
	who := "You can fix it."
	if l := whoLabel[f.Who]; l != "" {
		who = "Who can fix it: " + l + "."
	}
	d.lines(style{fRegular, 8.5, cMuted}, x, w, fmt.Sprintf("%d %s. %s", len(f.Where), plural(len(f.Where), "place", "places"), who), dc)
	if f.Why != "" {
		d.space(2, dc)
		d.lines(style{fRegular, 9.5, cInk}, x, w, f.Why, dc)
	}
	d.space(5, dc)
	d.lines(style{fBold, 8, cMuted}, x, w, "WHERE", dc)
	placeDc := dc
	placeDc.hang = 12
	for _, wh := range f.Where {
		d.lines(style{fMono, 7.8, cInk}, x+8, w-8, wh, placeDc)
	}
	d.space(5, dc)
	d.lines(style{fBold, 8, cMuted}, x, w, "HOW TO FIX", dc)
	parts := fixParts(f.Fix)
	codeSteps := 0
	for _, p := range parts {
		if p.code {
			codeSteps++
		}
	}
	step := 0
	for i, p := range parts {
		if p.code {
			code := cCode
			d.space(2, dc)
			for _, l := range strings.Split(p.text, "\n") {
				d.lines(style{fMono, 7.8, cInk}, x+14, w-22, l, decor{bar: &bar, barX: margin, bg: &code, bgPad: 6, keep: true})
			}
			if i < len(parts)-1 {
				d.space(4, dc)
			}
			continue
		}
		text := p.text
		if codeSteps > 1 { // a real sequence of commands: number the steps
			step++
			text = fmt.Sprintf("%d. %s", step, text)
		}
		d.lines(style{fRegular, 9.5, cInk}, x, w, text, dc)
	}
}

// appendix lists passed checks and notes for each target.
func (d *pdfDoc) appendix(rep *Report) {
	has := false
	for _, run := range rep.Runs {
		has = has || len(run.Passes) > 0 || len(run.Checks) > 0
	}
	if !has {
		return
	}
	d.gap(24)
	d.need(90)
	d.lines(style{fBold, 18, cInk}, margin, textW, "Appendix: what was checked", decor{})
	for _, run := range rep.Runs {
		if len(rep.Runs) > 1 {
			d.gap(10)
			d.need(50)
			d.lines(style{fBold, 12.5, cInk}, margin, textW, run.TargetLabel(), decor{})
		}
		if len(run.Passes) > 0 {
			d.gap(8)
			d.need(40)
			d.lines(style{fBold, 10.5, sevText[audit.Pass]}, margin, textW, fmt.Sprintf("Passed (%d)", len(run.Passes)), decor{})
			for _, p := range run.Passes {
				d.need(14)
				d.icon("pass", margin+1, d.y-10, 7.5, sevMark[audit.Pass])
				d.lines(style{fRegular, 8.8, cInk}, margin+14, textW-14, p.Text, decor{})
			}
		}
		var notes []*CheckResult
		for _, ch := range run.Checks {
			if len(ch.Notes) > 0 {
				notes = append(notes, ch)
			}
		}
		if len(notes) > 0 {
			d.gap(10)
			d.need(40)
			d.lines(style{fBold, 10.5, cInk}, margin, textW, "Notes by check", decor{})
			for _, ch := range notes {
				d.gap(3)
				d.need(28)
				d.lines(style{fBold, 8.8, cInk}, margin, textW, ch.Title, decor{})
				for _, n := range ch.Notes {
					d.lines(style{fRegular, 8.5, cMuted}, margin+10, textW-10, n, decor{})
				}
			}
		}
	}
}
