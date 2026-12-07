package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/brandonhon/pqc-audit/internal/audit"
)

// whoLabel names who can fix a finding, when it isn't the reader.
var whoLabel = map[string]string{"ca": "the certificate authority", "publisher": "the package publisher", "vendor": "the hardware or firmware vendor", "others": "the server's admins"}

// sevLabel names each severity.
var sevLabel = map[audit.Severity]string{audit.Fix: "Must fix", audit.Review: "Should review", audit.Plan: "Plan for later"}

// fixParts splits fix text into prose and code: lines indented four spaces
// are commands.
func fixParts(fix string) (parts []struct {
	code bool
	text string
}) {
	for _, l := range strings.Split(fix, "\n") {
		code := strings.HasPrefix(l, "    ")
		if code {
			l = l[4:]
		} else if strings.TrimSpace(l) == "" {
			continue
		}
		if n := len(parts); n > 0 && parts[n-1].code && code {
			parts[n-1].text += "\n" + l
			continue
		}
		parts = append(parts, struct {
			code bool
			text string
		}{code, l})
	}
	return parts
}

// ---------------------------------------------------------------------------
// Text (terminal)
// ---------------------------------------------------------------------------

// TextOptions control the terminal report.
type TextOptions struct {
	Color   bool
	Verbose bool // list passed checks and notes
}

// clean removes control characters (escape sequences included) from text
// that came from scanned systems, such as certificate names and SSH banners,
// so it can't rewrite the terminal. Tabs and new lines stay.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (r >= 0x20 && r != 0x7f && (r < 0x80 || r >= 0xa0)) {
			return r
		}
		return -1
	}, s)
}

// Text writes the terminal report, laid out like the original shell script's.
func Text(w io.Writer, rep *Report, o TextOptions) error {
	c := func(code, s string) string {
		if !o.Color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	color := map[audit.Severity]string{audit.Fix: "1;31", audit.Review: "1;33", audit.Plan: "36"}
	line := strings.Repeat("-", 72)
	var b strings.Builder
	for _, run := range rep.Runs {
		fmt.Fprintln(&b, line)
		fmt.Fprintf(&b, "%s  %s  %s\n", c("1", "Post-quantum audit"), clean(run.TargetLabel()), rep.Generated.Local().Format("2006-01-02 15:04"))
		fmt.Fprintln(&b, line)
		s := run.Summary
		fmt.Fprintln(&b, c(color[audit.Fix], fmt.Sprintf("%3d  must fix", s.Fix)))
		fmt.Fprintln(&b, c(color[audit.Review], fmt.Sprintf("%3d  should review", s.Review)))
		fmt.Fprintln(&b, c(color[audit.Plan], fmt.Sprintf("%3d  plan for later", s.Plan)))
		fmt.Fprintln(&b, c("32", fmt.Sprintf("%3d  passed", s.Pass)))
		fmt.Fprintln(&b, line)
		for _, sev := range []audit.Severity{audit.Fix, audit.Review, audit.Plan} {
			n := 0
			for _, f := range run.Findings {
				if f.Severity != sev {
					continue
				}
				if n == 0 {
					fmt.Fprintf(&b, "\n%s\n", c(color[sev], strings.ToUpper(sevLabel[sev])))
				}
				n++
				fmt.Fprintf(&b, "\n%s\n", c(color[sev], fmt.Sprintf("%2d. %s", n, clean(f.Title))))
				if f.Why != "" {
					fmt.Fprintf(&b, "    Why:   %s\n", f.Why)
				}
				if l := whoLabel[f.Who]; l != "" {
					fmt.Fprintf(&b, "    Who:   %s\n", l)
				}
				for i, wh := range f.Where {
					label := "           "
					if i == 0 {
						label = "    Where: "
					}
					fmt.Fprintf(&b, "%s%s\n", label, clean(wh))
				}
				for i, l := range strings.Split(clean(f.Fix), "\n") {
					label := "           "
					if i == 0 {
						label = "    Fix:   "
					}
					fmt.Fprintf(&b, "%s%s\n", label, l)
				}
			}
		}
		if o.Verbose {
			if len(run.Passes) > 0 {
				fmt.Fprintf(&b, "\n%s\n", c("1;32", "PASSED"))
				for _, p := range run.Passes {
					fmt.Fprintf(&b, "    %s\n", c("32", clean(p.Text)))
				}
			}
			for _, ch := range run.Checks {
				for _, n := range ch.Notes {
					fmt.Fprintf(&b, "%s\n", c("2", "  note ("+ch.Title+"): "+clean(n)))
				}
			}
		} else if len(run.Passes) > 0 {
			fmt.Fprintf(&b, "\n%s\n", c("2", fmt.Sprintf("%d %s passed. Use -verbose to list them and the notes.", len(run.Passes), map[bool]string{true: "check", false: "checks"}[len(run.Passes) == 1])))
		}
		if !run.Complete {
			fmt.Fprintf(&b, "\n%s\n", c("1;33", "This audit was stopped before it finished."))
		}
		fmt.Fprintln(&b)
	}
	if len(rep.Runs) > 1 {
		t := rep.Totals()
		fmt.Fprintln(&b, line)
		fmt.Fprintf(&b, "%d targets: %s, %s, %s, %s\n", len(rep.Runs),
			c(color[audit.Fix], fmt.Sprintf("%d must fix", t.Fix)), c(color[audit.Review], fmt.Sprintf("%d should review", t.Review)),
			c(color[audit.Plan], fmt.Sprintf("%d plan for later", t.Plan)), c("32", fmt.Sprintf("%d passed", t.Pass)))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

// mdEscape keeps scanned text from being read as Markdown or HTML.
func mdEscape(s string) string {
	s = clean(s)
	return strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;").Replace(s)
}

// Markdown writes the report for tickets and wikis: a summary table, then
// each target's findings with their places and fixes.
func Markdown(w io.Writer, rep *Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Post-quantum audit report\n\n")
	fmt.Fprintf(&b, "Generated %s by %s %s on %s. Severities follow NSA's push to CNSA 2.0, with CNSA 1.0 as the interim floor.\n\n",
		rep.Generated.Format("2006-01-02 15:04 UTC"), rep.Tool, rep.Version, mdEscape(rep.Host))
	fmt.Fprintf(&b, "| Target | Must fix | Should review | Plan for later | Passed |\n|---|---:|---:|---:|---:|\n")
	for _, run := range rep.Runs {
		s := run.Summary
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d |\n", mdEscape(run.TargetLabel()), s.Fix, s.Review, s.Plan, s.Pass)
	}
	for _, run := range rep.Runs {
		fmt.Fprintf(&b, "\n## %s\n", mdEscape(run.TargetLabel()))
		if !run.Complete {
			fmt.Fprintf(&b, "\n> This audit was stopped before it finished.\n")
		}
		if len(run.Findings) == 0 {
			fmt.Fprintf(&b, "\nNo findings.\n")
		}
		for _, sev := range []audit.Severity{audit.Fix, audit.Review, audit.Plan} {
			first := true
			for _, f := range run.Findings {
				if f.Severity != sev {
					continue
				}
				if first {
					fmt.Fprintf(&b, "\n### %s\n", sevLabel[sev])
					first = false
				}
				fmt.Fprintf(&b, "\n#### %s\n\n", mdEscape(f.Title))
				if f.Why != "" {
					fmt.Fprintf(&b, "%s\n\n", mdEscape(f.Why))
				}
				if l := whoLabel[f.Who]; l != "" {
					fmt.Fprintf(&b, "Who can fix it: %s\n\n", l)
				}
				fmt.Fprintf(&b, "Where:\n\n")
				for _, wh := range f.Where {
					fmt.Fprintf(&b, "- `%s`\n", strings.ReplaceAll(clean(wh), "`", "'"))
				}
				fmt.Fprintf(&b, "\nHow to fix:\n\n")
				for _, p := range fixParts(f.Fix) {
					if p.code {
						fmt.Fprintf(&b, "```\n%s\n```\n\n", p.text)
					} else {
						fmt.Fprintf(&b, "%s\n\n", mdEscape(p.text))
					}
				}
			}
		}
		if len(run.Passes) > 0 {
			fmt.Fprintf(&b, "\n<details><summary>Passed (%d)</summary>\n\n", len(run.Passes))
			for _, p := range run.Passes {
				fmt.Fprintf(&b, "- %s\n", mdEscape(p.Text))
			}
			fmt.Fprintf(&b, "\n</details>\n")
		}
		var notes []string
		for _, ch := range run.Checks {
			for _, n := range ch.Notes {
				notes = append(notes, fmt.Sprintf("- **%s:** %s", mdEscape(ch.Title), mdEscape(n)))
			}
		}
		if len(notes) > 0 {
			fmt.Fprintf(&b, "\n<details><summary>Notes</summary>\n\n%s\n\n</details>\n", strings.Join(notes, "\n"))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

// csvCell keeps a spreadsheet from running scanned text as a formula: a
// cell that starts with = + - @ (or a tab or carriage return) gets a
// leading quote (OWASP's CSV injection advice).
func csvCell(s string) string {
	s = clean(s)
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV writes one row per place a problem was found, for sorting and
// filtering in a spreadsheet. Passed checks are left out.
func CSV(w io.Writer, rep *Report) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Target", "Severity", "Issue", "Where", "Who can fix it", "Why it matters", "How to fix"})
	for _, run := range rep.Runs {
		for _, f := range run.Findings {
			who := whoLabel[f.Who]
			if who == "" {
				who = "you"
			}
			for _, wh := range f.Where {
				row := []string{run.TargetLabel(), sevLabel[f.Severity], f.Title, wh, who, f.Why, strings.TrimSpace(f.Fix)}
				for i := range row {
					row[i] = csvCell(row[i])
				}
				_ = cw.Write(row)
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

// JSON writes the whole report, inventory included.
func JSON(w io.Writer, rep *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
