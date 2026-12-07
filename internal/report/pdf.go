package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"pqc-audit/internal/audit"
)

// A small PDF writer: Letter pages, the base fonts every reader has
// (Helvetica, Helvetica-Bold, Courier), so nothing is embedded. Text is
// encoded as WinAnsi; characters outside it print as "?".

const (
	pageW, pageH = 612.0, 792.0 // US Letter, in points
	margin       = 54.0
	textW        = pageW - 2*margin
)

type pdfFont int

const (
	fRegular pdfFont = iota
	fBold
	fMono
)

var fontNames = [...]string{"F1", "F2", "F3"}

type rgb [3]float64

var (
	inkColor   = rgb{0.11, 0.14, 0.19}
	mutedColor = rgb{0.36, 0.40, 0.46}
	sevColor   = map[audit.Severity]rgb{
		audit.Fix:    {0.70, 0.15, 0.12},
		audit.Review: {0.54, 0.35, 0.00},
		audit.Plan:   {0.21, 0.32, 0.77},
		audit.Pass:   {0.13, 0.44, 0.25},
	}
)

// winAnsi maps the characters this report uses beyond Latin-1 to their
// cp1252 codes.
var winAnsi = map[rune]byte{
	'€': 0x80, '‚': 0x82, '„': 0x84, '…': 0x85, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94,
	'•': 0x95, '–': 0x96, '—': 0x97, '™': 0x99, '→': '>', '×': 0xD7,
}

func encode(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 32 && r < 127, r >= 0xA0 && r <= 0xFF:
			out = append(out, byte(r))
		case winAnsi[r] != 0:
			out = append(out, winAnsi[r])
		case r == '\t':
			out = append(out, ' ')
		default:
			out = append(out, '?')
		}
	}
	return out
}

// width of s in points.
func width(f pdfFont, size float64, s string) float64 {
	b := encode(s)
	if f == fMono {
		return float64(len(b)) * 0.6 * size
	}
	table := &helveticaWidths
	if f == fBold {
		table = &helveticaBoldWidths
	}
	total := 0
	for _, c := range b {
		if c >= 32 {
			total += int(table[c-32])
		}
	}
	return float64(total) * size / 1000
}

type pdfDoc struct {
	pages [][]byte
	cur   *bytes.Buffer
	y     float64 // baseline of the next line, from the bottom
}

func (d *pdfDoc) newPage() {
	if d.cur != nil {
		d.pages = append(d.pages, d.cur.Bytes())
	}
	d.cur = &bytes.Buffer{}
	d.y = pageH - margin
}

// need starts a new page if h points won't fit.
func (d *pdfDoc) need(h float64) {
	if d.y-h < margin+18 { // keep clear of the page number
		d.newPage()
	}
}

func pdfString(b []byte) string {
	var s strings.Builder
	s.WriteByte('(')
	for _, c := range b {
		if c == '(' || c == ')' || c == '\\' {
			s.WriteByte('\\')
		}
		s.WriteByte(c)
	}
	s.WriteByte(')')
	return s.String()
}

// text draws one line at x on the current baseline.
func (d *pdfDoc) text(f pdfFont, size float64, c rgb, x float64, s string) {
	fmt.Fprintf(d.cur, "BT /%s %.1f Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET\n",
		fontNames[f], size, c[0], c[1], c[2], x, d.y, pdfString(encode(s)))
}

// wrap splits s into lines that fit w. Words longer than a line (paths,
// key fingerprints) are broken where they must be.
func wrap(f pdfFont, size, w float64, s string) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		try := word
		if line != "" {
			try = line + " " + word
		}
		if width(f, size, try) <= w {
			line = try
			continue
		}
		if line != "" {
			lines = append(lines, line)
		}
		for width(f, size, word) > w {
			rs := []rune(word)
			n := len(rs)
			for n > 1 && width(f, size, string(rs[:n])) > w {
				n--
			}
			lines = append(lines, string(rs[:n]))
			word = string(rs[n:])
		}
		line = word
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
}

// para writes wrapped text at indent x and moves down.
func (d *pdfDoc) para(f pdfFont, size float64, c rgb, x float64, s string) {
	lh := size * 1.35
	for _, l := range wrap(f, size, textW-(x-margin), s) {
		d.need(lh)
		d.y -= lh
		d.text(f, size, c, x, l)
	}
}

func (d *pdfDoc) gap(h float64) { d.y -= h }

// rule draws a hairline across the page.
func (d *pdfDoc) rule() {
	fmt.Fprintf(d.cur, "0.84 0.86 0.89 RG 0.5 w %.2f %.2f m %.2f %.2f l S\n", margin, d.y, pageW-margin, d.y)
}

// PDF writes the report as a PDF document.
func PDF(w io.Writer, rep *Report) error {
	d := &pdfDoc{}
	d.newPage()

	d.y -= 20
	d.text(fBold, 20, inkColor, margin, "Post-quantum audit report")
	d.gap(4)
	d.para(fRegular, 9.5, mutedColor, margin, fmt.Sprintf("Generated %s by %s %s on %s. Severities follow NSA's push to CNSA 2.0, with CNSA 1.0 as the interim floor.",
		rep.Generated.Format("2006-01-02 15:04 UTC"), rep.Tool, rep.Version, rep.Host))
	d.gap(14)

	// Summary table.
	cols := []float64{margin, margin + 250, margin + 315, margin + 395, margin + 470}
	head := []string{"Target", "Must fix", "Should review", "Plan for later", "Passed"}
	d.need(18)
	d.y -= 12
	for i, h := range head {
		d.text(fBold, 9, mutedColor, cols[i], h)
	}
	d.gap(5)
	d.rule()
	for _, run := range rep.Runs {
		s := run.Summary
		d.need(16)
		d.y -= 14
		name := []rune(run.TargetLabel())
		for width(fRegular, 10, string(name)) > 240 && len(name) > 4 {
			name = append(name[:len(name)-4], '…')
		}
		d.text(fRegular, 10, inkColor, cols[0], string(name))
		for i, n := range []int{s.Fix, s.Review, s.Plan, s.Pass} {
			c := inkColor
			if n > 0 && i < 3 {
				c = sevColor[[]audit.Severity{audit.Fix, audit.Review, audit.Plan}[i]]
			}
			d.text(fBold, 10, c, cols[i+1], fmt.Sprint(n))
		}
	}
	d.gap(6)
	d.rule()

	for _, run := range rep.Runs {
		d.gap(22)
		d.need(40)
		d.y -= 16
		d.text(fBold, 15, inkColor, margin, run.TargetLabel())
		d.gap(4)
		if !run.Complete {
			d.para(fBold, 9.5, sevColor[audit.Review], margin, "This audit was stopped before it finished.")
		}
		if len(run.Findings) == 0 {
			d.para(fRegular, 10, mutedColor, margin, "No findings.")
		}
		for _, sev := range []audit.Severity{audit.Fix, audit.Review, audit.Plan} {
			first := true
			for _, f := range run.Findings {
				if f.Severity != sev {
					continue
				}
				if first {
					d.gap(10)
					d.need(30)
					d.y -= 14
					d.text(fBold, 12.5, sevColor[sev], margin, sevLabel[sev])
					first = false
				}
				d.finding(f)
			}
		}
		if len(run.Passes) > 0 {
			d.gap(10)
			d.need(30)
			d.y -= 14
			d.text(fBold, 12.5, sevColor[audit.Pass], margin, fmt.Sprintf("Passed (%d)", len(run.Passes)))
			d.gap(2)
			for _, p := range run.Passes {
				d.para(fRegular, 9, inkColor, margin+10, p.Text)
			}
		}
		var notes []string
		for _, ch := range run.Checks {
			for _, n := range ch.Notes {
				notes = append(notes, ch.Title+": "+n)
			}
		}
		if len(notes) > 0 {
			d.gap(10)
			d.need(30)
			d.y -= 14
			d.text(fBold, 12.5, inkColor, margin, "Notes")
			d.gap(2)
			for _, n := range notes {
				d.para(fRegular, 9, mutedColor, margin+10, n)
			}
		}
	}
	d.pages = append(d.pages, d.cur.Bytes())
	return d.write(w)
}

// finding writes one finding: title, why, who, places and the fix.
func (d *pdfDoc) finding(f *Finding) {
	d.gap(8)
	d.need(48) // don't strand a title at the bottom of a page
	d.para(fBold, 10.5, inkColor, margin, f.Title)
	if f.Why != "" {
		d.para(fRegular, 9.5, inkColor, margin, f.Why)
	}
	if l := whoLabel[f.Who]; l != "" {
		d.para(fRegular, 9, mutedColor, margin, "Who can fix it: "+l)
	}
	d.gap(3)
	d.need(26) // keep the label with its first line
	d.para(fBold, 8.5, mutedColor, margin, "Where")
	for _, wh := range f.Where {
		d.para(fMono, 8, inkColor, margin+10, wh)
	}
	d.gap(3)
	d.need(26) // keep the label with its first line
	d.para(fBold, 8.5, mutedColor, margin, "How to fix")
	for _, p := range fixParts(f.Fix) {
		if p.code {
			for _, l := range strings.Split(p.text, "\n") {
				d.para(fMono, 8, inkColor, margin+10, l)
			}
		} else {
			d.para(fRegular, 9.5, inkColor, margin, p.text)
		}
	}
}

// write serializes the pages, adding "Page n of N" to each.
func (d *pdfDoc) write(w io.Writer) error {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	n := len(d.pages)
	// Objects: 1 catalog, 2 page tree, 3-5 fonts, then a page and its
	// content stream for each page.
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	kids := make([]string, n)
	for i := range d.pages {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	for _, base := range []string{"Helvetica", "Helvetica-Bold", "Courier"} {
		obj(fmt.Sprintf("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>", base))
	}
	for i, content := range d.pages {
		var c bytes.Buffer
		c.Write(content)
		label := fmt.Sprintf("Page %d of %d", i+1, n)
		fmt.Fprintf(&c, "BT /F1 8 Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET\n",
			mutedColor[0], mutedColor[1], mutedColor[2], pageW-margin-width(fRegular, 8, label), margin-20, pdfString(encode(label)))
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>",
			pageW, pageH, 7+2*i))
		obj(fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", c.Len(), c.String()))
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	_, err := w.Write(out.Bytes())
	return err
}
