package report

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

// A small PDF 1.4 writer: Letter pages, the base fonts every reader has
// (Helvetica, Helvetica-Bold, Courier) so nothing is embedded, and the few
// shapes the report draws. Text is encoded as WinAnsi; characters outside
// it print as "?". Coordinates are points from the bottom-left corner.

const (
	pageW, pageH = 612.0, 792.0 // US Letter
	margin       = 54.0
	textW        = pageW - 2*margin
	footerSpace  = 30.0 // kept clear at the bottom for the footer
)

type pdfFont int

const (
	fRegular pdfFont = iota
	fBold
	fMono
)

var fontNames = [...]string{"F1", "F2", "F3"}

type rgb [3]float64

// hex turns "#RRGGBB" into a PDF color.
func hex(s string) rgb {
	var r, g, b int
	_, _ = fmt.Sscanf(s, "#%02x%02x%02x", &r, &g, &b)
	return rgb{float64(r) / 255, float64(g) / 255, float64(b) / 255}
}

// winAnsi maps characters beyond Latin-1 that reports use to cp1252 codes.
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

// breakWord cuts a word into pieces that each fit w, in one pass.
func breakWord(f pdfFont, size, w float64, word string) []string {
	var pieces []string
	start, used := 0, 0.0
	for i, r := range word {
		rw := width(f, size, string(r))
		if used+rw > w && i > start {
			pieces = append(pieces, word[start:i])
			start, used = i, 0
		}
		used += rw
	}
	return append(pieces, word[start:])
}

// wrap splits s into lines that fit w. Words longer than a line (paths,
// fingerprints) are broken where they must be.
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
		if width(f, size, word) > w {
			pieces := breakWord(f, size, w, word)
			lines = append(lines, pieces[:len(pieces)-1]...)
			word = pieces[len(pieces)-1]
		}
		line = word
	}
	if line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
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

type pdfDoc struct {
	pages  [][]byte
	cur    *bytes.Buffer
	y      float64 // the current position, moving down the page
	footer string  // left side of every page's footer
}

func (d *pdfDoc) newPage() {
	if d.cur != nil {
		d.pages = append(d.pages, d.cur.Bytes())
	}
	d.cur = &bytes.Buffer{}
	d.y = pageH - margin
}

// need starts a new page if h points won't fit above the footer.
func (d *pdfDoc) need(h float64) {
	if d.y-h < margin+footerSpace {
		d.newPage()
	}
}

func (d *pdfDoc) gap(h float64) { d.y -= h }

// text draws s with its baseline at (x, y).
func (d *pdfDoc) text(f pdfFont, size float64, c rgb, x, y float64, s string) {
	fmt.Fprintf(d.cur, "BT /%s %.2f Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET\n",
		fontNames[f], size, c[0], c[1], c[2], x, y, pdfString(encode(s)))
}

func (d *pdfDoc) fill(c rgb) { fmt.Fprintf(d.cur, "%.3f %.3f %.3f rg\n", c[0], c[1], c[2]) }

func (d *pdfDoc) stroke(c rgb, w float64) {
	fmt.Fprintf(d.cur, "%.3f %.3f %.3f RG %.2f w 1 J 1 j\n", c[0], c[1], c[2], w)
}

// rect fills a rectangle whose bottom-left corner is (x, y).
func (d *pdfDoc) rect(x, y, w, h float64, c rgb) {
	d.fill(c)
	fmt.Fprintf(d.cur, "%.2f %.2f %.2f %.2f re f\n", x, y, w, h)
}

// roundRect fills a rectangle with corners of radius r.
func (d *pdfDoc) roundRect(x, y, w, h, r float64, c rgb) {
	k := r * 0.5523 // bezier handle length for a quarter circle
	d.fill(c)
	fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c "+
		"%.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f l %.2f %.2f %.2f %.2f %.2f %.2f c f\n",
		x+r, y, x+w-r, y, x+w-r+k, y, x+w, y+r-k, x+w, y+r,
		x+w, y+h-r, x+w, y+h-r+k, x+w-r+k, y+h, x+w-r, y+h,
		x+r, y+h, x+r-k, y+h, x, y+h-r+k, x, y+h-r,
		x, y+r, x, y+r-k, x+r-k, y, x+r, y)
}

// circlePath adds a circle to the current path.
func (d *pdfDoc) circlePath(cx, cy, r float64) {
	k := r * 0.5523
	fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c "+
		"%.2f %.2f %.2f %.2f %.2f %.2f c %.2f %.2f %.2f %.2f %.2f %.2f c\n",
		cx+r, cy, cx+r, cy+k, cx+k, cy+r, cx, cy+r,
		cx-k, cy+r, cx-r, cy+k, cx-r, cy,
		cx-r, cy-k, cx-k, cy-r, cx, cy-r,
		cx+k, cy-r, cx+r, cy-k, cx+r, cy)
}

func (d *pdfDoc) circle(cx, cy, r float64, c rgb) {
	d.fill(c)
	d.circlePath(cx, cy, r)
	d.cur.WriteString("f\n")
}

// line strokes a straight line.
func (d *pdfDoc) line(x1, y1, x2, y2, w float64, c rgb) {
	d.stroke(c, w)
	fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l S\n", x1, y1, x2, y2)
}

// icon draws a severity icon of size s with its bottom-left at (x, y). The
// shapes match the app's: triangle, diamond, clock, check.
func (d *pdfDoc) icon(sev string, x, y, s float64, c rgb) {
	white := rgb{1, 1, 1}
	cx, cy := x+s/2, y+s/2
	switch sev {
	case "fix":
		d.fill(c)
		fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l %.2f %.2f l h f\n", cx, y+s, x+s, y+s*0.04, x, y+s*0.04)
		d.line(cx, y+s*0.66, cx, y+s*0.40, s*0.11, white)
		d.circle(cx, y+s*0.22, s*0.06, white)
	case "review":
		d.fill(c)
		fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l %.2f %.2f l %.2f %.2f l h f\n", cx, y+s, x+s, cy, cx, y, x, cy)
		d.circle(cx, cy, s*0.1, white)
	case "plan":
		d.circle(cx, cy, s/2, c)
		d.stroke(white, s*0.1)
		fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l %.2f %.2f l S\n", cx, cy+s*0.27, cx, cy, cx+s*0.17, cy-s*0.1)
	case "pass":
		d.circle(cx, cy, s/2, c)
		d.stroke(white, s*0.11)
		fmt.Fprintf(d.cur, "%.2f %.2f m %.2f %.2f l %.2f %.2f l S\n", x+s*0.29, cy, x+s*0.44, cy-s*0.15, x+s*0.71, cy+s*0.15)
	}
}

// mark draws the PQC Audit mark: a 3x3 lattice with the centre found.
func (d *pdfDoc) mark(x, y, s float64, dots, hot rgb) {
	step := s / 3
	for row := 0; row < 3; row++ {
		for col := 0; col < 3; col++ {
			cx, cy := x+step*(float64(col)+0.5), y+step*(float64(row)+0.5)
			if row == 1 && col == 1 {
				d.circle(cx, cy, step*0.4, hot)
			} else {
				d.circle(cx, cy, step*0.33, dots)
			}
		}
	}
}

// write serializes the pages, adding the footer to each.
func (d *pdfDoc) write(w io.Writer, footerColor rgb) error {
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
	footer := d.footer
	for room := textW - width(fRegular, 7.5, "Page 999 of 999") - 24; width(fRegular, 7.5, footer) > room; {
		rs := []rune(strings.TrimSuffix(footer, "…"))
		footer = string(rs[:len(rs)-1]) + "…"
	}
	for i, content := range d.pages {
		var c bytes.Buffer
		c.Write(content)
		page := fmt.Sprintf("Page %d of %d", i+1, n)
		fy := margin - 22
		fmt.Fprintf(&c, "BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET\n",
			footerColor[0], footerColor[1], footerColor[2], margin, fy, pdfString(encode(footer)))
		fmt.Fprintf(&c, "BT /F1 7.5 Tf %.3f %.3f %.3f rg %.2f %.2f Td %s Tj ET\n",
			footerColor[0], footerColor[1], footerColor[2], pageW-margin-width(fRegular, 7.5, page), fy, pdfString(encode(page)))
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
