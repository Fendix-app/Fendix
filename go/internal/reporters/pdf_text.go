package reporters

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/go-pdf/fpdf"
)

// Text handling for the PDF report.
//
// The report uses the fonts every PDF viewer has built in, which hold
// the Western European characters of Windows-1252 and nothing else,
// one byte per character. fpdf writes whatever bytes it is given, so
// text has to be converted before it is measured or drawn: the three
// bytes of a UTF-8 dash are otherwise shown as three characters.
// fpdf's single-line cell also draws text of any length, so text has
// to be wrapped or cut to the width of its cell first.
//
// pdfDoc does both, and is the only place the report draws text.

// Page geometry in millimetres: A4 portrait.
const (
	pdfPageHeight   = 297.0
	pdfMarginSide   = 15.0
	pdfMarginTop    = 20.0
	pdfMarginBottom = 20.0
	pdfContentWidth = 210.0 - 2*pdfMarginSide
	pdfFontFamily   = "Helvetica"
)

// winAnsi is text converted to Windows-1252, ready for fpdf. The type
// keeps converted and unconverted text apart: converting twice would
// turn every character above ASCII into a question mark.
type winAnsi string

// pdfWinAnsiHigh is the 0x80..0x9F block of Windows-1252. Everything
// else in the code page has the code point of its Unicode character.
var pdfWinAnsiHigh = map[rune]byte{
	'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87,
	'ˆ': 0x88, '‰': 0x89, 'Š': 0x8A, '‹': 0x8B, 'Œ': 0x8C, 'Ž': 0x8E,
	'‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97,
	'˜': 0x98, '™': 0x99, 'š': 0x9A, '›': 0x9B, 'œ': 0x9C, 'ž': 0x9E, 'Ÿ': 0x9F,
}

// pdfStandIn spells punctuation and symbols the code page lacks with
// characters it has. Only signs whose meaning survives are listed. A
// letter the fonts cannot show becomes "?", never a letter that looks
// like it: a report must not show a file name it did not find.
var pdfStandIn = map[rune]string{
	'\u2010': "-", '\u2011': "-", '\u2012': "-", '\u2015': "-", '\u2043': "-", '\u2212': "-",
	'\u2190': "<-", '\u2192': "->", '\u2194': "<->", '\u21D0': "<=", '\u21D2': "=>", '\u21D4': "<=>",
	'\u2264': "<=", '\u2265': ">=", '\u2260': "!=", '\u2248': "~=",
	'\u2032': "'", '\u2033': "\"", '\u201B': "'", '\u201F': "\"",
	'\u2044': "/", '\u2215': "/", '\u2217': "*", '\u22EF': "...",
	'\u2219': "\xB7", '\u22C5': "\xB7", '\u2027': "\xB7",
}

// pdfComposed maps a base letter and the combining mark after it to the
// single character Windows-1252 has for the pair. File names from some
// systems arrive decomposed ("e" followed by a combining acute accent).
var pdfComposed = func() map[[2]rune]byte {
	marks := map[rune]string{
		'\u0300': "AÀEÈIÌOÒUÙaàeèiìoòuù",
		'\u0301': "AÁEÉIÍOÓUÚYÝaáeéiíoóuúyý",
		'\u0302': "AÂEÊIÎOÔUÛaâeêiîoôuû",
		'\u0303': "AÃNÑOÕaãnñoõ",
		'\u0308': "AÄEËIÏOÖUÜaäeëiïoöuüyÿ",
		'\u030A': "AÅaå",
		'\u0327': "CÇcç",
	}
	out := make(map[[2]rune]byte)
	for mark, pairs := range marks {
		rs := []rune(pairs)
		for i := 0; i+1 < len(rs); i += 2 {
			out[[2]rune{rs[i], mark}] = byte(rs[i+1])
		}
	}
	// The three pairs whose result is in the 0x80..0x9F block.
	out[[2]rune{'S', '\u030C'}] = 0x8A
	out[[2]rune{'s', '\u030C'}] = 0x9A
	out[[2]rune{'Z', '\u030C'}] = 0x8E
	out[[2]rune{'z', '\u030C'}] = 0x9E
	out[[2]rune{'Y', '\u0308'}] = 0x9F
	return out
}()

// pdfEncode converts text to Windows-1252 for the built-in fonts.
//
// A character the code page has is kept. Punctuation it lacks is
// spelled with characters it has (pdfStandIn). A line feed is kept as
// the line break it is; a tab and any other kind of space become a
// space, except the no-break space, which stays one: wrap does not
// break a line at it and draw shows it as a space. Control and other
// invisible characters are dropped. Anything else, such as Arabic or
// Chinese text or an emoji, becomes "?": one per character, so the
// reader sees that something stood there and about how much. lost is
// the number of characters that became "?".
func pdfEncode(s string) (out winAnsi, lost int) {
	var b strings.Builder
	b.Grow(len(s))
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if i+1 < len(rs) {
			if c, ok := pdfComposed[[2]rune{r, rs[i+1]}]; ok {
				b.WriteByte(c)
				i++
				continue
			}
		}
		switch {
		case r == '\n':
			b.WriteByte('\n')
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7F || r == 0xAD:
			// Control characters and the soft hyphen draw nothing.
		case r < 0x7F || (r >= 0xA0 && r <= 0xFF):
			b.WriteByte(byte(r))
		default:
			if c, ok := pdfWinAnsiHigh[r]; ok {
				b.WriteByte(c)
			} else if alt, ok := pdfStandIn[r]; ok {
				b.WriteString(alt)
			} else if unicode.IsSpace(r) {
				b.WriteByte(' ')
			} else if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) {
				// Invisible: nothing to draw.
			} else {
				b.WriteByte('?')
				lost++
			}
		}
	}
	return winAnsi(b.String()), lost
}

// pdfDoc is the report's fpdf document together with the widths of the
// current font, so that text can be measured as it is laid out.
type pdfDoc struct {
	*fpdf.Fpdf
	style  string
	sizePt float64
	// widths holds, per font style and size, the advance of each
	// Windows-1252 byte in millimetres.
	widths map[string]*[256]float64
	glyph  *[256]float64
	// lost is set once any text held a character the fonts cannot show,
	// so the report can say what its question marks mean.
	lost bool
}

func newPDFDoc() *pdfDoc {
	d := &pdfDoc{
		Fpdf:   fpdf.New("P", "mm", "A4", ""),
		widths: make(map[string]*[256]float64),
	}
	d.SetMargins(pdfMarginSide, pdfMarginTop, pdfMarginSide)
	d.SetAutoPageBreak(true, pdfMarginBottom)
	return d
}

// font selects the report's typeface in the given style ("", "B", "I")
// and size in points. It returns a function that selects the font that
// was current before, for the page header and footer, which draw in the
// middle of whatever the body was doing.
func (d *pdfDoc) font(style string, sizePt float64) (restore func()) {
	prevStyle, prevSize := d.style, d.sizePt
	d.setFont(style, sizePt)
	return func() {
		if prevSize > 0 {
			d.setFont(prevStyle, prevSize)
		}
	}
}

func (d *pdfDoc) setFont(style string, sizePt float64) {
	d.SetFont(pdfFontFamily, style, sizePt)
	d.style, d.sizePt = style, sizePt
	key := style + "/" + strconv.FormatFloat(sizePt, 'f', -1, 64)
	table, ok := d.widths[key]
	if !ok {
		table = new([256]float64)
		for c := 1; c < 256; c++ {
			table[c] = d.GetStringWidth(string([]byte{byte(c)}))
		}
		d.widths[key] = table
	}
	d.glyph = table
}

// encode converts text for the fonts and notes whether any of it was
// lost on the way.
func (d *pdfDoc) encode(text string) winAnsi {
	out, lost := pdfEncode(text)
	if lost > 0 {
		d.lost = true
	}
	return out
}

// width is the advance of s in the current font, in millimetres.
func (d *pdfDoc) width(s winAnsi) float64 {
	w := 0.0
	for i := 0; i < len(s); i++ {
		w += d.glyph[s[i]]
	}
	return w
}

// inner is the room for text in a cell of the given width: fpdf keeps a
// margin between a cell's edge and its text.
func (d *pdfDoc) inner(cellWidth float64) float64 {
	return cellWidth - 2*d.GetCellMargin()
}

// fit returns text as one line no wider than a cell of the given width.
// Text that is too long is cut and ends in "…".
func (d *pdfDoc) fit(text string, cellWidth float64) winAnsi {
	s := winAnsi(strings.ReplaceAll(string(d.encode(text)), "\n", " "))
	return d.cut(s, d.inner(cellWidth), false)
}

// cut shortens s to the given width, ending it in "…". With always set
// the ellipsis is added even when s fits, to mark that lines after it
// were left out.
func (d *pdfDoc) cut(s winAnsi, avail float64, always bool) winAnsi {
	const ellipsis = winAnsi("\x85")
	if !always && d.width(s) <= avail {
		return s
	}
	room := avail - d.width(ellipsis)
	w, end := 0.0, 0
	for end < len(s) && w+d.glyph[s[end]] <= room {
		w += d.glyph[s[end]]
		end++
	}
	return winAnsi(strings.TrimRight(string(s[:end]), " ")) + ellipsis
}

// wrap breaks text into lines no wider than a cell of the given width.
// A line feed in the text starts a new line.
func (d *pdfDoc) wrap(text string, cellWidth float64) []winAnsi {
	avail := d.inner(cellWidth)
	var lines []winAnsi
	for _, part := range strings.Split(string(d.encode(text)), "\n") {
		lines = append(lines, d.wrapLine(winAnsi(part), avail)...)
	}
	return lines
}

// wrapMax is wrap with a limit on the number of lines. Text that needs
// more ends in "…" on the last line it is given.
func (d *pdfDoc) wrapMax(text string, cellWidth float64, maxLines int) []winAnsi {
	lines := d.wrap(text, cellWidth)
	if len(lines) <= maxLines {
		return lines
	}
	lines = lines[:maxLines]
	lines[maxLines-1] = d.cut(lines[maxLines-1], d.inner(cellWidth), true)
	return lines
}

func (d *pdfDoc) wrapLine(s winAnsi, avail float64) []winAnsi {
	var lines []winAnsi
	for len(s) > 0 {
		end, next := d.lineBreak(s, avail)
		lines = append(lines, winAnsi(strings.TrimRight(string(s[:end]), " ")))
		s = winAnsi(strings.TrimLeft(string(s[next:]), " "))
	}
	if lines == nil {
		lines = []winAnsi{""}
	}
	return lines
}

// lineBreak finds where the first line of s ends: the line is s[:end]
// and the rest of the text starts at s[next].
//
// A line breaks at a space where it can. A word that is too long for
// any line (a path, a URL) is not moved to a line of its own first: it
// continues on the line it started on and breaks after a separator such
// as "/", so that "Endpoint: " stays with the path and each file name
// stays in one piece. A word with no separator breaks where the line is
// full. A line always takes at least one character, so the text is used
// up whatever the width.
func (d *pdfDoc) lineBreak(s winAnsi, avail float64) (end, next int) {
	w := 0.0
	space, soft := -1, -1 // the last space, and the last separator, on this line
	ink := false          // a line may begin with spaces that indent it
	for i := 0; i < len(s); i++ {
		c := s[i]
		w += d.glyph[c]
		if w > avail && i > 0 {
			switch {
			case c == ' ':
				return i, i + 1
			case space >= 0 && d.wordFits(s[space+1:], avail):
				return space, space + 1
			case soft > space:
				return soft + 1, soft + 1
			default:
				return i, i
			}
		}
		switch {
		case c == ' ':
			if ink {
				space = i
			}
		case strings.IndexByte(`/\?&,;`, c) >= 0:
			soft, ink = i, true
		default:
			ink = true
		}
	}
	return len(s), len(s)
}

// wordFits reports whether the word at the start of s fits on a line.
func (d *pdfDoc) wordFits(s winAnsi, avail float64) bool {
	w := 0.0
	for i := 0; i < len(s) && s[i] != ' '; i++ {
		w += d.glyph[s[i]]
		if w > avail {
			return false
		}
	}
	return true
}

// need makes room for h millimetres: when they do not fit above the
// bottom margin it starts a new page and reports that it did.
func (d *pdfDoc) need(h float64) bool {
	if d.GetY()+h <= pdfPageHeight-pdfMarginBottom {
		return false
	}
	d.AddPage()
	return true
}

// draw hands one line of converted text to fpdf. It is the only call of
// CellFormat in the report. A no-break space has done its work by now
// and is drawn as the space it looks like, so that text copied from the
// PDF holds ordinary spaces.
func (d *pdfDoc) draw(w, h float64, line winAnsi, border string, ln int, align string, fill bool) {
	d.CellFormat(w, h, strings.ReplaceAll(string(line), "\xA0", " "), border, ln, align, fill, 0, "")
}

// cell draws one cell with one line of text, cut to the cell's width.
// border, ln and align are fpdf's CellFormat arguments.
func (d *pdfDoc) cell(w, h float64, text, border string, ln int, align string, fill bool) {
	d.draw(w, h, d.fit(text, w), border, ln, align, fill)
}

// lines draws wrapped lines one below another, starting at (x, y).
// The caller has made room for them (need).
func (d *pdfDoc) lines(x, y, w, lineHeight float64, lines []winAnsi) {
	for i, line := range lines {
		d.SetXY(x, y+float64(i)*lineHeight)
		d.draw(w, lineHeight, line, "", 0, "L", false)
	}
}

// paragraph prints text across the printable width, wrapped, and leaves
// the cursor at the start of the line below it. It continues on a new
// page when the current one is full.
func (d *pdfDoc) paragraph(text string, lineHeight float64, align string) {
	for _, line := range d.wrap(text, pdfContentWidth) {
		d.need(lineHeight)
		d.SetX(pdfMarginSide)
		d.draw(pdfContentWidth, lineHeight, line, "", 1, align, false)
	}
}

// heading prints a section heading at the left margin, underlined, and
// leaves gap millimetres under it.
func (d *pdfDoc) heading(text string, gap float64) {
	d.font("B", 18)
	d.SetX(pdfMarginSide)
	d.cell(pdfContentWidth, 10, text, "B", 1, "L", false)
	d.Ln(gap)
}
