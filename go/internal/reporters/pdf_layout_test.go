package reporters

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-pdf/fpdf"

	"github.com/Fendix-app/Fendix/go/internal/models"
)

// The tests in this file read the PDF back: they inflate each page's content
// stream and collect every piece of text with the position, font and size the
// file gives it. That is what a reader's viewer draws, so a heading that
// starts at the right edge, a cell that prints over its neighbour, or a dash
// stored as three bytes of UTF-8 is visible here without rendering pixels.

// A4 portrait and the margins RenderPDF sets, in millimetres.
const (
	pdfTestPageWidth  = 210.0
	pdfTestPageHeight = 297.0
	pdfTestLeft       = 15.0
	pdfTestRight      = pdfTestPageWidth - 15.0
	pdfTestTop        = 20.0
	pdfTestPtPerMM    = 72.0 / 25.4
	// Positions are written with two decimals of a point.
	pdfTestEps = 0.1
)

// pdfRun is one piece of text as the file places it.
type pdfRun struct {
	page int     // 1-based
	x    float64 // left end, mm from the left page edge
	y    float64 // baseline, mm from the top page edge
	w    float64 // advance width, mm
	font string  // BaseFont name, e.g. "Helvetica-Bold"
	size float64 // points
	text string  // decoded from the font's Windows-1252 encoding
}

func (r pdfRun) String() string {
	return fmt.Sprintf("page %d x=%.1f..%.1f y=%.1f %s %.0fpt %q", r.page, r.x, r.x+r.w, r.y, r.font, r.size, r.text)
}

var (
	pdfTestFontObjRe = regexp.MustCompile(`(\d+) 0 obj\n<</Type /Font\n/BaseFont /(\S+)`)
	pdfTestFontRefRe = regexp.MustCompile(`/F([0-9A-Za-z]+) (\d+) 0 R`)
	pdfTestStreamRe  = regexp.MustCompile(`<</Filter /FlateDecode /Length (\d+)>>\nstream\n`)
	pdfTestTextOpRe  = regexp.MustCompile(`(?s)BT /F([0-9A-Za-z]+) ([0-9.]+) Tf ET|BT (-?[0-9.]+) (-?[0-9.]+) Td \(((?:\\.|[^\\)])*)\)Tj ET`)
)

// pdfTestWinAnsiHigh is the 0x80..0x9F block of Windows-1252, the only part
// that differs from Latin-1. Kept apart from the renderer's own table so the
// two cannot agree by sharing a mistake.
var pdfTestWinAnsiHigh = map[byte]rune{
	0x80: '€', 0x82: '‚', 0x83: 'ƒ', 0x84: '„', 0x85: '…', 0x86: '†', 0x87: '‡',
	0x88: 'ˆ', 0x89: '‰', 0x8A: 'Š', 0x8B: '‹', 0x8C: 'Œ', 0x8E: 'Ž',
	0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—',
	0x98: '˜', 0x99: '™', 0x9A: 'š', 0x9B: '›', 0x9C: 'œ', 0x9E: 'ž', 0x9F: 'Ÿ',
}

func pdfTestDecode(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c < 0x80:
			b.WriteByte(c)
		case c >= 0xA0:
			b.WriteRune(rune(c))
		default:
			if r, ok := pdfTestWinAnsiHigh[c]; ok {
				b.WriteRune(r)
			} else {
				b.WriteRune('\uFFFD')
			}
		}
	}
	return b.String()
}

// pdfTestRuns returns every text run of a PDF made by RenderPDF, in the order
// the file draws them.
func pdfTestRuns(t *testing.T, doc []byte) []pdfRun {
	t.Helper()

	fontOfObj := map[string]string{}
	for _, m := range pdfTestFontObjRe.FindAllSubmatch(doc, -1) {
		fontOfObj[string(m[1])] = string(m[2])
	}
	fontOfID := map[string]string{}
	for _, m := range pdfTestFontRefRe.FindAllSubmatch(doc, -1) {
		if name, ok := fontOfObj[string(m[2])]; ok {
			fontOfID[string(m[1])] = name
		}
	}
	if len(fontOfID) == 0 {
		t.Fatalf("no fonts found in the PDF; the reader in this test no longer matches the file layout")
	}

	measurers := map[string]*fpdf.Fpdf{}
	width := func(font string, size float64, raw string) float64 {
		key := font + "/" + strconv.FormatFloat(size, 'f', 2, 64)
		m, ok := measurers[key]
		if !ok {
			family, style := font, ""
			if i := strings.IndexByte(font, '-'); i >= 0 {
				family = font[:i]
				switch font[i+1:] {
				case "Bold":
					style = "B"
				case "Oblique", "Italic":
					style = "I"
				case "BoldOblique", "BoldItalic":
					style = "BI"
				default:
					t.Fatalf("unknown font variant %q", font)
				}
			}
			m = fpdf.New("P", "mm", "A4", "")
			m.SetFont(family, style, size)
			if err := m.Error(); err != nil {
				t.Fatalf("measuring font %q: %v", font, err)
			}
			measurers[key] = m
		}
		return m.GetStringWidth(raw)
	}

	var runs []pdfRun
	page := 0
	for _, loc := range pdfTestStreamRe.FindAllSubmatchIndex(doc, -1) {
		n, err := strconv.Atoi(string(doc[loc[2]:loc[3]]))
		if err != nil || loc[1]+n > len(doc) {
			t.Fatalf("bad stream length in the PDF")
		}
		zr, err := zlib.NewReader(bytes.NewReader(doc[loc[1] : loc[1]+n]))
		if err != nil {
			t.Fatalf("opening a page stream: %v", err)
		}
		content, err := io.ReadAll(zr)
		if err != nil {
			t.Fatalf("inflating a page stream: %v", err)
		}
		page++
		font, size := "", 0.0
		for _, m := range pdfTestTextOpRe.FindAllSubmatch(content, -1) {
			if len(m[1]) > 0 {
				name, ok := fontOfID[string(m[1])]
				if !ok {
					t.Fatalf("page %d selects font /F%s, which the PDF does not define", page, m[1])
				}
				font = name
				size, _ = strconv.ParseFloat(string(m[2]), 64)
				continue
			}
			x, _ := strconv.ParseFloat(string(m[3]), 64)
			y, _ := strconv.ParseFloat(string(m[4]), 64)
			raw := string(m[5])
			raw = strings.NewReplacer(`\\`, `\`, `\(`, `(`, `\)`, `)`).Replace(raw)
			if font == "" {
				t.Fatalf("page %d draws text before selecting a font", page)
			}
			runs = append(runs, pdfRun{
				page: page,
				x:    x / pdfTestPtPerMM,
				y:    pdfTestPageHeight - y/pdfTestPtPerMM,
				w:    width(font, size, raw),
				font: font,
				size: size,
				text: pdfTestDecode(raw),
			})
		}
	}
	if len(runs) == 0 {
		t.Fatalf("no text found in the PDF; the reader in this test no longer matches the file layout")
	}
	return runs
}

// pdfTestText joins the runs with nothing between them, in drawing order, so
// a value that the renderer wrapped over several lines is still found whole.
func pdfTestText(runs []pdfRun) string {
	var b strings.Builder
	for _, r := range runs {
		b.WriteString(r.text)
	}
	return b.String()
}

func pdfTestRender(t *testing.T, findings []models.Finding, meta ScanMetadata) []pdfRun {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderPDF(&buf, findings, meta, PDFOptions{}); err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	return pdfTestRuns(t, buf.Bytes())
}

// pdfTestLongPath is a 120-character source path. The end-to-end run that
// found these defects had 187 of 288 locations longer than the 40 characters
// the table printed.
const pdfTestLongPath = "services/shopfront/checkout-gateway/src/main/java/com/example/shop/checkout/web/internal/" +
	"WeakPasswordHashController.java"

func pdfTestMeta() ScanMetadata {
	status := []ScannerStatus{
		{Name: "secrets", State: ScannerOK},
		{Name: "python-engine/injection", State: ScannerFailed, Reason: ReasonExecutionError,
			Detail: "lost evaluation: 15 in-scope files not fully analysed: " +
				"services/storefront/app/views/a.py, services/storefront/app/views/b.py, services/storefront/app/views/c.py, " +
				"services/storefront/app/views/d.py, services/storefront/app/views/e.py and 10 more"},
	}
	cov := BuildCoverage(status, nil, false)
	return ScanMetadata{
		Target:          "/srv/checkouts/customer-a/monorepo/services/storefront/checkout-gateway/a-directory-with-a-long-name/and-another-one/and-a-third-one-to-be-sure",
		Version:         "v3.8.3",
		Mode:            "whitebox",
		Duration:        "126s",
		StartedAt:       time.Date(2026, 12, 29, 0, 40, 38, 0, time.UTC),
		ScannerStatus:   status,
		Coverage:        &cov,
		ReleaseDecision: "block",
		CoverageState:   "incomplete",
	}
}

// pdfTestFindings is a report shaped like a large real one: enough findings
// to fill several pages of the table, titles at the 120 characters the engine
// cuts them to, long locations at every severity, and long fix texts.
func pdfTestFindings(t *testing.T) []models.Finding {
	t.Helper()
	if len(pdfTestLongPath) != 120 {
		t.Fatalf("pdfTestLongPath is %d characters, want 120", len(pdfTestLongPath))
	}
	severities := []models.Severity{
		models.SeverityCritical, models.SeverityHigh, models.SeverityMedium, models.SeverityLow, models.SeverityInfo,
	}
	confidences := []models.Confidence{models.ConfidenceHigh, models.ConfidenceMedium, models.ConfidenceLow}
	var out []models.Finding
	for i := 0; i < 60; i++ {
		title := fmt.Sprintf("Finding %02d: random module used inside a function whose name suggests a security-sensitive value ('_generate_api_key')", i+1)
		for len(title) < 120 {
			title += "."
		}
		out = append(out, models.Finding{
			ID:         fmt.Sprintf("SEC-%03d", i+1),
			Title:      title[:120],
			Severity:   severities[i%len(severities)],
			Endpoint:   fmt.Sprintf("%s:%d", pdfTestLongPath, 1200+i),
			Confidence: confidences[i%len(confidences)],
			Fix: "Use a cryptographically secure source for anything that guards access. " +
				"The random module is not suitable for tokens, keys or one-time codes; use secrets.token_urlsafe(), " +
				"secrets.token_bytes() or secrets.choice() instead, and rotate any value that was already issued.",
		})
	}
	return out
}

// TestRenderPDF_SectionHeadingsStartAtLeftMargin: every section heading
// begins at the left margin, below the top margin. The page header draws the
// classification banner and used to leave the cursor at the right margin, so
// each heading started there and ran off the page.
func TestRenderPDF_SectionHeadingsStartAtLeftMargin(t *testing.T) {
	runs := pdfTestRender(t, pdfTestFindings(t), pdfTestMeta())
	for _, heading := range []string{"Executive Summary", "Findings", "Remediation Plan", "Appendix: Scan Metadata"} {
		found := false
		for _, r := range runs {
			if r.text != heading {
				continue
			}
			found = true
			// One millimetre of cell padding after the margin.
			if r.x < pdfTestLeft-pdfTestEps || r.x > pdfTestLeft+2 {
				t.Errorf("heading %q starts %.1f mm from the left edge, want it at the %.0f mm margin", heading, r.x, pdfTestLeft)
			}
			if r.y < pdfTestTop {
				t.Errorf("heading %q has its baseline %.1f mm from the top, above the %.0f mm margin", heading, r.y, pdfTestTop)
			}
			if r.x+r.w > pdfTestRight+pdfTestEps {
				t.Errorf("heading %q ends %.1f mm from the left edge, past the printable width (%.0f mm)", heading, r.x+r.w, pdfTestRight)
			}
		}
		if !found {
			t.Errorf("heading %q not found in the PDF", heading)
		}
	}
}

// TestRenderPDF_TextStaysInsidePrintableWidth: no heading, cell or paragraph
// starts before the left margin or ends after the right one, on any page.
func TestRenderPDF_TextStaysInsidePrintableWidth(t *testing.T) {
	runs := pdfTestRender(t, pdfTestFindings(t), pdfTestMeta())
	bad := 0
	for _, r := range runs {
		if r.x >= pdfTestLeft-pdfTestEps && r.x+r.w <= pdfTestRight+pdfTestEps {
			continue
		}
		bad++
		if bad <= 8 {
			t.Errorf("text outside the printable width (%.0f..%.0f mm): %s", pdfTestLeft, pdfTestRight, r)
		}
	}
	if bad > 8 {
		t.Errorf("... and %d more runs outside the printable width", bad-8)
	}
}

// TestRenderPDF_NoTextPrintsOverOtherText: no two pieces of text share ink.
// A title that is longer than its column used to continue over the location,
// and the location over the confidence.
func TestRenderPDF_NoTextPrintsOverOtherText(t *testing.T) {
	runs := pdfTestRender(t, pdfTestFindings(t), pdfTestMeta())
	byPage := map[int][]pdfRun{}
	for _, r := range runs {
		if strings.TrimSpace(r.text) == "" {
			continue
		}
		byPage[r.page] = append(byPage[r.page], r)
	}
	bad := 0
	for page, rs := range byPage {
		for i := 0; i < len(rs); i++ {
			for j := i + 1; j < len(rs); j++ {
				a, b := rs[i], rs[j]
				// Ink of a line: from the top of a capital to the bottom of a descender.
				aTop, aBottom := a.y-0.72*a.size/pdfTestPtPerMM, a.y+0.21*a.size/pdfTestPtPerMM
				bTop, bBottom := b.y-0.72*b.size/pdfTestPtPerMM, b.y+0.21*b.size/pdfTestPtPerMM
				overlapX := min(a.x+a.w, b.x+b.w) - max(a.x, b.x)
				overlapY := min(aBottom, bBottom) - max(aTop, bTop)
				if overlapX > pdfTestEps && overlapY > pdfTestEps {
					bad++
					if bad <= 6 {
						t.Errorf("page %d: two texts print over each other:\n  %s\n  %s", page, a, b)
					}
				}
			}
		}
	}
	if bad > 6 {
		t.Errorf("... and %d more overlapping pairs", bad-6)
	}
}

// TestRenderPDF_ContinuationPagesStartBelowTheBanner: when the findings table
// runs on to another page, its rows start below the top margin. They used to
// start at the banner's height, so the first row was printed over it.
func TestRenderPDF_ContinuationPagesStartBelowTheBanner(t *testing.T) {
	runs := pdfTestRender(t, pdfTestFindings(t), pdfTestMeta())
	pages := 0
	for _, r := range runs {
		pages = max(pages, r.page)
		if r.text == "INTERNAL" {
			continue
		}
		if top := r.y - 0.72*r.size/pdfTestPtPerMM; top < pdfTestTop-pdfTestEps {
			t.Errorf("text above the top margin (%.0f mm), in the banner's band: %s", pdfTestTop, r)
		}
	}
	if pages < 6 {
		t.Fatalf("the fixture made %d pages; it must be long enough for the table to continue on a new page", pages)
	}
}

// TestRenderPDF_LongLocationPrintedInFullAtEverySeverity: the file path and
// line of every finding can be read in the PDF. The table used to cut the
// location at 40 characters, and for a MEDIUM, LOW or INFO finding the
// location stands nowhere else in the document.
func TestRenderPDF_LongLocationPrintedInFullAtEverySeverity(t *testing.T) {
	findings := pdfTestFindings(t)
	text := pdfTestText(pdfTestRender(t, findings, pdfTestMeta()))
	seen := map[models.Severity]bool{}
	for _, f := range findings {
		seen[f.Severity] = true
		if !strings.Contains(text, f.Endpoint) {
			t.Errorf("%s (%s): location %q is not in the PDF in full", f.ID, f.Severity, f.Endpoint)
		}
	}
	for _, sev := range []models.Severity{models.SeverityMedium, models.SeverityLow, models.SeverityInfo} {
		if !seen[sev] {
			t.Fatalf("the fixture has no %s finding", sev)
		}
	}
}

// TestRenderPDF_FullTitleIsPrinted: a title is wrapped, not cut. The table
// used to cut it at 60 characters and the remediation heading ran off the
// page.
func TestRenderPDF_FullTitleIsPrinted(t *testing.T) {
	findings := pdfTestFindings(t)
	runs := pdfTestRender(t, findings, pdfTestMeta())
	// Wrapping drops the space it breaks at, so compare without spaces.
	text := strings.ReplaceAll(pdfTestText(runs), " ", "")
	for _, f := range findings[:10] {
		if !strings.Contains(text, strings.ReplaceAll(f.Title, " ", "")) {
			t.Errorf("%s: title %q is not in the PDF in full", f.ID, f.Title)
		}
	}
}

// TestRenderPDF_DashEllipsisAndMiddleDotSurvive: punctuation outside ASCII is
// stored in the font's own encoding. It used to be stored as UTF-8, which a
// viewer shows as "â€”", "â€¦" and "Â·".
func TestRenderPDF_DashEllipsisAndMiddleDotSurvive(t *testing.T) {
	findings := []models.Finding{
		{ID: "SEC-001", Title: "Unsafe os.system() call — command injection risk", Severity: models.SeverityCritical,
			Endpoint: "app/views/cmdi.py:8", Confidence: models.ConfidenceHigh,
			Fix: "Remove options={\"verify_signature\": False} … and pin the algorithm – for example “RS256” · never ‘none’."},
		{ID: "SEC-002", Title: "Café déjà vu: naïve façade", Severity: models.SeverityMedium,
			Endpoint: "app/views/café.py:3", Confidence: models.ConfidenceLow, Fix: "Costs €5 ±1 at 20°C."},
	}
	runs := pdfTestRender(t, findings, ScanMetadata{Target: "repo", Version: "v3.8.3", Mode: "whitebox"})
	text := pdfTestText(runs)
	for _, want := range []string{
		"Unsafe os.system() call — command injection risk",
		"… and pin the algorithm – for example “RS256” · never ‘none’.",
		"Café déjà vu: naïve façade",
		"app/views/café.py:3",
		"Costs €5 ±1 at 20°C.",
		"·  Fendix v3.8.3", // the page footer
		"·  Total findings: 2",
	} {
		if !strings.Contains(strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(want, " ", "")) {
			t.Errorf("the PDF text does not contain %q", want)
		}
	}
	for _, r := range runs {
		// What UTF-8 looks like when it is read as Windows-1252.
		for _, garbled := range []string{"â€", "Â·", "Ã©", "Â°", "\uFFFD"} {
			if strings.Contains(r.text, garbled) {
				t.Errorf("garbled text %q in: %s", garbled, r)
			}
		}
	}
}

// TestRenderPDF_TextTheFontCannotShowStaysReadable: the built-in fonts hold
// Western European letters only. Anything else becomes a plain stand-in, and
// the rest of the line is unharmed.
func TestRenderPDF_TextTheFontCannotShowStaysReadable(t *testing.T) {
	findings := []models.Finding{
		{ID: "SEC-001", Title: "SQL حقن in الاستعلام → query ≥ 2 results", Severity: models.SeverityHigh,
			Endpoint: "app/التقارير/报告.py:7", Confidence: models.ConfidenceHigh, Fix: "Use bound parameters ✓ e\u0301tat"},
	}
	runs := pdfTestRender(t, findings, ScanMetadata{Target: "repo", Version: "dev", Mode: "whitebox"})
	text := pdfTestText(runs)
	for _, want := range []string{
		"SQL ??? in ????????? -> query >= 2 results",
		"app/????????/??.py:7",
		"Use bound parameters ? état",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the PDF text does not contain %q", want)
		}
	}
	for _, r := range runs {
		for _, c := range r.text {
			if c == '\uFFFD' || (c > 0x7E && c < 0xA0) || c < 0x20 {
				t.Errorf("unprintable character %U in: %s", c, r)
			}
		}
	}

	// The reader is told what the question marks are, and only when there are any.
	const note = "Characters shown as ?"
	if !strings.Contains(text, note) {
		t.Errorf("the PDF replaced characters but does not say so (%q)", note)
	}
	plain := pdfTestText(pdfTestRender(t, pdfSampleFindings(), ScanMetadata{Target: "repo — café", Version: "dev", Mode: "whitebox"}))
	if strings.Contains(plain, note) {
		t.Errorf("a report whose text the fonts can show carries the note %q", note)
	}
}

// TestRenderPDF_GroupedFindingStatesItsLocationCount: a finding reported at
// several places says how many, in the table and in the remediation plan.
// The PDF used to show the first location and nothing else.
func TestRenderPDF_GroupedFindingStatesItsLocationCount(t *testing.T) {
	eps := make([]string, 0, 24)
	occ := make([]models.Occurrence, 0, 25)
	for i := 0; i < 24; i++ {
		ep := fmt.Sprintf("release-a/public/%03d/worker.py:%d", i, 100+i)
		eps = append(eps, ep)
		occ = append(occ, models.Occurrence{Endpoint: ep, Fingerprint: fmt.Sprintf("fp-%02d", i)})
	}
	// Two occurrences can share one place; a place is counted once.
	occ = append(occ, models.Occurrence{Endpoint: eps[0], Fingerprint: "fp-second-on-the-same-line"})
	findings := []models.Finding{
		{ID: "SEC-001", Title: "Hardcoded secret found in assignment", Severity: models.SeverityCritical,
			Endpoint: eps[0], AffectedEndpoints: eps, Occurrences: occ, Confidence: models.ConfidenceHigh, Fix: "Rotate it."},
		{ID: "SEC-002", Title: "Two places", Severity: models.SeverityMedium,
			Endpoint: "a.py:1", AffectedEndpoints: []string{"a.py:1", "b.py:2"}, Confidence: models.ConfidenceLow},
		{ID: "SEC-003", Title: "Occurrences only, as an older grouping wrote it", Severity: models.SeverityLow,
			Endpoint: "c.py:1", Occurrences: []models.Occurrence{{Endpoint: "c.py:1", Fingerprint: "x"}, {Endpoint: "d.py:9", Fingerprint: "y"}, {Endpoint: "e.py:4", Fingerprint: "z"}},
			Confidence: models.ConfidenceLow},
		{ID: "SEC-004", Title: "One place", Severity: models.SeverityHigh,
			Endpoint: "single.py:5", AffectedEndpoints: []string{"single.py:5"}, Confidence: models.ConfidenceLow, Fix: "Fix it."},
	}
	runs := pdfTestRender(t, findings, ScanMetadata{Target: "repo", Version: "dev", Mode: "whitebox"})
	// Compared without spaces, so the test does not depend on where a line
	// was wrapped or on the count being drawn as a run of its own.
	text := strings.ReplaceAll(pdfTestText(runs), " ", "")

	// SEC-001 is CRITICAL: once in the table, once in the remediation plan.
	if got := strings.Count(text, eps[0]+"(+23morelocations)"); got != 2 {
		t.Errorf("%q followed by \"(+23 more locations)\" appears %d times, want 2 (table and remediation plan)", eps[0], got)
	}
	if !strings.Contains(text, "a.py:1(+1morelocation)") {
		t.Errorf("a finding at two places does not say \"(+1 more location)\"")
	}
	if !strings.Contains(text, "c.py:1(+2morelocations)") {
		t.Errorf("a finding whose places are only listed as occurrences does not say \"(+2 more locations)\"")
	}
	if strings.Contains(text, "single.py:5(+") {
		t.Errorf("a finding at one place claims further locations")
	}
	// Four counts in all: SEC-001 twice, SEC-002 and SEC-003.
	if got := len(regexp.MustCompile(`\(\+\d+morelocations?\)`).FindAllString(text, -1)); got != 4 {
		t.Errorf("%d location counts in the PDF, want 4", got)
	}
}

// TestRenderPDF_EachFindingIDIsItsOwnCell: the id is one run of text, once
// per finding, so a reader (and a script) can find a finding by its id.
func TestRenderPDF_EachFindingIDIsItsOwnCell(t *testing.T) {
	findings := pdfTestFindings(t)
	runs := pdfTestRender(t, findings, pdfTestMeta())
	count := map[string]int{}
	for _, r := range runs {
		if strings.HasPrefix(r.text, "SEC-") {
			count[r.text]++
		}
	}
	for _, f := range findings {
		if count[f.ID] != 1 {
			t.Errorf("id %s is drawn %d times as a cell of its own, want 1", f.ID, count[f.ID])
		}
	}
}

// TestPDFEncode pins what each kind of character becomes before it reaches
// the built-in fonts.
func TestPDFEncode(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		lost           int
	}{
		{"ASCII is kept", "GET /api/v1/users/{id}?a=b&c=(d) \\ ~ a?b", "GET /api/v1/users/{id}?a=b&c=(d) \\ ~ a?b", 0},
		{"dashes, ellipsis, quotes and the middle dot have a code", "a — b – c … “d” ‘e’ · f", "a \x97 b \x96 c \x85 \x93d\x94 \x91e\x92 \xB7 f", 0},
		{"Western European letters have a code", "café Ünïcödé ß ø Š € ™", "caf\xE9 \xDCn\xEFc\xF6d\xE9 \xDF \xF8 \x8A \x80 \x99", 0},
		{"a decomposed letter is put together", "cafe\u0301 Z\u030Curich", "caf\xE9 \x8Eurich", 0},
		{"a mark with no composed form is flagged", "s\u0301", "s?", 1},
		{"punctuation without a code is spelled out", "a → b ≥ c ≠ d ‐ e", "a -> b >= c != d - e", 0},
		{"other scripts become one question mark per character", "حقن 报告 κ", "??? ?? ?", 6},
		{"an emoji with its variation selector is one question mark", "\U0001F512\uFE0F", "?", 1},
		{"a tab and unusual spaces become a space", "a\tb\u2003c\u3000d", "a b c d", 0},
		{"a no-break space stays one", "a\u00A0b", "a\xA0b", 0},
		{"a line feed is kept", "a\nb", "a\nb", 0},
		{"control and invisible characters are dropped", "a\x00\x07\r\x1b[0mb\u00ADc\u200Bd\uFEFF", "a[0mbcd", 0},
		{"bytes that are not UTF-8 are flagged", "a\xff\xfeb", "a??b", 2},
		{"empty", "", "", 0},
	} {
		got, lost := pdfEncode(c.in)
		if string(got) != c.want {
			t.Errorf("%s: pdfEncode(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
		if lost != c.lost {
			t.Errorf("%s: pdfEncode(%q) reports %d characters lost, want %d", c.name, c.in, lost, c.lost)
		}
	}
}

// TestPDFEncode_EveryCodeHasAGlyphWidth: a code the fonts give no width to
// would be drawn on top of its neighbour.
func TestPDFEncode_EveryCodeHasAGlyphWidth(t *testing.T) {
	d := newPDFDoc()
	for _, style := range []string{"", "B", "I"} {
		d.font(style, 10)
		for r := rune(0x20); r <= 0xFF; r++ {
			if r >= 0x7F && r < 0xA0 || r == 0xAD {
				continue
			}
			if enc, lost := pdfEncode(string(r)); len(enc) != 1 || lost != 0 || d.width(enc) <= 0 {
				t.Errorf("style %q: %U encodes to %q with width %.3f", style, r, enc, d.width(enc))
			}
		}
		for r := range pdfWinAnsiHigh {
			if enc, lost := pdfEncode(string(r)); len(enc) != 1 || lost != 0 || d.width(enc) <= 0 {
				t.Errorf("style %q: %U encodes to %q with width %.3f", style, r, enc, d.width(enc))
			}
		}
	}
}

// TestPDFWrap covers the line breaker: where it breaks, that no line is
// wider than its cell, and that no character is lost.
func TestPDFWrap(t *testing.T) {
	d := newPDFDoc()
	d.font("", 10)
	// Wide enough for the longest word in the fixtures, the file name.
	const cell = 80.0
	path := "services/shopfront/checkout-gateway/src/main/java/com/example/shop/checkout/web/internal/WeakPasswordHashController.java:1234"

	check := func(t *testing.T, text string, lines []winAnsi) {
		t.Helper()
		for _, l := range lines {
			if w := d.width(l); w > d.inner(cell)+1e-9 && len(l) > 1 {
				t.Errorf("line %q is %.2f mm wide, more than the %.2f mm of the cell", l, w, d.inner(cell))
			}
		}
		var joined strings.Builder
		for _, l := range lines {
			joined.WriteString(string(l))
		}
		strip := strings.NewReplacer(" ", "", "\n", "")
		encoded, _ := pdfEncode(text)
		if got, want := strip.Replace(joined.String()), strip.Replace(string(encoded)); got != want {
			t.Errorf("wrapping lost or changed text:\n got %q\nwant %q", got, want)
		}
	}

	t.Run("prose breaks at spaces", func(t *testing.T) {
		text := "Use a cryptographically secure source for anything that guards access."
		lines := d.wrap(text, cell)
		check(t, text, lines)
		if len(lines) < 2 {
			t.Fatalf("got %d lines, want the text wrapped: %q", len(lines), lines)
		}
		for _, l := range lines {
			if strings.HasPrefix(string(l), " ") || strings.HasSuffix(string(l), " ") {
				t.Errorf("line %q keeps the space it was broken at", l)
			}
		}
		for _, word := range strings.Fields(text) {
			if !strings.Contains(strings.Join(pdfTestStrings(lines), "\n"), word) {
				t.Errorf("word %q was split across lines: %q", word, lines)
			}
		}
	})

	t.Run("a path breaks after a separator and keeps its file name whole", func(t *testing.T) {
		lines := d.wrap(path, cell)
		check(t, path, lines)
		for i, l := range lines[:len(lines)-1] {
			if !strings.HasSuffix(string(l), "/") {
				t.Errorf("line %d, %q, does not end at a path separator", i+1, l)
			}
		}
		if last := string(lines[len(lines)-1]); !strings.HasSuffix(last, "WeakPasswordHashController.java:1234") {
			t.Errorf("the file name and line are not together on the last line: %q", lines)
		}
	})

	t.Run("a label stays on the line with the path it names", func(t *testing.T) {
		text := "Endpoint: " + path + " (+23\u00a0more\u00a0locations)"
		lines := d.wrap(text, cell)
		check(t, text, lines)
		if !strings.HasPrefix(string(lines[0]), "Endpoint: services/") {
			t.Errorf("first line is %q, want the label followed by the start of the path", lines[0])
		}
		if last := string(lines[len(lines)-1]); !strings.HasSuffix(last, "(+23\xA0more\xA0locations)") {
			t.Errorf("the count is split across lines: %q", lines)
		}
	})

	t.Run("a word with no separator breaks where the line is full", func(t *testing.T) {
		text := strings.Repeat("x", 300)
		lines := d.wrap(text, cell)
		check(t, text, lines)
		if len(lines) < 5 {
			t.Errorf("got %d lines for 300 characters in a %v mm cell", len(lines), cell)
		}
	})

	t.Run("a cell narrower than one character still ends", func(t *testing.T) {
		lines := d.wrap("abc def", 0.5)
		if got := strings.Join(pdfTestStrings(lines), "|"); got != "a|b|c|d|e|f" {
			t.Errorf("got %q, want one character per line", got)
		}
	})

	t.Run("a line feed starts a new line and indentation is kept", func(t *testing.T) {
		lines := d.wrap("  first\n\nthird", cell)
		if got := strings.Join(pdfTestStrings(lines), "|"); got != "  first||third" {
			t.Errorf("got %q", got)
		}
	})

	t.Run("more lines than allowed end in an ellipsis", func(t *testing.T) {
		lines := d.wrapMax(strings.Repeat("word ", 200), cell, 3)
		if len(lines) != 3 {
			t.Fatalf("got %d lines, want 3", len(lines))
		}
		if !strings.HasSuffix(string(lines[2]), "\x85") {
			t.Errorf("last line %q does not end in an ellipsis", lines[2])
		}
		if w := d.width(lines[2]); w > d.inner(cell) {
			t.Errorf("last line is %.2f mm wide, more than the cell", w)
		}
	})

	t.Run("one line that is too long is cut to the cell", func(t *testing.T) {
		got := d.fit("CONFIDENTIAL — "+strings.Repeat("do not forward ", 20), cell)
		if !strings.HasSuffix(string(got), "\x85") || d.width(got) > d.inner(cell) {
			t.Errorf("fit gave %q (%.2f mm) for a %.2f mm cell", got, d.width(got), d.inner(cell))
		}
		if short := d.fit("INTERNAL", cell); short != "INTERNAL" {
			t.Errorf("fit changed a line that fits: %q", short)
		}
	})
}

func pdfTestStrings(lines []winAnsi) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = string(l)
	}
	return out
}

// TestFindingLocations: a place is counted once, whichever field names it.
func TestFindingLocations(t *testing.T) {
	occ := func(eps ...string) []models.Occurrence {
		var out []models.Occurrence
		for i, ep := range eps {
			out = append(out, models.Occurrence{Endpoint: ep, Fingerprint: fmt.Sprintf("fp%d", i)})
		}
		return out
	}
	for _, c := range []struct {
		name       string
		f          models.Finding
		wantFirst  string
		wantOthers int
		wantText   string
	}{
		{"one place, nothing else recorded", models.Finding{Endpoint: "a.py:1"}, "a.py:1", 0, "a.py:1"},
		{"one place listed everywhere", models.Finding{Endpoint: "a.py:1", AffectedEndpoints: []string{"a.py:1"}, Occurrences: occ("a.py:1")}, "a.py:1", 0, "a.py:1"},
		{"two occurrences at one place", models.Finding{Endpoint: "a.py:1", Occurrences: occ("a.py:1", "a.py:1")}, "a.py:1", 0, "a.py:1"},
		{"affected endpoints", models.Finding{Endpoint: "a.py:1", AffectedEndpoints: []string{"a.py:1", "b.py:2"}}, "a.py:1", 1, "a.py:1 (+1\u00a0more\u00a0location)"},
		{"occurrences only", models.Finding{Endpoint: "a.py:1", Occurrences: occ("a.py:1", "b.py:2", "c.py:3")}, "a.py:1", 2, "a.py:1 (+2\u00a0more\u00a0locations)"},
		{"both, overlapping", models.Finding{Endpoint: "a.py:1", AffectedEndpoints: []string{"a.py:1", "b.py:2"}, Occurrences: occ("a.py:1", "b.py:2", "b.py:2", "c.py:3")}, "a.py:1", 2, "a.py:1 (+2\u00a0more\u00a0locations)"},
		{"no primary endpoint", models.Finding{AffectedEndpoints: []string{"b.py:2", "c.py:3"}}, "b.py:2", 1, "b.py:2 (+1\u00a0more\u00a0location)"},
		{"nothing at all", models.Finding{}, "", 0, ""},
	} {
		first, others := findingLocations(c.f)
		if first != c.wantFirst || others != c.wantOthers {
			t.Errorf("%s: findingLocations = (%q, %d), want (%q, %d)", c.name, first, others, c.wantFirst, c.wantOthers)
		}
		if got := pdfLocation(c.f); got != c.wantText {
			t.Errorf("%s: pdfLocation = %q, want %q", c.name, got, c.wantText)
		}
	}
}

// TestPDF_AllTextIsDrawnThroughOneCall: fpdf writes the bytes it is given
// and draws them however long they are. The report converts and measures
// text in pdfDoc.draw and nowhere else, so a new section cannot bring back
// garbled punctuation or text that leaves its cell.
func TestPDF_AllTextIsDrawnThroughOneCall(t *testing.T) {
	calls := regexp.MustCompile(`\.(CellFormat|Cellf?|MultiCell|Text|Write|Writef|WriteAligned|WriteLinkString|WriteLinkID|HTMLBasicNew)\(`)
	total := 0
	for _, name := range []string{"pdf.go", "pdf_text.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, m := range calls.FindAllString(line, -1) {
				total++
				if name != "pdf_text.go" || m != ".CellFormat(" {
					t.Errorf("%s:%d calls fpdf's %s directly; draw text with pdfDoc.cell, lines or paragraph", name, i+1, strings.Trim(m, ".("))
				}
			}
		}
	}
	if total != 1 {
		t.Errorf("%d direct text calls in the PDF renderer, want exactly one (in pdfDoc.draw)", total)
	}
}
