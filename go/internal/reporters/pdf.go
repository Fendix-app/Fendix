// Sprint 11 — PDF executive report.
//
// Renders a paginated PDF executive report from a scan's Findings +
// ScanMetadata. The structure: cover page → executive summary →
// findings table (paginated) → remediation plan → metadata appendix.
//
// English-only for v0.13.0. Arabic PDF needs an embedded Noto Arabic
// font (Sprint 11.5); fpdf can't render Arabic glyphs with its
// built-in fonts.
//
// Implementation note: uses github.com/go-pdf/fpdf — pure-Go fork of
// the original jung-kurt/gofpdf that's been GC'd. MIT-licensed, no
// CGo. Bundled as a direct go.mod dep per PLAN.md's allowlist.
//
// Every piece of text reaches the page through pdfDoc (pdf_text.go):
// it is converted to the encoding of the built-in fonts and then
// either wrapped or cut to the width it is given. Nothing in this file
// hands a string to fpdf directly, because a string fpdf is given as
// it stands is neither converted nor kept inside its cell.
package reporters

import (
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters/i18n"
)

// PDFOptions configures RenderPDF. Today the only knob is the
// classification banner; future options (custom logo, custom font,
// page-size override) can land here without breaking callers.
type PDFOptions struct {
	// Classification is the banner text rendered on every page
	// (top-right, red). Defaults to "INTERNAL". Empty disables.
	Classification string
}

// RenderPDF writes a print-ready PDF report to the writer.
func RenderPDF(w io.Writer, findings []models.Finding, meta ScanMetadata, opts PDFOptions) error {
	classification := opts.Classification
	if classification == "" {
		classification = "INTERNAL"
	}

	// Strip bidi/zero-width/control characters from untrusted finding
	// fields before rendering, as every other report format does, so
	// the PDF can't be spoofed the way a Trojan-Source title would.
	// (The conversion for the built-in fonts in pdf_text.go draws no
	// invisible character either, but it is not what this guarantee
	// rests on.)
	findings = NeutralizeFindings(findings)
	// Same treatment for the coverage appendix rows / release-decision
	// row: ScannerStatus, Coverage, and the backend-passthrough
	// ReleaseDecision/CoverageState strings are exactly as
	// operator-controlled under `fendix report --input` as finding
	// fields are.
	meta = NeutralizeCoverageMetadata(meta)

	d := newPDFDoc()

	// Repeated classification banner. fpdf calls this on every AddPage.
	// Home mode puts the cursor back at the left and top margins when the
	// banner is drawn. Without it the cursor stays where the banner ended,
	// at the right margin and at the banner's height, so a section heading
	// started at the right edge and ran off the page, and a table that
	// continued on a new page printed its first row over the banner.
	d.SetHeaderFuncMode(func() {
		if classification == "" {
			return
		}
		defer d.font("B", 9)()
		d.SetTextColor(180, 0, 0)
		d.SetXY(pdfMarginSide, 8)
		d.cell(pdfContentWidth, 5, classification, "", 0, "R", false)
		d.SetTextColor(0, 0, 0)
	}, true)

	// Footer: page number + "Fendix vX.Y.Z".
	d.SetFooterFunc(func() {
		defer d.font("I", 8)()
		d.SetY(-15)
		d.SetTextColor(120, 120, 120)
		d.cell(pdfContentWidth, 10,
			fmt.Sprintf("Page %d  ·  Fendix %s", d.PageNo(), meta.Version),
			"", 0, "C", false)
		d.SetTextColor(0, 0, 0)
	})

	renderPDFCover(d, meta, findings)
	renderPDFSummary(d, findings)
	renderPDFFindingsTable(d, findings)
	renderPDFRemediation(d, findings)
	renderPDFAppendix(d, meta)

	if err := d.Output(w); err != nil {
		return fmt.Errorf("write PDF: %w", err)
	}
	return nil
}

func renderPDFCover(d *pdfDoc, meta ScanMetadata, findings []models.Finding) {
	d.AddPage()
	d.SetY(60)
	d.font("B", 28)
	d.paragraph("Fendix Security Report", 12, "C")

	d.Ln(8)
	d.font("", 14)
	target := meta.Target
	if target == "" {
		target = "(no target specified)"
	}
	d.paragraph(target, 8, "C")

	d.Ln(4)
	d.font("", 11)
	d.paragraph("Scan date: "+pdfFormatTime(meta.StartedAt), 6, "C")

	d.Ln(2)
	mode := meta.Mode
	if mode == "" {
		mode = "n/a"
	}
	d.paragraph("Mode: "+mode+"  ·  Total findings: "+intToString(len(findings)), 6, "C")
}

func renderPDFSummary(d *pdfDoc, findings []models.Finding) {
	d.AddPage()
	d.heading("Executive Summary", 4)

	counts := CountSeverities(findings)
	rows := [][2]string{
		{"CRITICAL", intToString(counts.Critical)},
		{"HIGH", intToString(counts.High)},
		{"MEDIUM", intToString(counts.Medium)},
		{"LOW", intToString(counts.Low)},
		{"INFO", intToString(counts.Info)},
	}
	d.font("B", 11)
	d.SetFillColor(240, 240, 240)
	d.cell(60, 7, "Severity", "1", 0, "L", true)
	d.cell(30, 7, "Count", "1", 1, "R", true)
	d.font("", 11)
	for _, r := range rows {
		setSeverityBackground(d, r[0])
		d.cell(60, 7, r[0], "1", 0, "L", true)
		d.SetFillColor(255, 255, 255)
		d.cell(30, 7, r[1], "1", 1, "R", false)
	}

	d.Ln(8)
	d.font("B", 14)
	d.cell(pdfContentWidth, 8, "Top findings", "B", 1, "L", false)
	d.Ln(2)

	top := topNBySeverity(findings, 3)
	if len(top) == 0 {
		d.font("I", 11)
		d.cell(pdfContentWidth, 7, "No findings to report.", "", 1, "L", false)
		return
	}
	for i, f := range top {
		title := truncatePDFLine(f.Title, 80)
		summary := truncatePDFLine(f.Fix, 120)
		d.font("B", 11)
		d.paragraph(fmt.Sprintf("%d. [%s] %s", i+1, f.Severity, title), 6, "L")
		if summary != "" {
			d.font("", 10)
			d.paragraph(summary, 5, "L")
		}
		d.Ln(2)
	}
}

// The findings table. Each finding takes a row of four cells and, under
// it, a line as wide as the table for its location.
//
// The location has a line of its own because it is the longest value in
// the report and the one a reader copies or searches for: a column
// beside the title would have to break almost every path, and in the
// middle of a file name.
var pdfFindingColumns = [...]struct {
	label string
	width float64
}{
	{"ID", 22},
	{"Severity", 22},
	{"Title", 116},
	{"Conf.", 20},
}

const (
	// Line pitch and padding of a table row at 9 pt: a row with one
	// line of text is 6 mm high.
	pdfRowLine = 4.5
	pdfRowPad  = 0.75
	// The same for the location line at 8 pt.
	pdfLocationLine = 4.0
	pdfLocationPad  = 0.6
	// A cell holds at most this many lines and ends in "…" beyond them,
	// so that a row always fits on one page. A title from the engine is
	// two lines; a path of this many lines is well over 1,000 characters.
	pdfMaxCellLines     = 8
	pdfMaxLocationLines = 12
)

// renderPDFFindingsTable lists every finding. A row is never split
// across two pages, and the column headings are repeated on each page
// the table continues on.
func renderPDFFindingsTable(d *pdfDoc, findings []models.Finding) {
	if len(findings) == 0 {
		return
	}
	d.AddPage()
	d.heading("Findings", 3)

	for _, f := range findings {
		if _, others := findingLocations(f); others > 0 {
			d.font("I", 9)
			d.paragraph("A finding that was reported at several places shows the first of them and how many "+
				"others there are. The HTML, JSON and SARIF reports list every one.", 4.5, "L")
			d.Ln(2)
			break
		}
	}

	renderPDFFindingsHeader(d)
	for _, f := range findings {
		renderPDFFindingRow(d, f)
	}
}

func renderPDFFindingsHeader(d *pdfDoc) {
	d.font("B", 9)
	d.SetFillColor(230, 230, 230)
	d.SetX(pdfMarginSide)
	for _, c := range pdfFindingColumns {
		d.cell(c.width, 7, c.label, "1", 0, "L", true)
	}
	d.Ln(-1)
	d.font("B", 8)
	d.cell(pdfContentWidth, 5.5, "Location", "1", 1, "L", true)
	d.SetFillColor(255, 255, 255)
}

func renderPDFFindingRow(d *pdfDoc, f models.Finding) {
	texts := [len(pdfFindingColumns)]string{f.ID, string(f.Severity), f.Title, string(f.Confidence)}

	d.font("", 9)
	var cells [len(pdfFindingColumns)][]winAnsi
	rowLines := 1
	for i, text := range texts {
		cells[i] = d.wrapMax(text, pdfFindingColumns[i].width, pdfMaxCellLines)
		rowLines = max(rowLines, len(cells[i]))
	}
	rowHeight := float64(rowLines)*pdfRowLine + 2*pdfRowPad

	var location []winAnsi
	locationHeight := 0.0
	if text := pdfLocation(f); text != "" {
		d.font("", 8)
		location = d.wrapMax(text, pdfContentWidth, pdfMaxLocationLines)
		locationHeight = float64(len(location))*pdfLocationLine + 2*pdfLocationPad
	}

	if d.need(rowHeight + locationHeight) {
		renderPDFFindingsHeader(d)
	}

	x, y := pdfMarginSide, d.GetY()
	d.font("", 9)
	for i, lines := range cells {
		width := pdfFindingColumns[i].width
		if i == 1 {
			setSeverityBackground(d, texts[i])
			d.Rect(x, y, width, rowHeight, "FD")
			d.SetFillColor(255, 255, 255)
		} else {
			d.Rect(x, y, width, rowHeight, "D")
		}
		d.lines(x, y+pdfRowPad, width, pdfRowLine, lines)
		x += width
	}
	if len(location) > 0 {
		d.font("", 8)
		d.SetFillColor(247, 247, 247)
		d.Rect(pdfMarginSide, y+rowHeight, pdfContentWidth, locationHeight, "FD")
		d.SetFillColor(255, 255, 255)
		d.lines(pdfMarginSide, y+rowHeight+pdfLocationPad, pdfContentWidth, pdfLocationLine, location)
	}
	d.SetXY(pdfMarginSide, y+rowHeight+locationHeight)
}

func renderPDFRemediation(d *pdfDoc, findings []models.Finding) {
	highSev := make([]models.Finding, 0)
	for _, f := range findings {
		if f.Severity == models.SeverityCritical || f.Severity == models.SeverityHigh {
			highSev = append(highSev, f)
		}
	}
	if len(highSev) == 0 {
		return
	}
	d.AddPage()
	d.heading("Remediation Plan", 4)
	d.font("I", 10)
	d.paragraph(
		"This section lists CRITICAL and HIGH findings only, in scan order. "+
			"MEDIUM/LOW findings appear in the Findings table above but are omitted "+
			"from the remediation plan to keep this section actionable.",
		5, "L")
	d.Ln(4)
	const titleLine, titlePad = 5.5, 0.75
	for i, f := range highSev {
		d.font("B", 11)
		title := d.wrapMax(fmt.Sprintf("%d. [%s] %s", i+1, f.Severity, f.Title), pdfContentWidth, pdfMaxCellLines)
		titleHeight := float64(len(title))*titleLine + 2*titlePad
		// Keep the title with the first line under it.
		d.need(titleHeight + 5)
		y := d.GetY()
		setSeverityBackground(d, string(f.Severity))
		d.Rect(pdfMarginSide, y, pdfContentWidth, titleHeight, "FD")
		d.SetFillColor(255, 255, 255)
		d.lines(pdfMarginSide, y+titlePad, pdfContentWidth, titleLine, title)
		d.SetXY(pdfMarginSide, y+titleHeight)

		d.font("", 10)
		if location := pdfLocation(f); location != "" {
			d.paragraph("Endpoint: "+location, 5, "L")
		}
		if f.Fix != "" {
			d.paragraph("Fix: "+f.Fix, 5, "L")
		}
		d.Ln(3)
	}
}

func renderPDFAppendix(d *pdfDoc, meta ScanMetadata) {
	d.AddPage()
	d.heading("Appendix: Scan Metadata", 4)
	rows := [][2]string{
		{"Target", strOrNA(meta.Target)},
		{"Mode", strOrNA(meta.Mode)},
		{"Scan started", pdfFormatTime(meta.StartedAt)},
		{"Duration", strOrNA(meta.Duration)},
		{"Endpoints scanned", intToString(meta.EndpointsCount)},
		{"Fendix version", strOrNA(meta.Version)},
	}
	if meta.ReleaseDecision != "" {
		rows = append(rows, [2]string{"Release decision", i18n.VerdictLabel(i18n.Get("en"), meta.ReleaseDecision, meta.CoverageState)})
	}
	if meta.Coverage != nil {
		cov := "complete"
		if !meta.Coverage.ConfiguredComplete {
			cov = "incomplete: " + strings.Join(meta.Coverage.Gaps, ", ")
		}
		rows = append(rows, [2]string{"Coverage", cov})
		if len(meta.Coverage.RequiredGaps) > 0 {
			rows = append(rows, [2]string{"Required, not delivered", strings.Join(meta.Coverage.RequiredGaps, ", ")})
		}
		for _, s := range meta.ScannerStatus {
			val := s.Class()
			if s.Reason != "" {
				val += " (" + string(s.Reason) + ")"
			}
			if s.Attempts > 1 {
				val += fmt.Sprintf(", %d attempts", s.Attempts)
			}
			if s.Detail != "" {
				val += " — " + s.Detail
			}
			rows = append(rows, [2]string{"  " + s.Name, val})
		}
	} else {
		rows = append(rows, [2]string{"Coverage", "not recorded by this engine version"})
	}
	// Everything above this line of the document has been laid out by
	// now, so this is where it is known whether any text was lost.
	if d.lost {
		rows = append(rows, [2]string{"Characters shown as ?",
			"This PDF can show Western European text only. A character outside it is printed as \"?\". " +
				"The HTML and JSON reports show every character."})
	}

	// A name in bold and its value beside it. Both wrap; a value can be a
	// list of files and is printed whole, over a page break if need be.
	const labelWidth, line, gap = 50.0, 5.0, 1.0
	for _, r := range rows {
		d.font("B", 10)
		label := d.wrap(r[0], labelWidth)
		d.font("", 10)
		value := d.wrap(r[1], pdfContentWidth-labelWidth)
		for i := 0; i < max(len(label), len(value)); i++ {
			d.need(line)
			y := d.GetY()
			if i < len(label) {
				d.font("B", 10)
				d.lines(pdfMarginSide, y, labelWidth, line, label[i:i+1])
			}
			if i < len(value) {
				d.font("", 10)
				d.lines(pdfMarginSide+labelWidth, y, pdfContentWidth-labelWidth, line, value[i:i+1])
			}
			d.SetXY(pdfMarginSide, y+line)
		}
		d.Ln(gap)
	}
}

// findingLocations returns the first place a finding was reported at and
// the number of other places. A place is counted once, however many
// occurrences share it, and whether it is named by Endpoint,
// AffectedEndpoints or Occurrences: a report made before occurrences
// existed has only the first two, and the count is the same number the
// HTML report shows as "(+N more)".
func findingLocations(f models.Finding) (first string, others int) {
	if len(f.AffectedEndpoints) == 0 && len(f.Occurrences) == 0 {
		return f.Endpoint, 0
	}
	seen := make(map[string]struct{}, len(f.AffectedEndpoints)+1)
	add := func(endpoint string) {
		if endpoint == "" {
			return
		}
		if _, ok := seen[endpoint]; ok {
			return
		}
		seen[endpoint] = struct{}{}
		if first == "" {
			first = endpoint
		}
	}
	add(f.Endpoint)
	for _, endpoint := range f.AffectedEndpoints {
		add(endpoint)
	}
	for _, o := range f.Occurrences {
		add(o.Endpoint)
	}
	if len(seen) == 0 {
		return "", 0
	}
	return first, len(seen) - 1
}

// pdfLocation is what the PDF prints as a finding's location: the first
// place and, when there are others, how many. The count is held
// together by no-break spaces, so a line never ends in the middle of it.
func pdfLocation(f models.Finding) string {
	first, others := findingLocations(f)
	switch {
	case others == 0:
		return first
	case others == 1:
		return first + " (+1\u00a0more\u00a0location)"
	default:
		return fmt.Sprintf("%s (+%d\u00a0more\u00a0locations)", first, others)
	}
}

// setSeverityBackground sets the fpdf fill colour to the severity's
// canonical shade for the next cell. Caller is responsible for
// resetting via SetFillColor(255,255,255) after the run.
func setSeverityBackground(d *pdfDoc, sev string) {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		d.SetFillColor(255, 200, 200)
	case "HIGH":
		d.SetFillColor(255, 230, 200)
	case "MEDIUM":
		d.SetFillColor(255, 240, 180)
	case "LOW":
		d.SetFillColor(210, 230, 255)
	case "INFO":
		d.SetFillColor(225, 225, 225)
	default:
		d.SetFillColor(255, 255, 255)
	}
}

// topNBySeverity returns the top N findings ordered by severity rank
// (descending) then by ID. Stable across runs given the same input.
func topNBySeverity(findings []models.Finding, n int) []models.Finding {
	if len(findings) == 0 || n <= 0 {
		return nil
	}
	// Use a copy so we don't reorder the caller's slice.
	cp := make([]models.Finding, len(findings))
	copy(cp, findings)
	// Bubble-style sort; n is small (<= 3) and the findings list is
	// also typically small for the executive summary. Trade-off: no
	// stdlib sort.Slice import, deterministic output.
	for i := 0; i < len(cp); i++ {
		for j := i + 1; j < len(cp); j++ {
			if models.SeverityRank(cp[i].Severity) < models.SeverityRank(cp[j].Severity) {
				cp[i], cp[j] = cp[j], cp[i]
			}
		}
	}
	if len(cp) > n {
		cp = cp[:n]
	}
	return cp
}

// truncatePDFLine clips s to at most max runes (not bytes); appends
// "…" when clipped. Rune-aware so multi-byte UTF-8 characters in
// finding titles / paths are never split mid-byte. It shortens the two
// lines of an executive-summary entry on purpose; it does not make a
// string fit a width, which is pdfDoc's job.
func truncatePDFLine(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max-1]) + "…"
}

func pdfFormatTime(t interface{}) string {
	if t == nil {
		return "n/a"
	}
	if tt, ok := t.(time.Time); ok {
		return tt.UTC().Format(time.RFC3339)
	}
	if s, ok := t.(string); ok && s != "" {
		return s
	}
	return fmt.Sprintf("%v", t)
}

func strOrNA(s string) string {
	if s == "" {
		return "n/a"
	}
	return s
}

func intToString(i int) string {
	return fmt.Sprintf("%d", i)
}
