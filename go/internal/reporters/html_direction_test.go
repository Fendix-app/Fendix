package reporters

import (
	"bytes"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Fendix-app/Fendix/go/internal/models"
)

// The Arabic report is a right-to-left page that shows left-to-right
// material: code, paths, identifiers, URLs, timestamps and English prose.
// Left in the right-to-left flow, such text is reordered by the browser: a
// trailing brace or quote is drawn at the start of the line, a leading "--"
// at the end, and a date back to front. The tests in this file read the page
// back, text node by text node, with the direction markup that surrounds
// each one.

// htmlTextNode is one piece of text of a rendered report.
type htmlTextNode struct {
	text string // unescaped
	// dir is the dir attribute of the nearest element around the text that
	// has one: "rtl" (the Arabic page itself), "ltr", "auto", or "" when no
	// element sets a direction.
	dir string
	// where names the elements around the text, innermost last, for messages.
	where string
}

var (
	htmlTestAttrRe = regexp.MustCompile(`([a-zA-Z-]+)="([^"]*)"`)
	htmlTestVoid   = map[string]bool{"meta": true, "br": true, "hr": true, "img": true, "input": true, "link": true}
	// Unicode's direction controls. The report isolates with elements, and the
	// sanitizer removes these characters from what a scan reports.
	htmlTestBidiControls = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

// htmlTestTextNodes walks a rendered report and returns its text outside
// <script>, <style> and <title>. It fails the test when the page's elements
// are not properly nested, so an unclosed <bdi> is caught here.
func htmlTestTextNodes(t *testing.T, page string) []htmlTextNode {
	t.Helper()
	type element struct{ tag, class, dir string }
	var stack []element
	var out []htmlTextNode
	rest := page
	for len(rest) > 0 {
		lt := strings.IndexByte(rest, '<')
		if lt < 0 {
			lt = len(rest)
		}
		if text := rest[:lt]; strings.TrimSpace(text) != "" && len(stack) > 0 && stack[len(stack)-1].tag != "title" {
			n := htmlTextNode{text: html.UnescapeString(text)}
			var names []string
			for _, e := range stack {
				name := e.tag
				if e.class != "" {
					name += "." + strings.ReplaceAll(e.class, " ", ".")
				}
				names = append(names, name)
				if e.dir != "" {
					n.dir = e.dir
				}
			}
			n.where = strings.Join(names, ">")
			out = append(out, n)
		}
		if lt == len(rest) {
			break
		}
		gt := strings.IndexByte(rest[lt:], '>')
		if gt < 0 {
			t.Fatalf("unterminated tag near %q", rest[lt:min(len(rest), lt+60)])
		}
		tag := rest[lt+1 : lt+gt]
		rest = rest[lt+gt+1:]
		switch {
		case strings.HasPrefix(tag, "!"):
			// <!DOCTYPE html>
		case strings.HasPrefix(tag, "/"):
			name := tag[1:]
			if len(stack) == 0 || stack[len(stack)-1].tag != name {
				t.Fatalf("</%s> closes nothing that is open (open: %v)", name, stack)
			}
			stack = stack[:len(stack)-1]
		default:
			name, attrs, _ := strings.Cut(tag, " ")
			if htmlTestVoid[name] {
				continue
			}
			if name == "script" || name == "style" {
				end := strings.Index(rest, "</"+name+">")
				if end < 0 {
					t.Fatalf("<%s> is not closed", name)
				}
				rest = rest[end+len(name)+3:]
				continue
			}
			e := element{tag: name}
			for _, m := range htmlTestAttrRe.FindAllStringSubmatch(attrs, -1) {
				switch m[1] {
				case "class":
					e.class = m[2]
				case "dir":
					e.dir = m[2]
				}
			}
			stack = append(stack, e)
		}
	}
	if len(stack) != 0 {
		t.Fatalf("elements left open at the end of the page: %v", stack)
	}
	return out
}

var (
	htmlTestRawTextRe = regexp.MustCompile(`(?s)<(script|style|title)[^>]*>.*?</(script|style|title)>`)
	htmlTestTagRe     = regexp.MustCompile(`<[^>]*>`)
)

// htmlTestVisibleText is the text a rendered report shows, without its
// markup: what a reader sees, whatever elements a value is wrapped in.
func htmlTestVisibleText(page string) string {
	page = htmlTestRawTextRe.ReplaceAllString(page, "")
	return html.UnescapeString(htmlTestTagRe.ReplaceAllString(page, ""))
}

func htmlTestHasArabic(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Arabic, r) {
			return true
		}
	}
	return false
}

func htmlTestHasLatin(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Latin, r) {
			return true
		}
	}
	return false
}

// The values of the fixture, named so the tests can look for them.
const (
	htmlDirEvidenceBrace = `if (!"admin".equals(jwt.getClaim("role").asString())) {`
	htmlDirEvidenceQuote = `api_key = "sk-local-llama"`
	htmlDirPath          = "src/main/java/com/example/shop/AdminController.java:8"
	htmlDirPathOther     = "src/main/java/com/example/shop/ReportController.java:31"
	htmlDirFix           = "Check the role on the server (for example with @PreAuthorize)."
	htmlDirTitle         = "Role check compares a claim with a literal ('admin')"
	htmlDirArabicTitle   = "حقن SQL في الاستعلام"
	htmlDirArabicFix     = "استخدم الاستعلامات المهيأة (prepared statements)."
	htmlDirTarget        = "/srv/repos/shop-api/"
	htmlDirDetail        = "--enable-active not set"
)

func htmlDirectionFindings() []models.Finding {
	line := "AdminController.java:8"
	return []models.Finding{
		{
			ID: "SEC-001", Title: htmlDirTitle, Severity: models.SeverityHigh, Source: models.SourceWhitebox,
			Category: "broken_access_control", Endpoint: htmlDirPath, AffectedEndpoints: []string{htmlDirPath, htmlDirPathOther},
			Evidence: htmlDirEvidenceBrace, Fix: htmlDirFix,
			References: []string{"CWE-285", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"},
			Confidence: models.ConfidenceHigh, ConfidenceScore: 85, Status: "BLOCK", Line: &line,
			Reachable: true,
			TaintChain: []models.TaintLink{
				{File: "src/main/java/com/example/shop/AdminController.java", Line: 5, Expr: `jwt.getClaim("role")`},
				{File: "src/main/java/com/example/shop/AdminController.java", Line: 8, Expr: `"admin".equals(role)`},
			},
		},
		{
			ID: "SEC-002", Title: "Hardcoded secret found in assignment to 'api_key'.", Severity: models.SeverityCritical,
			Source: models.SourceWhitebox, Category: "secrets", Endpoint: "release-a/public/001/ear.py:107",
			Evidence: htmlDirEvidenceQuote, Fix: "Move secrets to environment variables or a secrets manager.",
			References: []string{"CWE-798"}, Confidence: models.ConfidenceMedium, ConfidenceScore: 40, Status: "WARN",
		},
		{
			// What an imported or plugin finding can carry: prose in Arabic.
			ID: "SEC-003", Title: htmlDirArabicTitle, Severity: models.SeverityMedium, Source: models.SourceImported,
			Category: "injection", Endpoint: "app/arabic.py:2", Evidence: `cursor.execute("SELECT * FROM t WHERE id=" + id)`,
			Fix: htmlDirArabicFix, Confidence: models.ConfidenceLow,
		},
	}
}

func htmlDirectionMeta() ScanMetadata {
	status := []ScannerStatus{
		{Name: "secrets", State: ScannerOK},
		{Name: "active-probes", State: ScannerSkipped, Reason: ReasonDisabledByFlag, Detail: htmlDirDetail},
		{Name: "python-engine/injection", State: ScannerFailed, Reason: ReasonExecutionError, Attempts: 2,
			Detail: "lost evaluation: 2 in-scope files not fully analysed: app/views/a.py (ambiguous binding: next_url (line 3)), app/views/b.py"},
	}
	cov := BuildCoverage(status, []string{"python-engine/injection"}, false)
	return ScanMetadata{
		Target:          htmlDirTarget,
		Version:         "v3.8.3",
		Mode:            "whitebox",
		Duration:        "3.3s",
		StartedAt:       time.Date(2026, 12, 29, 0, 47, 18, 0, time.UTC),
		EndpointsCount:  0,
		ScannerStatus:   status,
		Coverage:        &cov,
		ReleaseDecision: "block",
		CoverageState:   "incomplete",
	}
}

func htmlDirectionRender(t *testing.T, lang string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderHTMLOpts(&buf, htmlDirectionFindings(), htmlDirectionMeta(), HTMLOptions{Lang: lang}); err != nil {
		t.Fatalf("RenderHTMLOpts(%q): %v", lang, err)
	}
	return buf.String()
}

// TestRenderHTML_ArabicShowsCodeAndPathsLeftToRight: in the Arabic report
// every value that is code, a path, an identifier, a URL or a timestamp sits
// in an element that sets the direction to left-to-right, and prose from a
// finding sits in one that takes its direction from the text. The evidence
// line used to be laid out right-to-left, so its closing brace or quote was
// shown before its first word.
func TestRenderHTML_ArabicShowsCodeAndPathsLeftToRight(t *testing.T) {
	nodes := htmlTestTextNodes(t, htmlDirectionRender(t, "ar"))

	for _, c := range []struct {
		what, text, dir string
	}{
		{"evidence that ends in a brace", htmlDirEvidenceBrace, "ltr"},
		{"evidence that ends in a quote", htmlDirEvidenceQuote, "ltr"},
		{"location in the finding's header", htmlDirPath, "ltr"},
		{"count beside the location", "(+1 more)", "ltr"},
		{"a location in the list of locations", htmlDirPathOther, "ltr"},
		{"finding id", "SEC-001", "ltr"},
		{"severity", "HIGH", "ltr"},
		{"status", "BLOCK", "ltr"},
		{"category", "broken_access_control", "ltr"},
		{"references", "CWE-285, https://owasp.org/Top10/A01_2021-Broken_Access_Control/", "ltr"},
		{"line", "AdminController.java:8", "ltr"},
		{"dataflow step, location", "src/main/java/com/example/shop/AdminController.java:5", "ltr"},
		{"dataflow step, expression", `jwt.getClaim("role")`, "ltr"},
		{"subtitle: target, mode and duration", htmlDirTarget + " — whitebox scan — 3.3s", "ltr"},
		{"source of a finding, and the scan mode in the footer", "whitebox", "ltr"},
		{"duration", "3.3s", "ltr"},
		{"start time", "2026-12-29 00:47:18 +0000 UTC", "ltr"},
		{"engine version", "Fendix v3.8.3", "ltr"},
		{"coverage gaps", "python-engine/injection", "ltr"},
		{"analyzer name", "active-probes", "ltr"},
		{"analyzer state", "(disabled)", "ltr"},
		{"analyzer reason", "disabled_by_flag", "ltr"},
		{"analyzer detail that starts with a flag", htmlDirDetail, "ltr"},
		// Prose takes its direction from its own first letter, so that a
		// title or fix written in Arabic stays right-to-left.
		{"English title", htmlDirTitle, "auto"},
		{"English fix", htmlDirFix, "auto"},
		{"Arabic title", htmlDirArabicTitle, "auto"},
		{"Arabic fix", htmlDirArabicFix, "auto"},
	} {
		found := 0
		for _, n := range nodes {
			if strings.TrimSpace(n.text) != c.text {
				continue
			}
			found++
			if n.dir != c.dir {
				t.Errorf("%s: %q is in dir=%q, want dir=%q (%s)", c.what, c.text, n.dir, c.dir, n.where)
			}
		}
		if found == 0 {
			t.Errorf("%s: no text node is exactly %q; the fixture and the template no longer agree", c.what, c.text)
		}
	}
}

// TestRenderHTML_ArabicLeavesNoLatinTextInRightToLeftFlow is the same check
// from the other side, over the whole page: text with Latin letters and no
// Arabic ones is never left in the page's right-to-left flow, and the Arabic
// labels are never taken out of it. A value added to the template later
// without direction markup fails here.
func TestRenderHTML_ArabicLeavesNoLatinTextInRightToLeftFlow(t *testing.T) {
	page := htmlDirectionRender(t, "ar")
	nodes := htmlTestTextNodes(t, page)

	labels := 0
	for _, n := range nodes {
		switch {
		case htmlTestHasArabic(n.text) && n.dir == "rtl":
			labels++
		case htmlTestHasArabic(n.text) && n.dir != "auto":
			t.Errorf("Arabic text %q is in dir=%q; it must stay right-to-left (%s)", strings.TrimSpace(n.text), n.dir, n.where)
		case !htmlTestHasArabic(n.text) && htmlTestHasLatin(n.text) && n.dir != "ltr" && n.dir != "auto":
			t.Errorf("left-to-right text %q is laid out in dir=%q (%s)", strings.TrimSpace(n.text), n.dir, n.where)
		}
	}
	if labels < 20 {
		t.Errorf("%d Arabic labels in the page's own direction, want the page's labels (20 or more)", labels)
	}

	// Isolation comes from the elements: every one that sets a direction is a
	// <bdi> or has a dir attribute, which a browser isolates, and the Arabic
	// page says so in its own style sheet rather than leaving it to defaults.
	if want := `bdi,[dir=ltr],[dir=auto]{unicode-bidi:isolate}`; !strings.Contains(page, want) {
		t.Errorf("the Arabic page's style sheet does not contain %q", want)
	}
	if strings.ContainsAny(page, htmlTestBidiControls) {
		t.Errorf("the page holds Unicode direction control characters; direction must come from elements")
	}
	if !strings.Contains(page, `<html lang="ar" dir="rtl">`) {
		t.Errorf("the Arabic page is no longer right-to-left as a whole")
	}
}

// htmlStripDirectionMarkup removes what the direction fix added to the page:
// dir attributes with the values "ltr" and "auto", and <bdi> elements (their
// content stays).
func htmlStripDirectionMarkup(page string) string {
	return strings.NewReplacer(` dir="ltr"`, "", ` dir="auto"`, "", "<bdi>", "", "</bdi>", "").Replace(
		strings.NewReplacer(`<bdi dir="ltr">`, "<bdi>", `<bdi dir="auto">`, "<bdi>").Replace(page))
}

// TestRenderHTML_EnglishChangesOnlyByDirectionMarkup: the English report is
// the page it was before the Arabic fix, plus the same direction markup,
// which does nothing to left-to-right text in a left-to-right page.
//
// testdata/html_english_page.golden.html was written by the renderer as it
// was before that fix. Regenerate it with UPDATE_GOLDEN=1 only for a change
// that is meant to alter the English page, after reading the diff.
func TestRenderHTML_EnglishChangesOnlyByDirectionMarkup(t *testing.T) {
	en := htmlDirectionRender(t, "en")
	got := htmlStripDirectionMarkup(en)

	golden := filepath.Join("testdata", "html_english_page.golden.html")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run UPDATE_GOLDEN=1 go test ./internal/reporters -run TestRenderHTML_EnglishChangesOnlyByDirectionMarkup after reviewing the page)", err)
	}
	if got != string(want) {
		t.Errorf("the English report differs from %s by more than direction markup:\n%s", golden, htmlTestFirstDifference(got, string(want)))
	}

	// The same elements carry the markup in both languages; only the page's
	// own direction and the Arabic style rules differ.
	ar := htmlDirectionRender(t, "ar")
	for _, markup := range []string{`<bdi dir="ltr">`, `<bdi dir="auto">`, `</bdi>`, ` dir="ltr"`, ` dir="auto"`} {
		if e, a := strings.Count(en, markup), strings.Count(ar, markup); e != a || e == 0 {
			t.Errorf("%q appears %d times in the English page and %d times in the Arabic one, want the same number above zero", markup, e, a)
		}
	}
	if strings.Contains(en, `dir="rtl"`) || strings.Contains(en, "unicode-bidi") {
		t.Errorf("the English page carries right-to-left markup or the Arabic page's style rule")
	}
	for _, n := range htmlTestTextNodes(t, en) {
		if n.dir == "rtl" {
			t.Errorf("text %q of the English page is in dir=rtl (%s)", strings.TrimSpace(n.text), n.where)
		}
	}
}

func htmlTestFirstDifference(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var a, b string
		if i < len(g) {
			a = g[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return fmt.Sprintf("line %d\n got: %s\nwant: %s", i+1, a, b)
		}
	}
	return "(no differing line)"
}
