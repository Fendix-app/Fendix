package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
)

// `fendix report` renders a stored report again, and the report can be one an
// earlier release wrote, with the line of another analyzer's finding as that
// analyzer found it. The credential on such a line is replaced in every format
// it renders, as it is when a scan writes its own report. The finding's
// stored identity is passed through.
//
// The values are joined at run time so no credential-shaped literal sits in
// this file.
func TestReportReplacesACredentialInAStoredFinding(t *testing.T) {
	key, pw := "Jw7t"+"Kq2ZxLm9RdVb", "Db6u"+"Rt1MxGv5Ha"
	line := `return jwt.decode(token, "` + key + `", options={"verify_signature": False})`
	plain := `cursor.execute("SELECT * FROM users WHERE id = " + uid)`
	where := "app/a.py:5"
	stored := []models.Finding{
		{
			ID: "SEC-001", RuleID: "python.ast/PY_JWT_WEAK", Title: "Weak JWT verification", Severity: models.SeverityHigh,
			Source: models.SourceWhitebox, Category: "auth_bypass", Endpoint: where, Line: &where,
			Evidence: line, Sink: line, Confidence: models.ConfidenceMedium, References: []string{"CWE-347"},
			Fingerprint: strings.Repeat("ab", 20),
			Occurrences: []models.Occurrence{{Endpoint: where, Fingerprint: strings.Repeat("ab", 20)}},
			TaintChain:  []models.TaintLink{{File: "app/a.py", Line: 2, Expr: `dsn = "postgresql://app:` + pw + `@db.internal/app"`}},
		},
		{
			ID: "SEC-002", RuleID: "python.ast/PY_SQL_INJECTION", Title: "SQL injection", Severity: models.SeverityHigh,
			Source: models.SourceWhitebox, Category: "injection", Endpoint: "app/q.py:9",
			Evidence: plain, Sink: plain, Confidence: models.ConfidenceMedium, References: []string{"CWE-89"},
			Fingerprint: strings.Repeat("cd", 20),
			Occurrences: []models.Occurrence{{Endpoint: "app/q.py:9", Fingerprint: strings.Repeat("cd", 20)}},
		},
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "in.json")
	var buf bytes.Buffer
	if err := reporters.RenderJSON(&buf, stored, reporters.ScanMetadata{StartedAt: time.Unix(0, 0), Version: "v3.8.3", Mode: "whitebox"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"json", "html", "sarif"} {
		out := filepath.Join(dir, "out."+format)
		root := newRootCmd()
		root.SetArgs([]string{"report", "--input", in, "--format", format, "--output", out})
		if err := root.Execute(); err != nil {
			t.Fatalf("report --format %s: %v", format, err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{key, pw} {
			for i := 0; i+4 <= len(secret); i++ {
				if bytes.Contains(raw, []byte(secret[i:i+4])) {
					t.Errorf("%s output holds %q of a credential", format, secret[i:i+4])
					break
				}
			}
		}
		if format != "json" {
			continue
		}
		again, err := reporters.ParseJSONReport(raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Findings) != 2 {
			t.Fatalf("want two findings, got %d", len(again.Findings))
		}
		for i, f := range again.Findings {
			if f.Fingerprint != stored[i].Fingerprint || len(f.Occurrences) != 1 || f.Occurrences[0] != stored[i].Occurrences[0] {
				t.Errorf("%s: identity changed: %s %+v", f.ID, f.Fingerprint, f.Occurrences)
			}
		}
		if again.Findings[1].Evidence != plain || again.Findings[1].Sink != plain {
			t.Errorf("a line with no credential changed: %q / %q", again.Findings[1].Evidence, again.Findings[1].Sink)
		}
	}
}
