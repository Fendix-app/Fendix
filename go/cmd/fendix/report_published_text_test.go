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

// The same holds for the two kinds of finding whose line is a credential's
// own: a Semgrep secrets rule's statement, stored as written by an earlier
// release, and the secrets scanner's evidence with a second credential beside
// its match. And a report this release wrote, rendered again as JSON, comes
// out byte for byte as it went in.
func TestReportPublishesAStoredSecretsFindingAsAScanDoes(t *testing.T) {
	value := "zq7k-" + "Qz7k" + "-vx9w-jj2p" // no run a shape test would mask
	awsSecret := "kQ7" + strings.Repeat("aB3dE5gH", 4) + "xY9zW"
	stmt := `client_secret = "` + value + `"`
	where := "app/settings.py:4"
	stored := []models.Finding{
		{
			ID: "SEC-001", RuleID: "python-hardcoded-secret-assignment", Title: "Hardcoded secret", Severity: models.SeverityCritical,
			Source: models.SourceWhitebox, Category: "secrets", SourceTier: models.TierSemgrepShim, Endpoint: where, Line: &where,
			Evidence: stmt, Sink: stmt, Confidence: models.ConfidenceHigh, References: []string{"CWE-798"},
			Fingerprint: strings.Repeat("ab", 20),
			Occurrences: []models.Occurrence{{Endpoint: where, Fingerprint: strings.Repeat("ab", 20)}},
		},
		{
			ID: "SEC-002", RuleID: "secrets/AWS_ACCESS_KEY", Title: "AWS access key", Severity: models.SeverityCritical,
			Source: models.SourceWhitebox, Category: "secrets", Endpoint: "app/aws.py:2",
			Evidence:   `AWS_KEYS = ("[REDACTED len=20 sha256:0a1b2c3d...]", "` + awsSecret + `")`,
			Confidence: models.ConfidenceHigh, References: []string{"CWE-798"},
			Fingerprint: strings.Repeat("cd", 20),
			Occurrences: []models.Occurrence{{Endpoint: "app/aws.py:2", Fingerprint: strings.Repeat("cd", 20)}},
		},
	}
	if len(awsSecret) != 40 {
		t.Fatalf("the test value has %d characters, want 40", len(awsSecret))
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
	render := func(input, format, name string) []byte {
		t.Helper()
		out := filepath.Join(dir, name)
		root := newRootCmd()
		root.SetArgs([]string{"report", "--input", input, "--format", format, "--output", out})
		if err := root.Execute(); err != nil {
			t.Fatalf("report --format %s: %v", format, err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	for _, format := range []string{"json", "html", "sarif"} {
		raw := render(in, format, "out."+format)
		for _, secret := range []string{value, awsSecret} {
			for i := 0; i+4 <= len(secret); i++ {
				if bytes.Contains(raw, []byte(secret[i:i+4])) {
					t.Errorf("%s output holds %q of a credential", format, secret[i:i+4])
					break
				}
			}
		}
	}

	first := render(in, "json", "first.json")
	again, err := reporters.ParseJSONReport(first)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Findings[0].Sink; got != `client_secret = "…"` {
		t.Errorf("sink of the stored statement = %q", got)
	}
	for i, f := range again.Findings {
		if f.Fingerprint != stored[i].Fingerprint || len(f.Occurrences) != 1 || f.Occurrences[0] != stored[i].Occurrences[0] {
			t.Errorf("%s: identity changed: %s %+v", f.ID, f.Fingerprint, f.Occurrences)
		}
	}
	firstPath := filepath.Join(dir, "first.json")
	if second := render(firstPath, "json", "second.json"); !bytes.Equal(first, second) {
		t.Errorf("a report this release rendered changed when rendered again:\n first  %s\n second %s", first, second)
	}
}
