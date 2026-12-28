package semgrep

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/decision"
	"github.com/Fendix-app/Fendix/go/internal/evidence"
)

func TestPythonFixtureAssignment(t *testing.T) {
	root := t.TempDir()
	const rule = "python-hardcoded-secret-assignment"
	const path = "accounts/tests/test_provider.py"
	const marker = `secret_code = "login-code-do-not-log"`
	for _, tc := range []struct {
		name, path, rule, line string
		want                   bool
	}{
		{"test marker", path, rule, marker, true},
		{"log sentinel", path, rule, `secret_code = "authentication-code-do-not-log"`, true},
		{"reserved host", path, rule, `SECRET_HOST = 'db.internal.example.org'`, true},
		{"sample digits", path, rule, `SECRET = "test-service-secret-1234567890"`, true},
		{"sample hex", path, rule, `SECRET = "mock-webhook-key-0123456789abcdef"`, true},
		{"partial hex", path, rule, `SECRET = "mock-webhook-key-0123456789abcde7"`, false},
		{"placeholder", path, rule, `SECRET = "xxxxxxxxxxxxxxxx"`, true},
		{"different rule", path, "other", marker, false},
		{"production", "app/service.py", rule, marker, false},
		{"ambiguous test", path, rule, `SECRET = "test-service-secret-4120586484"`, false},
		{"trailing data", path, rule, `SECRET = "test-service-secret-1234567890-extra"`, false},
		{"provider", path, rule, `TEST_SECRET = "ghp_` + strings.Repeat("A", 36) + `"`, false},
		{"second assignment", path, rule, marker + "; token = other", false},
		{"expression", path, rule, marker + " + suffix", false},
		{"ambiguous host", path, rule, `SECRET_HOST = "internal.example.org.local"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := semgrepResult{
				CheckID: tc.rule,
				Path:    filepath.Join(root, tc.path),
				Start:   semgrepLineCol{Line: 2},
				Extra: semgrepExtra{Lines: tc.line, Severity: "ERROR", Metadata: map[string]interface{}{
					"category": "secrets", "fendix_severity": "CRITICAL",
				}},
			}
			ev, ok := mapResult(&r, root)
			if !ok || ev.Placeholder != tc.want || ev.RuleID != tc.rule || ev.Severity != "CRITICAL" {
				t.Fatalf("retained=%v, placeholder=%v, severity=%s", ok, ev.Placeholder, ev.Severity)
			}
			in := []evidence.Evidence{ev}
			restored := evidence.NewProvenanceIndex(in).Restore(in)
			for _, enforce := range []bool{false, true} {
				opts := decision.Options{DeescalateTests: true, EnforceConfidence: enforce}
				d := decision.DecideWithOptions(restored[0], "HIGH", opts)
				if (d.Status == decision.StatusInfo) != tc.want {
					t.Fatalf("unexpected decision %s (enforce=%v)", d.Status, enforce)
				}
				opts.DeescalateTests = false
				if decision.DecideWithOptions(restored[0], "HIGH", opts).Status == decision.StatusInfo {
					t.Fatal("fixture de-escalation applied despite explicit opt-out")
				}
			}
		})
	}
}
