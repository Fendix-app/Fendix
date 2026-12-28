package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
)

// The Python engine and the Semgrep rule python-sql-injection-string-format
// report the same execute() call, collapsed into one finding. An exception
// only one of them knows does not remove the finding: the other's takes its
// place, under another rule id and severity. So the exception for a quoted
// model table is checked with both running.
func TestMigrationTableSQLReportedByNeitherEngine(t *testing.T) {
	requireSemgrep(t)
	if dir, err := filepath.Abs(filepath.Join("..", "..", "..", "python")); err == nil {
		if _, err := os.Stat(filepath.Join(dir, "engine.py")); err == nil {
			t.Setenv("FENDIX_ENGINE", dir)
		}
	}
	const head = "from django.db import migrations\n\n\ndef migrate(apps, schema_editor, request=None):\n" +
		"    Item = apps.get_model('catalog', 'Item')\n"
	const execute = "    schema_editor.execute(f'LOCK TABLE {table}')\n"
	tree := t.TempDir()
	for name, body := range map[string]string{
		"quoted_model.py": head + "    table = schema_editor.quote_name(Item._meta.db_table)\n" + execute,
		"quoted_input.py": head + "    table = schema_editor.quote_name(request.GET['name'])\n" + execute,
	} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out := filepath.Join(t.TempDir(), "report.json")
	cfg := &models.ScanConfig{CodePath: tree, Workers: 1, Timeout: 60, Format: "json", OutputPath: out, PythonEngine: true}
	if code := NewOrchestrator(cfg, "dev").Run(context.Background()); code != 0 {
		t.Fatalf("scan exit = %d, want 0", code)
	}
	report := readReport(t, out)
	for _, name := range []string{"semgrep", "python-engine"} {
		if st, ok := statusFor(report, name); !ok || st.State != reporters.ScannerOK {
			skipUnlessRequired(t, "%s did not run: %+v", name, st)
			return
		}
	}
	by := injectionBySink(report)
	if fs := by["quoted_model.py:7"]; len(fs) != 0 {
		t.Errorf("quoted model table reported by %s (%s), want no finding", fs[0].RuleID, fs[0].Severity)
	}
	if fs := by["quoted_input.py:7"]; len(fs) != 1 {
		t.Errorf("quoted request input reported %d times, want once", len(fs))
	}
}
