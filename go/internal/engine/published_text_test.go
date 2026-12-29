package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fendix-app/Fendix/go/internal/evidence"
	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// ptEvidence is one finding of another analyzer than the secrets scanner, as
// that analyzer hands it over: its line as written.
func ptEvidence(ruleID, category, file, line, sink string) evidence.Evidence {
	ep := file + ":5"
	l := ep
	return evidence.Evidence{
		ID: "SEC-" + strings.ToUpper(strings.NewReplacer("/", "_", ".", "_", "-", "_").Replace(ruleID)), RuleID: ruleID,
		Title:    "Finding of " + ruleID,
		Severity: models.SeverityHigh, Source: models.SourceWhitebox, Category: category,
		Endpoint: ep, Line: &l, Evidence: line, Sink: sink, Confidence: models.ConfidenceMedium,
	}
}

// ptText is every field of a finding that carries source text.
func ptText(f models.Finding) string {
	all := []string{f.Evidence, f.Sink, f.Title, f.Fix, f.Symbol}
	for _, l := range f.TaintChain {
		all = append(all, l.Expr)
	}
	return strings.Join(all, "\n")
}

func ptNoWindow(t *testing.T, what, text, secret string) {
	t.Helper()
	for i := 0; i+4 <= len(secret); i++ {
		if strings.Contains(text, secret[i:i+4]) {
			t.Errorf("%s holds %q of the credential: %q", what, secret[i:i+4], text)
			return
		}
	}
}

// A finding of another analyzer is published with the credentials on its line
// replaced, in every field that carries source text: evidence, sink and the
// steps of its taint chain. Its fingerprint is the one its line as written
// gives: the replacement runs after identity is stamped, so a baseline entry,
// a fingerprint ignore rule and a tracked issue made before it keep matching.
//
// The values are joined at run time so no credential-shaped literal sits in
// this file.
func TestPublishedTextOfOtherAnalyzersCarriesNoCredential(t *testing.T) {
	key, pw, dbpw := "Jw7t"+"Kq2ZxLm9RdVb", "Sh4e"+"Lp8QwNz3Yc", "Db6u"+"Rt1MxGv5Ha"

	jwtLine := `return jwt.decode(token, "` + key + `", options={"verify_signature": False})`
	shortKeyLine := `return jwt.decode(token, "` + key[:9] + `", algorithms=None)`
	bareLine := `claims = decode(token, "` + key + `", options={"verify_signature": False})`
	shellLine := `subprocess.run("curl -u admin:` + pw + ` https://" + host, shell=True)`
	chain := []models.TaintLink{
		{File: "app/db.py", Line: 3, Expr: `dsn = "postgresql://app:` + dbpw + `@db.internal/app"`},
		{File: "app/db.py", Line: 9, Expr: `connect(dsn + request.args["db"])`},
	}

	cases := []struct {
		name    string
		ev      evidence.Evidence
		secrets []string
		keeps   []string
	}{
		{"a Semgrep JWT rule whose sink was masked", ptEvidence("python-jwt-decode-no-verification", "auth", "app/a.py", jwtLine, `return jwt.decode(token, "…", options={"verify_signature": False})`), []string{key}, []string{`jwt.decode(token, "`, `options={"verify_signature": False})`}},
		{"a Semgrep JWT rule with a key too short to be masked", ptEvidence("python-jwt-decode-no-verification", "auth", "app/b.py", shortKeyLine, shortKeyLine), []string{key[:9]}, []string{"jwt.decode(token, ", "algorithms=None"}},
		{"the Python analyzer's JWT rule, key in the sink", ptEvidence("python.ast/PY_JWT_WEAK", "auth_bypass", "app/c.py", jwtLine, jwtLine), []string{key}, []string{`jwt.decode(token, "`, `options={"verify_signature": False})`}},
		{"a JWT rule on a call by its bare name", ptEvidence("python.ast/PY_JWT_WEAK", "auth_bypass", "app/e.py", bareLine, bareLine), []string{key}, []string{`decode(token, "`, `options={"verify_signature": False})`}},
		{"a shell command with basic authentication, no sink", ptEvidence("python.ast/PY_SUBPROCESS_SHELL", "injection", "app/d.py", shellLine, ""), []string{pw}, []string{"curl -u admin:", "shell=True"}},
		{"a taint chain that starts at a database URL", func() evidence.Evidence {
			e := ptEvidence("python.ast/PY_SQL_INJECTION", "injection", "app/db.py", `connect(dsn + request.args["db"])`, `connect(dsn + request.args["db"])`)
			e.TaintChain = chain
			return e
		}(), []string{dbpw}, []string{"postgresql://app:", "@db.internal/app"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := models.Fingerprint(tc.ev.ToFinding())

			got, _ := finalizeOnce(t, []evidence.Evidence{tc.ev}, scanOpts{})
			if len(got) != 1 {
				t.Fatalf("want one finding, got %d", len(got))
			}
			f := got[0]
			joined := ptText(f)
			for _, s := range tc.secrets {
				ptNoWindow(t, "the published finding", joined, s)
			}
			for _, k := range tc.keeps {
				if !strings.Contains(joined, k) {
					t.Errorf("the published finding lost %q: %q", k, joined)
				}
			}
			if !strings.Contains(tc.ev.Sink, tc.secrets[0]) && f.Sink != tc.ev.Sink {
				t.Errorf("a sink that held no credential changed:\n was %q\n now %q", tc.ev.Sink, f.Sink)
			}
			if f.Fingerprint != want {
				t.Errorf("fingerprint %s, want %s: the one the line as written gives", f.Fingerprint, want)
			}
			if len(f.Occurrences) != 1 || f.Occurrences[0].Fingerprint != want {
				t.Errorf("occurrences %+v, want one with fingerprint %s", f.Occurrences, want)
			}
		})
	}

	// The chain handed in is not written to: the caller's evidence is its own.
	if !strings.Contains(chain[0].Expr, dbpw) {
		t.Errorf("the taint chain given to finalize was changed in place: %q", chain[0].Expr)
	}
}

// A finding with no credential on its line is published as it was written,
// byte for byte: the sink is what the hosted backend compares between scans,
// so it changes only where it held a credential. A token call whose key is a
// name keeps its option and algorithm literals. A finding of the secrets
// scanner is not read again: its evidence was redacted from the whole line
// when it was captured, and `fendix verify` reads the markers it wrote.
func TestPublishedTextIsOtherwiseUnchanged(t *testing.T) {
	marker := secrets.RedactValue("Vb7n" + "Q2xLm9Rt")
	native := gsSecretEvidence("app/settings.py", "DB_PASSWORD")
	native.Evidence = `DB_PASSWORD = "` + marker + `"  # was https://svc:` + "Qp5k" + "Wm2Zt8Ld" + `@old.example/`

	variableKey := `return jwt.decode(token, SECRET_KEY, options={"verify_signature": False}, algorithms=["HS256"])`
	lookupKey := `claims = jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"], audience="my-api")`

	// Another tool's result: its text is that tool's prose, and its rule id is
	// not one of the engine's, so the bare call in it is not read as a token
	// call.
	imported := ptEvidence("thirdparty.jwt-decode-without-verify", "auth", "app/i.py", `decode(token, "see-the-docs", verify=False) is called without verification`, "")
	imported.Source = models.SourceImported

	for _, ev := range []evidence.Evidence{
		ptEvidence("python.ast/PY_SQL_INJECTION", "injection", "app/q.py", `cursor.execute("SELECT * FROM users WHERE id = " + uid)`, `cursor.execute("…" + uid)`),
		ptEvidence("python-jwt-decode-no-verification", "auth", "app/t.py", variableKey, variableKey),
		ptEvidence("python.ast/PY_JWT_WEAK", "auth_bypass", "app/u.py", lookupKey, lookupKey),
		ptEvidence("python.ast/PY_JWT_WEAK", "auth_bypass", "app/v.py", `raw = jwt.decode(blob.decode("utf-8", "ignore"), KEY, options=opts)`, `raw = jwt.decode(blob.decode("utf-8", "ignore"), KEY, options=opts)`),
		ptEvidence("flask-route-no-auth-decorator", "auth", "app/r.py", `@app.route("/admin/users/<int:user_id>")`, `@app.route("/admin/users/<int:user_id>")`),
		imported,
		native,
	} {
		got, _ := finalizeOnce(t, []evidence.Evidence{ev}, scanOpts{})
		if len(got) != 1 {
			t.Fatalf("%s: want one finding, got %d", ev.RuleID, len(got))
		}
		if got[0].Evidence != ev.Evidence {
			t.Errorf("%s: evidence %q, want %q", ev.RuleID, got[0].Evidence, ev.Evidence)
		}
		if got[0].Sink != ev.Sink {
			t.Errorf("%s: sink %q, want %q", ev.RuleID, got[0].Sink, ev.Sink)
		}
	}
}

// A baseline saved by the scan is a file people commit. It records the same
// findings as the report, so it carries the same text: no credential from a
// line of source, and no value the scan authenticated with. The occurrence
// identities it is read by are the ones the lines as written give.
func TestSavedBaselineCarriesNoCredential(t *testing.T) {
	key, token := "Jw7t"+"Kq2ZxLm9RdVb", "Tk9w"+"Xc4VbNm2LpQs"
	line := `return jwt.decode(token, "` + key + `", options={"verify_signature": False})`
	ev := ptEvidence("python.ast/PY_JWT_WEAK", "auth_bypass", "app/c.py", line, line)
	probe := evidence.Evidence{
		ID: "SEC-IDOR", RuleID: "authz/IDOR", Title: "Object served to another user",
		Severity: models.SeverityHigh, Source: models.SourceBlackbox, Category: "authz",
		Endpoint: "GET /orders/7", Evidence: "request sent with Authorization: Bearer " + token + " returned 200", Confidence: models.ConfidenceHigh,
	}

	dir := t.TempDir()
	saved := filepath.Join(dir, "baseline.json")
	cfg := &models.ScanConfig{
		FailOn: "HIGH", Format: "json", OutputPath: filepath.Join(dir, "r.json"),
		EnforceConfidence: true, DeescalateTests: true, SaveBaselinePath: saved,
		Auth: &models.AuthContext{Type: "bearer", Value: "Bearer " + token},
	}
	_, _, ec := NewOrchestrator(cfg, "test").finalize([]evidence.Evidence{ev, probe}, reporters.ScanMetadata{StartedAt: time.Unix(0, 0), Version: "test", Mode: "hybrid"})
	if ec != 0 {
		t.Fatalf("finalize exit %d", ec)
	}

	for _, path := range []string{saved, cfg.OutputPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		ptNoWindow(t, filepath.Base(path), string(raw), key)
		ptNoWindow(t, filepath.Base(path), string(raw), token)
	}

	entries, versioned, err := loadBaseline(saved)
	if err != nil || !versioned {
		t.Fatalf("saved baseline: versioned=%v err=%v", versioned, err)
	}
	want := models.Fingerprint(ev.ToFinding())
	found := false
	for _, e := range entries {
		for _, o := range e.Occurrences {
			found = found || o.Fingerprint == want
		}
	}
	if !found {
		t.Errorf("the saved baseline does not list occurrence %s of the line as written", want)
	}
}
