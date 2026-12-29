package semgrep

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// sampleValue returns a deterministic token-shaped value of n bytes. Built at
// run time so that no credential-shaped literal sits in this file.
func sampleValue(seed uint32, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	x := seed*2654435761 + 1
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = alphabet[(x>>16)%uint32(len(alphabet))]
	}
	return string(b)
}

// secretsResult is one match of a bundled secrets rule on `line`, as semgrep
// reports it: the matched source line, and metadata naming the category.
func secretsResult(root, line string) semgrepResult {
	return semgrepResult{
		CheckID: "python-hardcoded-secret-assignment",
		Path:    filepath.Join(root, "app/settings.py"),
		Start:   semgrepLineCol{Line: 2},
		Extra: semgrepExtra{
			Lines:    line,
			Severity: "ERROR",
			Message:  "Hardcoded secret found in assignment to 'client_secret'.",
			Metadata: map[string]interface{}{"category": "secrets", "fendix_severity": "CRITICAL"},
		},
	}
}

// completeMarker is one whole redaction marker, as secrets.RedactValue writes it.
var completeMarker = regexp.MustCompile(`\[REDACTED len=[0-9]+ sha256:[0-9a-f]{8}\.\.\.\]`)

// assertNoWindow fails when any 8-byte window of value occurs in text. A whole
// value is the wrong thing to look for: a cut or an escape leaves part of it.
func assertNoWindow(t *testing.T, field, text, value string) {
	t.Helper()
	const window = 8
	for i := 0; i+window <= len(value); i++ {
		if strings.Contains(text, value[i:i+window]) {
			t.Fatalf("%s carries literal content %q: %q", field, value[i:i+window], text)
		}
	}
}

// A secrets rule matches the line the credential is on. Nothing the finding
// publishes may carry what was between the quotes.
func TestSecretsRuleFindingCarriesNoLiteralContent(t *testing.T) {
	root := t.TempDir()
	a, b := sampleValue(1, 16), sampleValue(2, 20)
	short := "login-" + sampleValue(3, 4) + "-do-not-log" // no 16-character run
	long := sampleValue(4, 300)

	for _, tc := range []struct {
		name    string
		line    string
		values  []string // must not survive, in whole or in part
		keeps   string   // the assignment target stays readable
		markers []string // values whose own marker stands in for them
	}{
		{"a token-shaped value", `client_secret = "` + a + `"`, []string{a}, "client_secret = ", []string{a}},
		{"a value with no long run", `secret_code = "` + short + `"`, []string{short}, "secret_code = ", []string{short}},
		{"single quotes", `api_key = '` + a + `'`, []string{a}, "api_key = ", []string{a}},
		{"an escaped quote inside the literal", `password = "` + a + `\"` + b + `"`, []string{a, b}, "password = ", nil},
		{"a bytes prefix", `auth_token = b"` + a + `"`, []string{a}, "auth_token = ", []string{a}},
		{"a triple-quoted literal", `private_key = """` + a + `"""`, []string{a}, "private_key = ", []string{a}},
		{"a literal that does not close on the line", `private_key = """` + b, []string{b}, "private_key = ", nil},
		{"a second literal on the line", `password = "` + a + `"; token = "` + b + `"`, []string{a, b}, "password = ", []string{a, b}},
		{"adjacent literals", `password = "` + a + `" "` + b + `"`, []string{a, b}, "password = ", nil},
		{"a quoted value in a trailing comment", `password = "` + a + `"  # was "` + b + `"`, []string{a, b}, "password = ", []string{a}},
		{"a literal longer than the evidence limit", `access_token = "` + long + `"`, []string{long}, "access_token = ", nil},
		{"a second literal past the evidence limit", `password = "` + a + `"  # ` + strings.Repeat("x ", 110) + `"` + b + `"`, []string{a, b}, "password = ", []string{a}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := secretsResult(root, tc.line)
			ev, ok := mapResult(&r, root)
			if !ok {
				t.Fatal("the match was dropped")
			}
			for _, v := range tc.values {
				assertNoWindow(t, "Evidence", ev.Evidence, v)
				assertNoWindow(t, "Sink", ev.Sink, v)
				assertNoWindow(t, "Symbol", ev.Symbol, v)
				assertNoWindow(t, "Title", ev.Title, v)
				assertNoWindow(t, "Fix", ev.Fix, v)
			}
			if !strings.HasPrefix(ev.Evidence, tc.keeps) {
				t.Errorf("Evidence lost the assignment target %q: %q", tc.keeps, ev.Evidence)
			}
			for _, v := range tc.markers {
				if want := secrets.RedactValue(v); !strings.Contains(ev.Evidence, want) {
					t.Errorf("Evidence does not carry the value's marker %s: %q", want, ev.Evidence)
				}
			}
			if opened, whole := strings.Count(ev.Evidence, "[REDACTED"), len(completeMarker.FindAllString(ev.Evidence, -1)); opened == 0 || opened != whole {
				t.Errorf("Evidence has %d marker(s) opened and %d complete: %q", opened, whole, ev.Evidence)
			}
			if len(ev.Evidence) > evidenceMaxLen+len("...") {
				t.Errorf("Evidence is %d bytes, over the %d limit", len(ev.Evidence), evidenceMaxLen+len("..."))
			}
		})
	}
}

// Semgrep without an account sends no source, so the line is read from disk.
// That path publishes the same thing.
func TestSecretsRuleLineReadFromDiskCarriesNoLiteralContent(t *testing.T) {
	root := t.TempDir()
	value := sampleValue(5, 24)
	file := filepath.Join(root, "app/settings.py")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("import os\nclient_secret = \""+value+"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := secretsResult(root, semgrepRedactedLines)
	ev, ok := mapResult(&r, root)
	if !ok {
		t.Fatal("the match was dropped")
	}
	assertNoWindow(t, "Evidence", ev.Evidence, value)
	assertNoWindow(t, "Sink", ev.Sink, value)
	if want := `client_secret = "` + secrets.RedactValue(value) + `"`; ev.Evidence != want {
		t.Errorf("Evidence = %q, want %q", ev.Evidence, want)
	}
}

// The marker stands for the content of a literal, and the quotes around it
// stay, as they do around a value the secrets scanner redacts. A reader still
// sees a string where one stood, and of which kind.
func TestSecretsRuleEvidenceKeepsTheQuotes(t *testing.T) {
	root := t.TempDir()
	a, b := sampleValue(8, 16), sampleValue(9, 20)
	ma, mb := secrets.RedactValue(a), secrets.RedactValue(b)

	for _, tc := range []struct{ name, line, want string }{
		{"double quotes", `client_secret = "` + a + `"`, `client_secret = "` + ma + `"`},
		{"single quotes", `api_key = '` + a + `'`, `api_key = '` + ma + `'`},
		{"a bytes prefix", `auth_token = b"` + a + `"`, `auth_token = b"` + ma + `"`},
		{"triple quotes", `private_key = """` + a + `"""`, `private_key = """` + ma + `"""`},
		{"two literals", `password = "` + a + `"; token = '` + b + `'`, `password = "` + ma + `"; token = '` + mb + `'`},
		{"a literal that does not close", `private_key = """` + b, `private_key = """` + mb},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := secretsResult(root, tc.line)
			ev, ok := mapResult(&r, root)
			if !ok {
				t.Fatal("the match was dropped")
			}
			if ev.Evidence != tc.want {
				t.Errorf("Evidence = %q, want %q", ev.Evidence, tc.want)
			}
		})
	}
}

// A logged-in semgrep sends what each metavariable bound. One of them is the
// literal, and a value with no punctuation reads as an identifier.
func TestSecretsRuleSymbolCarriesNoBoundValue(t *testing.T) {
	root := t.TempDir()
	value := sampleValue(6, 16)
	r := secretsResult(root, `client_secret = "`+value+`"`)
	r.Extra.Metavars = map[string]semgrepMetavar{
		"$KEY":   {AbstractContent: "client_secret"},
		"$VALUE": {AbstractContent: value},
	}
	ev, ok := mapResult(&r, root)
	if !ok {
		t.Fatal("the match was dropped")
	}
	assertNoWindow(t, "Symbol", ev.Symbol, value)
}

// Evidence and sink are free to change for a secrets finding because neither
// is part of its identity. Pin that, so the redaction cannot re-identify one.
func TestSecretsRuleIdentityReadsNeitherEvidenceNorSink(t *testing.T) {
	root := t.TempDir()
	r := secretsResult(root, `client_secret = "`+sampleValue(7, 16)+`"`)
	ev, _ := mapResult(&r, root)
	got := models.FingerprintIdentityComponents(ev.ToFinding())
	want := []string{
		"alg=" + models.FingerprintAlgorithm,
		"cat=secrets",
		"rule=python-hardcoded-secret-assignment",
		"file=app/settings.py",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("identity components = %v, want %v", got, want)
	}
}

// Every other category keeps its line and its sink byte for byte: the sink is
// that finding's identity, and a route path or a query is what a reader needs.
func TestOtherCategoriesKeepEvidenceAndSink(t *testing.T) {
	root := t.TempDir()
	for _, line := range []string{
		`@app.route("/api/v1/organizations/members")`,
		`cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)`,
		`return redirect("https://example.org/" + next_page)`,
	} {
		r := semgrepResult{
			CheckID: "flask-route-no-auth-decorator",
			Path:    filepath.Join(root, "app/views.py"),
			Start:   semgrepLineCol{Line: 2},
			Extra:   semgrepExtra{Lines: line, Severity: "WARNING", Message: "m", Metadata: map[string]interface{}{"category": "code"}},
		}
		ev, ok := mapResult(&r, root)
		if !ok {
			t.Fatal("the match was dropped")
		}
		if ev.Evidence != line {
			t.Errorf("Evidence = %q, want the line %q", ev.Evidence, line)
		}
		if want := maskStringLiterals(line); ev.Sink != want {
			t.Errorf("Sink = %q, want %q", ev.Sink, want)
		}
	}
}
