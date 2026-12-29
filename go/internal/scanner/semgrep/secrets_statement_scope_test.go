package semgrep

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/models"
)

// categoryResult is one match of rule `id` on `line`, with the rule's category.
func categoryResult(root, id, category, line string) semgrepResult {
	return semgrepResult{
		CheckID: id,
		Path:    filepath.Join(root, "app/tokens.py"),
		Start:   semgrepLineCol{Line: 7},
		Extra: semgrepExtra{
			Lines:    line,
			Severity: "WARNING",
			Message:  "Use a reviewed primitive.",
			Metadata: map[string]interface{}{"category": category},
		},
	}
}

// Five bundled rules carry the category `secrets` and name an operation: a
// weak hash, a legacy cipher, a generator that is not for tokens. The line they
// match holds no credential by the rule's own account, so it is published as
// any other rule's line is, and its sink keeps what tells two matches apart.
func TestOperationRuleOfCategorySecretsPublishesItsLineAsWritten(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct{ id, line string }{
		{"python-random-for-token-generation", `"OpenAI": lambda: 'sk-' + ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(48)),`},
		{"python-random-for-token-generation", `return "".join(random.choices("abcdefghijklmnop", k=32))`},
		{"python-random-token-assignment", `lambda: ''.join(random.choice(string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?") for _ in range(random.randint(12, 24))),`},
		{"python-md5-used-for-password", `digest = hashlib.md5(password.encode("utf-8")).hexdigest()`},
		{"python-sha1-used-for-password", `stored = hashlib.sha1((salt + password).encode("ascii")).hexdigest()`},
		{"python-legacy-cipher-import", `from Crypto.Cipher import DES  # "legacy" interop`},
	} {
		t.Run(tc.id+" "+tc.line[:12], func(t *testing.T) {
			r := categoryResult(root, tc.id, "secrets", tc.line)
			got, ok := mapResult(&r, root)
			if !ok {
				t.Fatal("the match was dropped")
			}
			// The same match under a category that never had the treatment is
			// what v3.8.3 published for it.
			plain := categoryResult(root, tc.id, "crypto", tc.line)
			want, ok := mapResult(&plain, root)
			if !ok {
				t.Fatal("the reference match was dropped")
			}
			if got.Evidence != tc.line {
				t.Errorf("Evidence is not the line as written:\n got %q\nwant %q", got.Evidence, tc.line)
			}
			if got.Evidence != want.Evidence || got.Sink != want.Sink || got.Symbol != want.Symbol {
				t.Errorf("published text differs from a rule of another category:\n evidence %q / %q\n sink     %q / %q\n symbol   %q / %q",
					got.Evidence, want.Evidence, got.Sink, want.Sink, got.Symbol, want.Symbol)
			}
			if got.Category != "secrets" {
				t.Errorf("Category = %q, want the rule's own", got.Category)
			}
		})
	}
}

// Every other rule of the category still publishes its statement with the
// literals replaced, a rule this file has never heard of included.
func TestStatementRuleOfCategorySecretsStillReplacesItsLiterals(t *testing.T) {
	root := t.TempDir()
	value := "login-" + sampleValue(21, 4) + "-do-not-log"
	for _, id := range []string{"python-hardcoded-secret-assignment", "python-slack-webhook-url-literal", "acme-internal-token-literal"} {
		r := categoryResult(root, id, "secrets", `client_secret = "`+value+`"`)
		ev, ok := mapResult(&r, root)
		if !ok {
			t.Fatalf("%s: the match was dropped", id)
		}
		assertNoWindow(t, id+" Evidence", ev.Evidence, value)
		assertNoWindow(t, id+" Sink", ev.Sink, value)
		if ev.Sink != `client_secret = "…"` {
			t.Errorf("%s: Sink = %q", id, ev.Sink)
		}
	}
}

// The sink is what tells two matches of one secrets rule in one file apart:
// their identity is the rule and the file. A literal that indexes a mapping is
// a name, as the variable beside it is, and stays unless it is shaped like a
// credential itself.
func TestSecretsRuleSinkKeepsTheNameALiteralIndexes(t *testing.T) {
	root := t.TempDir()
	token := sampleValue(31, 24)
	short := "pw-" + sampleValue(32, 5)

	sinkOf := func(line string) string {
		t.Helper()
		r := secretsResult(root, line)
		ev, ok := mapResult(&r, root)
		if !ok {
			t.Fatalf("the match was dropped: %s", line)
		}
		return ev.Sink
	}

	if a, b := sinkOf(`cfg["a"] = "`+short+`"`), sinkOf(`cfg["b"] = "`+short+`"`); a == b {
		t.Errorf("two assignments to different names publish one sink: %q", a)
	}

	for _, tc := range []struct{ name, line, want string }{
		{"an index name stays", `cfg["a"] = "` + short + `"`, `cfg["a"] = "…"`},
		{"a nested index, first line of a longer statement", `hostile["ssh_tunnel"]["private_key"] = (`, `hostile["ssh_tunnel"]["private_key"] = (`},
		{"one index name", `hostile["sqlalchemy_uri"] = (`, `hostile["sqlalchemy_uri"] = (`},
		{"single quotes and spaces inside the brackets", `cfg[ 'name' ] = "` + short + `"`, `cfg[ 'name' ] = "…"`},
		{"an index on a call", `load()["name"] = "` + short + `"`, `load()["name"] = "…"`},
		{"an index shaped like a credential", `tokens["` + token + `"] = "` + short + `"`, `tokens["…"] = "…"`},
		{"a list of one value is not an index", `passwords = ["` + short + `"]`, `passwords = ["…"]`},
		{"a list after a keyword is not an index", `return["` + short + `"]`, `return["…"]`},
		{"a list passed to a call is not an index", `rotate(["` + short + `"])`, `rotate(["…"])`},
		{"a value beside an index", `cfg["a"] = cfg["b"] or "` + short + `"`, `cfg["a"] = cfg["b"] or "…"`},
		{"an index that is not the whole subscript", `cfg["a" + suffix] = "` + short + `"`, `cfg["…" + suffix] = "…"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sinkOf(tc.line)
			if got != tc.want {
				t.Errorf("Sink = %q, want %q", got, tc.want)
			}
			assertNoWindow(t, "Sink", got, token)
			if strings.Contains(got, short) {
				t.Errorf("Sink carries the value: %q", got)
			}
		})
	}
}

// Evidence is what a reader sees, not what tells findings apart, and keeps the
// stricter rule: every literal on the statement is replaced, an index included.
func TestSecretsRuleEvidenceStillReplacesAnIndex(t *testing.T) {
	root := t.TempDir()
	short := "pw-" + sampleValue(33, 5)
	r := secretsResult(root, `cfg["region"] = "`+short+`"`)
	ev, ok := mapResult(&r, root)
	if !ok {
		t.Fatal("the match was dropped")
	}
	if strings.Contains(ev.Evidence, "region") || strings.Contains(ev.Evidence, short) {
		t.Errorf("Evidence carries a literal: %q", ev.Evidence)
	}
	if n := len(completeMarker.FindAllString(ev.Evidence, -1)); n != 2 {
		t.Errorf("Evidence carries %d marker(s), want 2: %q", n, ev.Evidence)
	}
}

// What a report stored by an earlier release holds for a secrets rule is the
// statement as written. Rendering it again publishes what a scan now does, and
// rendering that again changes nothing.
func TestStoredStatementTextIsPublishedAsAScanPublishesIt(t *testing.T) {
	root := t.TempDir()
	value := "login-" + sampleValue(41, 4) + "-do-not-log"
	long := sampleValue(42, 300)

	for _, line := range []string{
		`client_secret = "` + value + `"`,
		`cfg["client_secret"] = '` + value + `'`,
		`hostile["ssh_tunnel"]["private_key"] = (`,
		`password = "` + value + `"; token = "` + sampleValue(43, 20) + `"`,
	} {
		// What v3.8.3 stored: the line, and the line with credential-shaped
		// literals masked.
		storedEvidence, storedSink := line, maskStringLiterals(line)

		r := secretsResult(root, line)
		scan, ok := mapResult(&r, root)
		if !ok {
			t.Fatalf("the match was dropped: %s", line)
		}
		ev, sink := StoredStatementText(storedEvidence, storedSink)
		if ev != scan.Evidence || sink != scan.Sink {
			t.Errorf("a stored finding is published differently from a scanned one for %q:\n evidence %q / %q\n sink     %q / %q",
				line, ev, scan.Evidence, sink, scan.Sink)
		}
		if ev2, sink2 := StoredStatementText(ev, sink); ev2 != ev || sink2 != sink {
			t.Errorf("rendering a published finding again changed it:\n evidence %q -> %q\n sink     %q -> %q", ev, ev2, sink, sink2)
		}
	}

	// A line the earlier release cut: the literal does not close, and the
	// three dots of the cut are not part of it.
	cut := (`access_token = "` + long)[:evidenceMaxLen] + "..."
	ev, sink := StoredStatementText(cut, maskStringLiterals(cut))
	assertNoWindow(t, "Evidence", ev, long)
	assertNoWindow(t, "Sink", sink, long)
	if !strings.HasPrefix(ev, `access_token = "[REDACTED len=`) || !strings.HasSuffix(ev, "...") {
		t.Errorf("Evidence of a cut line = %q", ev)
	}
	if ev2, sink2 := StoredStatementText(ev, sink); ev2 != ev || sink2 != sink {
		t.Errorf("rendering a cut line again changed it:\n evidence %q -> %q\n sink     %q -> %q", ev, ev2, sink, sink2)
	}
}

// StatementRule says which findings carry a statement to publish that way: a
// Semgrep rule of category secrets that is not one of the operation rules.
func TestStatementRuleNamesTheRulesWhoseLineHoldsACredential(t *testing.T) {
	for _, tc := range []struct {
		tier     models.SourceTier
		category string
		id       string
		want     bool
	}{
		{models.TierSemgrepShim, "secrets", "python-hardcoded-secret-assignment", true},
		{models.TierSemgrepShim, "secrets", "python-pem-private-key-literal", true},
		{models.TierSemgrepShim, "secrets", "acme-internal-token-literal", true},
		{models.TierSemgrepShim, "secrets", "python-random-token-assignment", false},
		{models.TierSemgrepShim, "secrets", "python-random-for-token-generation", false},
		{models.TierSemgrepShim, "secrets", "python-md5-used-for-password", false},
		{models.TierSemgrepShim, "secrets", "python-sha1-used-for-password", false},
		{models.TierSemgrepShim, "secrets", "python-legacy-cipher-import", false},
		{models.TierSemgrepShim, "injection", "python-hardcoded-secret-assignment", false},
		{models.TierTreeSitter, "secrets", "python.ast/PY_HARDCODED_SECRET", false},
		{models.TierNativeGo, "secrets", "GO_WEAK_HASH_PASSWORD", false},
		{"", "secrets", "python-hardcoded-secret-assignment", false},
	} {
		if got := StatementRule(tc.tier, tc.category, tc.id); got != tc.want {
			t.Errorf("StatementRule(%q, %q, %q) = %v, want %v", tc.tier, tc.category, tc.id, got, tc.want)
		}
	}
}

// A long statement is cut after its literals are replaced, and the cut can
// fall inside the sink's mask. What is left of the mask is still the mask:
// rendering that finding again from a report leaves it as it is.
func TestSinkCutInsideItsMaskIsStableWhenRenderedAgain(t *testing.T) {
	root := t.TempDir()
	// 193 characters of name and " = " put the mask's opening quote at byte 196
	// and the cut at byte 200, between the mask's character and its closing quote.
	line := strings.Repeat("n", 193) + ` = "` + sampleValue(51, 12) + `"  # rotate this one every month`
	r := secretsResult(root, line)
	scan, ok := mapResult(&r, root)
	if !ok {
		t.Fatal("the match was dropped")
	}
	if !strings.HasSuffix(scan.Sink, `= "…...`) {
		t.Fatalf("the test line is not cut inside the mask: %q", scan.Sink)
	}
	ev, sink := StoredStatementText(scan.Evidence, scan.Sink)
	if ev != scan.Evidence || sink != scan.Sink {
		t.Errorf("rendering a cut finding again changed it:\n evidence %q -> %q\n sink     %q -> %q", scan.Evidence, ev, scan.Sink, sink)
	}
}
