package engine

import (
	"strings"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// storedFinding is a finding as a report holds it: its identity already
// stamped, its text as the release that wrote the report published it.
func storedFinding(ruleID, category string, tier models.SourceTier, evidence, sink string) models.Finding {
	where := "app/settings.py:4"
	fp := strings.Repeat("9c", 20)
	return models.Finding{
		ID: "SEC-001", RuleID: ruleID, Title: "Finding of " + ruleID, Severity: models.SeverityHigh,
		Source: models.SourceWhitebox, Category: category, SourceTier: tier, Endpoint: where, Line: &where,
		Evidence: evidence, Sink: sink, Confidence: models.ConfidenceHigh,
		Fingerprint: fp, Occurrences: []models.Occurrence{{Endpoint: where, Fingerprint: fp}},
	}
}

// mixedValue is a value of n characters with an upper-case letter, a
// lower-case letter and a digit, built at run time so that no credential-shaped
// literal sits in this file.
func mixedValue(seed, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	x := uint32(seed)*2654435761 + 7
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = alphabet[(x>>16)%uint32(len(alphabet))]
	}
	b[0], b[1], b[2] = 'k', 'Q', '7'
	return string(b)
}

// A report an earlier release wrote holds the statement a Semgrep secrets rule
// matched as it was written. Published again it carries what a scan now
// publishes for that statement: every literal replaced in the evidence, and in
// the sink every literal but a name that indexes a mapping. Its identity is
// the stored one.
func TestStoredSecretsRuleStatementIsPublishedWithoutItsLiterals(t *testing.T) {
	value := "login-" + mixedValue(1, 4) + "-do-not-log" // no run a shape test would mask
	token := mixedValue(2, 24)

	plain := `client_secret = "` + value + `"`
	indexed := `cfg["client_secret"] = '` + value + `'`
	pair := `password = "` + value + `"; token = "` + token + `"`

	in := []models.Finding{
		storedFinding("python-hardcoded-secret-assignment", "secrets", models.TierSemgrepShim, plain, plain),
		storedFinding("python-hardcoded-secret-assignment", "secrets", models.TierSemgrepShim, indexed, indexed),
		// v3.8.3 masked the token-shaped literal in the sink and left the other.
		storedFinding("acme-internal-token-literal", "secrets", models.TierSemgrepShim, pair, `password = "`+value+`"; token = "…"`),
	}
	want := []struct{ evidence, sink string }{
		{`client_secret = "` + secrets.RedactValue(value) + `"`, `client_secret = "…"`},
		{`cfg["` + secrets.RedactValue("client_secret") + `"] = '` + secrets.RedactValue(value) + `'`, `cfg["client_secret"] = "…"`},
		{`password = "` + secrets.RedactValue(value) + `"; token = "` + secrets.RedactValue(token) + `"`, `password = "…"; token = "…"`},
	}

	out := redactPublishedText(in)
	for i, f := range out {
		if f.Evidence != want[i].evidence {
			t.Errorf("finding %d evidence:\n got %q\nwant %q", i, f.Evidence, want[i].evidence)
		}
		if f.Sink != want[i].sink {
			t.Errorf("finding %d sink:\n got %q\nwant %q", i, f.Sink, want[i].sink)
		}
		ptNoWindow(t, "published text", ptText(f), value)
		ptNoWindow(t, "published text", ptText(f), token)
		if f.Fingerprint != in[i].Fingerprint || len(f.Occurrences) != 1 || f.Occurrences[0] != in[i].Occurrences[0] {
			t.Errorf("finding %d: identity changed: %s %+v", i, f.Fingerprint, f.Occurrences)
		}
	}
	if in[0].Evidence != plain {
		t.Error("the stored finding was rewritten in place")
	}
}

// Not every finding of category secrets is a statement that holds a
// credential. The five operation rules, another analyzer's finding and a
// result with no analyzer recorded keep their text.
func TestStoredFindingThatIsNotASecretsStatementKeepsItsLiterals(t *testing.T) {
	alphabet := `lambda: ''.join(random.choice(string.ascii_letters + "!@#$%^&*()_+-=") for _ in range(24)),`
	region := `cfg["region"] = "eu-west-1"`
	in := []models.Finding{
		storedFinding("python-random-token-assignment", "secrets", models.TierSemgrepShim, alphabet, alphabet),
		storedFinding("python-random-for-token-generation", "secrets", models.TierSemgrepShim, `"OpenAI": lambda: 'sk-' + ''.join(pick() for _ in range(48)),`, `"OpenAI": lambda: 'sk-' + ''.join(pick() for _ in range(48)),`),
		storedFinding("python-md5-used-for-password", "secrets", models.TierSemgrepShim, `digest = hashlib.md5(password.encode("utf-8"))`, `digest = hashlib.md5(password.encode("utf-8"))`),
		storedFinding("python.ast/PY_WEAK_HASH", "secrets", models.TierTreeSitter, region, region),
		storedFinding("GO_WEAK_HASH_PASSWORD", "secrets", models.TierNativeGo, `h := md5.Sum([]byte("salt" + pw))`, `md5.Sum([]byte("salt" + pw))`),
		storedFinding("python-hardcoded-secret-assignment", "secrets", "", region, region),
		storedFinding("python-flask-debug", "config", models.TierSemgrepShim, `app.run(host="0.0.0.0", debug=True)`, `app.run(host="0.0.0.0", debug=True)`),
	}
	out := redactPublishedText(in)
	for i := range in {
		if out[i].Evidence != in[i].Evidence || out[i].Sink != in[i].Sink {
			t.Errorf("%s (%s): text changed:\n evidence %q -> %q\n sink     %q -> %q",
				in[i].RuleID, in[i].SourceTier, in[i].Evidence, out[i].Evidence, in[i].Sink, out[i].Sink)
		}
	}
}

// The secrets scanner's own evidence, as an earlier release stored it, can hold
// a credential beside the one its rule matched. Published again it carries
// what a scan now publishes: the other credential replaced, the marker that
// was there untouched.
func TestStoredSecretsScannerEvidenceLosesTheCredentialBesideItsMatch(t *testing.T) {
	keyID := secrets.RedactValue("AKIA" + strings.ToUpper(mixedValue(3, 16)))
	awsSecret := mixedValue(4, 40)
	gcp := mixedValue(5, 13)
	other := mixedValue(6, 11)
	pw := secrets.RedactValue(mixedValue(7, 11))

	cases := []struct {
		name     string
		ruleID   string
		evidence string
		gone     string
		keeps    []string
	}{
		{"the secret half of an AWS pair", "secrets/AWS_ACCESS_KEY",
			`AWS_KEYS = ("` + keyID + `", "` + awsSecret + `")`, awsSecret, []string{keyID, `AWS_KEYS = ("`}},
		{"a service-account private_key that is no PEM block", "secrets/GCP_SERVICE_ACCOUNT",
			`blob = '{"type": "service_account", "private_key": "` + gcp + `"}'`, gcp, []string{`"type": "service_account"`, `"private_key": "`}},
		{"another credential in a JDBC URL's query", "secrets/DB_CONNECTION_STRING",
			`u=jdbc:postgresql://h.internal/a?user=u&password=` + pw + `&token=` + other, other, []string{pw, "jdbc:postgresql://h.internal/a?user=u&password=", "&token="}},
		{"a password in a URL of a scheme the scanner has no rule for", "secrets/HARDCODED_PASSWORD",
			`DB_PASSWORD = "` + pw + `"  # was https://svc:` + other + `@old.example/`, other, []string{pw, `DB_PASSWORD = "`, "# was https://svc:", "@old.example/"}},
		{"another credential among a JDBC URL's properties", "secrets/DB_CONNECTION_STRING",
			`url=jdbc:sqlserver://h.internal:1433;databaseName=a;user=u;password=` + pw + `;trustStorePassword=` + other, other, []string{pw, ";databaseName=a;user=u;password=", ";trustStorePassword="}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := []models.Finding{storedFinding(tc.ruleID, "secrets", "", tc.evidence, "")}
			out := redactPublishedText(in)
			ptNoWindow(t, "evidence", out[0].Evidence, tc.gone)
			for _, k := range tc.keeps {
				if !strings.Contains(out[0].Evidence, k) {
					t.Errorf("evidence lost %q: %q", k, out[0].Evidence)
				}
			}
			if !strings.Contains(out[0].Evidence, secrets.RedactValue(tc.gone)) {
				t.Errorf("evidence does not carry the value's marker: %q", out[0].Evidence)
			}
			if out[0].Fingerprint != in[0].Fingerprint || out[0].Occurrences[0] != in[0].Occurrences[0] {
				t.Errorf("identity changed: %s", out[0].Fingerprint)
			}
		})
	}
}

// Evidence of the secrets scanner that holds nothing more than its marker is
// published as stored. The 40-character rule is the AWS pair's alone, and a
// digest beside a key id is not the pair's secret.
func TestStoredSecretsScannerEvidenceWithNothingBesideItsMatchIsKept(t *testing.T) {
	marker := secrets.RedactValue(mixedValue(8, 20))
	digest := strings.Repeat("0a1b2c3d4e", 4) // 40 hex characters: a commit, not a secret
	blob := mixedValue(9, 40)
	for _, f := range []models.Finding{
		storedFinding("secrets/GENERIC_PASSWORD", "secrets", "", `password = "`+marker+`"  # rotate monthly`, ""),
		storedFinding("secrets/AWS_ACCESS_KEY", "secrets", "", `AWS_KEY = "`+marker+`"  # deployed at `+digest, ""),
		storedFinding("secrets/DB_CONNECTION_STRING", "secrets", "", `dsn = "postgres://app:`+marker+`@db/app"  # etag `+blob, ""),
		storedFinding("secrets/PRIVATE_KEY", "secrets", "", `    "private_key": "-----BEGIN PRIVATE KEY-----`+marker, ""),
		storedFinding("secrets/PRIVATE_KEY", "secrets", "", `        return """-----BEGIN OPENSSH PRIVATE KEY-----`, ""),
		storedFinding("secrets/GCP_SERVICE_ACCOUNT", "secrets", "", `{"type": "service_account", "private_key_id": "`+marker+`", "private_key": "-----BEGIN PRIVATE KEY-----`+marker, ""),
	} {
		out := redactPublishedText([]models.Finding{f})
		if out[0].Evidence != f.Evidence {
			t.Errorf("%s: evidence changed:\n was %q\n now %q", f.RuleID, f.Evidence, out[0].Evidence)
		}
	}
}

// Publishing is stable: what it returns, published again, is returned as it
// was given. A report this release wrote passes through `fendix report`
// unchanged, however many times.
func TestPublishedTextIsStableWhenPublishedAgain(t *testing.T) {
	value := "login-" + mixedValue(11, 4) + "-do-not-log"
	key := mixedValue(12, 16)
	keyID := secrets.RedactValue("AKIA" + strings.ToUpper(mixedValue(13, 16)))
	stmt := `cfg["client_secret"] = "` + value + `"`
	cut := (`access_token = "` + mixedValue(14, 300))[:200] + "..."
	jwtLine := `return jwt.decode(token, "` + key + `", options={"verify_signature": False})`

	in := []models.Finding{
		storedFinding("python-hardcoded-secret-assignment", "secrets", models.TierSemgrepShim, stmt, stmt),
		storedFinding("python-pem-private-key-literal", "secrets", models.TierSemgrepShim, cut, cut),
		storedFinding("python-pem-private-key-literal", "secrets", models.TierSemgrepShim, `hostile["ssh_tunnel"]["private_key"] = (`, `hostile["ssh_tunnel"]["private_key"] = (`),
		storedFinding("python.ast/PY_JWT_WEAK", "auth_bypass", models.TierTreeSitter, jwtLine, jwtLine),
		storedFinding("secrets/AWS_ACCESS_KEY", "secrets", "", `AWS_KEYS = ("`+keyID+`", "`+mixedValue(15, 40)+`")`, ""),
	}
	once := redactPublishedText(in)
	for i := range in {
		if once[i].Evidence == in[i].Evidence && i != 2 {
			t.Fatalf("finding %d was not changed by the first pass: %q", i, in[i].Evidence)
		}
	}
	again := redactPublishedText(once)
	for i := range once {
		if again[i].Evidence != once[i].Evidence || again[i].Sink != once[i].Sink {
			t.Errorf("%s: publishing again changed it:\n evidence %q -> %q\n sink     %q -> %q",
				once[i].RuleID, once[i].Evidence, again[i].Evidence, once[i].Sink, again[i].Sink)
		}
	}
	if &again[0] != &once[0] {
		t.Error("a second pass copied findings it had nothing to change in")
	}
	// The third finding's sink never held a credential and is the stored one.
	if once[2].Sink != in[2].Sink {
		t.Errorf("a sink of index names changed: %q -> %q", in[2].Sink, once[2].Sink)
	}
}
