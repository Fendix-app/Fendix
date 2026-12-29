package secrets

import (
	"strings"
	"testing"
	"time"
)

// RedactText is what another analyzer's finding passes its text through
// before it is published: whatever the scanner would redact on a line it read
// is redacted in that text too, and so are three forms the scanner reports no
// finding for but that carry a credential in a line of code.
//
// The values are joined at run time so no credential-shaped literal sits in
// this file.
func TestRedactTextRedactsACredentialInAnotherAnalyzersLine(t *testing.T) {
	pw, tok := "Vb7n"+"Q2xLm9Rt", "Hk4s"+"W8pZd3Fy"

	for _, tc := range []struct {
		name   string
		text   string
		values []string // must not survive, in whole or in part
		keep   []string // still readable for triage
	}{
		{
			name:   "a database URL in a call",
			text:   `engine = create_engine("postgresql://app:` + pw + `@db.internal/app")`,
			values: []string{pw},
			keep:   []string{"create_engine(", "@db.internal/app"},
		},
		{
			name:   "a credential in a database URL's query",
			text:   `conn = connect("postgres://app:` + pw + `@db/app?sslpassword=` + tok + `")`,
			values: []string{pw, tok},
			keep:   []string{"connect(", "sslpassword="},
		},
		{
			name:   "basic authentication in a curl command",
			text:   `subprocess.run("curl -u admin:` + pw + ` https://" + host, shell=True)`,
			values: []string{pw},
			keep:   []string{"curl -u admin:", "shell=True"},
		},
		{
			name:   "curl --user with an equals sign",
			text:   `os.system("curl --user=deploy:` + pw + ` -X POST " + url)`,
			values: []string{pw},
			keep:   []string{"curl --user=deploy:", "-X POST"},
		},
		{
			name:   "a password in the userinfo of any URL",
			text:   `requests.get("https://svc:` + pw + `@internal.example/api/" + path)`,
			values: []string{pw},
			keep:   []string{"https://svc:", "@internal.example/api/"},
		},
		{
			name:   "a credential in the query of any URL",
			text:   `return redirect("https://example.org/cb?access_token=` + tok + `&next=" + nxt)`,
			values: []string{tok},
			keep:   []string{"access_token=", "&next="},
		},
		{
			name:   "a password assignment",
			text:   `password = "` + pw + `"; cursor.execute(q % name)`,
			values: []string{pw},
			keep:   []string{"cursor.execute(q % name)"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactText(tc.text)
			for _, v := range tc.values {
				assertNoLeak(t, "the redacted text", got, v, 4)
			}
			for _, keep := range tc.keep {
				if !strings.Contains(got, keep) {
					t.Errorf("redaction lost %q: %q", keep, got)
				}
			}
			if len(Markers(got)) == 0 {
				t.Errorf("no marker stands for the credential: %q", got)
			}
		})
	}
}

// Text with no credential in it is returned as it was given: the pass must not
// cost a finding its evidence.
func TestRedactTextLeavesOtherTextAsWritten(t *testing.T) {
	for _, text := range []string{
		``,
		`cursor.execute("SELECT * FROM users WHERE id = " + uid)`,
		`subprocess.run(cmd, shell=True)`,
		`return redirect(request.args.get("next"))`,
		`requests.get("https://example.org/api/items?page=2&sort=name")`,
		`os.system("curl -s https://example.org/health")`,
		`user = "admin"; role = "owner"`,
		`eval(request.form["expr"])`,
		`@app.route("/admin/users/<int:user_id>")`,
		`url = "https://" + host + ":" + port + "@" + suffix`,
		`mail = "ops@example.org: on call"`,
	} {
		if got := RedactText(text); got != text {
			t.Errorf("RedactText(%q) = %q, want it unchanged", text, got)
		}
	}
}

// A marker that is already in the text stands for a value that is gone. It is
// neither read as a value nor wrapped in a second marker.
func TestRedactTextLeavesAMarkerAlone(t *testing.T) {
	pw := "Vb7n" + "Q2xLm9Rt"
	marker := RedactValue(pw)
	for _, text := range []string{
		`password = "` + marker + `"`,
		`dsn = "mysql://svc:` + marker + `@db.internal/app"`,
		`client_secret = "` + marker + `"  # rotate`,
	} {
		got := RedactText(text)
		if got != text {
			t.Errorf("RedactText(%q) = %q, want it unchanged", text, got)
		}
	}

	// A second credential beside a marker is still redacted, and the marker stays whole.
	tok := "Hk4s" + "W8pZd3Fy"
	text := `dsn = "mysql://svc:` + marker + `@db/app?sslpassword=` + tok + `"`
	got := RedactText(text)
	assertNoLeak(t, "the redacted text", got, tok, 4)
	if !strings.Contains(got, marker) {
		t.Errorf("the marker that was there is gone: %q", got)
	}
	if n := len(markerRE.FindAllString(got, -1)); n != 2 {
		t.Errorf("want two whole markers, got %d: %q", n, got)
	}
}

// Text longer than the scanner's window is read in overlapping windows, so a
// credential far into it, and one that a window boundary divides, are both
// replaced, and the cost stays in proportion to the length.
func TestRedactTextReadsTextLongerThanAWindow(t *testing.T) {
	pw, far := "Vb7n"+"Q2xLm9Rt", "Hk4s"+"W8pZd3Fy"
	step := lineWindowBytes - lineWindowOverlap
	at := `connect("postgresql://app:` + pw + `@db.internal/app") `
	end := `connect("mysql://svc:` + far + `@db.internal/app")`
	// The first credential starts 10 bytes before the second window does.
	lead := strings.Repeat("x = compute(y) ", step/15+1)[:step-len(`connect("postgresql://app:`)-10]
	text := lead + at + strings.Repeat("x = compute(y) ", 3*lineWindowBytes/15) + end
	if len(text) < 3*lineWindowBytes {
		t.Fatalf("text is %d bytes, want over three windows", len(text))
	}

	start := time.Now()
	got := RedactText(text)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("RedactText took %v on %d bytes", d, len(text))
	}
	for _, v := range []string{pw, far} {
		if strings.Contains(got, v[:4]) || strings.Contains(got, v[4:]) {
			t.Errorf("%q survives in the long text", v)
		}
	}
	if !strings.Contains(got, "@db.internal/app") || !strings.HasPrefix(got, "x = compute(y) ") {
		t.Errorf("the text around the credentials was lost")
	}
}
