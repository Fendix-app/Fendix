package secrets

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A JDBC connection string carries its credentials as properties, and
// `password=` is one of several. A property named for a credential
// (sslpassword=, token=, a key-store password) is redacted like the password,
// wherever it stands: after the password the rule matched, or before it.
//
// The values are joined at run time so no connection string with a credential
// in it sits in this file as one literal.
func TestJDBCPropertiesNamedForACredentialAreRedacted(t *testing.T) {
	first, second, third := "First"+"7Pw11", "Other"+"8Pw22", "Third"+"9Pw33"

	cases := []struct {
		name   string
		file   string
		line   string
		values []string // each is exactly one redacted span of the line
		keep   []string // still readable for triage
	}{
		{
			name:   "an ssl password after the password",
			file:   "A.java",
			line:   `String a = "jdbc:mysql://h.internal/app?password=` + first + `&sslpassword=` + second + `";`,
			values: []string{first, second},
		},
		{
			name:   "an ssl password before the password",
			file:   "B.java",
			line:   `String a = "jdbc:mysql://h.internal/app?sslpassword=` + second + `&user=u&password=` + first + `";`,
			values: []string{first, second},
			keep:   []string{"user=u"},
		},
		{
			name:   "a key-store password",
			file:   "C.java",
			line:   `String a = "jdbc:mysql://h.internal/a?password=` + first + `&trustCertificateKeyStorePassword=` + second + `&useSSL=true";`,
			values: []string{first, second},
			keep:   []string{"useSSL=true"},
		},
		{
			name:   "a token",
			file:   "D.java",
			line:   `String a = "jdbc:postgresql://h.internal/a?user=u&password=` + first + `&token=` + second + `";`,
			values: []string{first, second},
			keep:   []string{"user=u"},
		},
		{
			name:   "SQL Server properties",
			file:   "E.java",
			line:   `String a = "jdbc:sqlserver://h:1433;databaseName=a;user=u;password=` + first + `;trustStorePassword=` + second + `;encrypt=true";`,
			values: []string{first, second},
			keep:   []string{"databaseName=a", "user=u"},
		},
		{
			name:   "one before and one after",
			file:   "F.java",
			line:   `String a = "jdbc:postgresql://h/a?sslpassword=` + second + `&password=` + first + `&passphrase=` + third + `";`,
			values: []string{first, second, third},
		},
		{
			name:   "XML attribute with &amp; delimiters",
			file:   "context.xml",
			line:   `<Resource url="jdbc:mysql://h/app?user=u&amp;password=` + first + `&amp;sslpassword=` + second + `&amp;ssl=true"/>`,
			values: []string{first, second},
			keep:   []string{"ssl=true"},
		},
		{
			name:   "an unquoted properties line",
			file:   "app.properties",
			line:   `u=jdbc:postgresql://h.internal/a?user=u&password=` + first + `&token=` + second,
			values: []string{first, second},
			keep:   []string{"user=u"},
		},
		{
			name:   "a path to a key file and a lookup are not credentials",
			file:   "G.java",
			line:   `String a = "jdbc:postgresql://h/a?sslkey=/etc/client.pem&sslpassword=${SSL_PASSWORD}&password=` + first + `";`,
			values: []string{first},
			keep:   []string{"sslkey=/etc/client.pem", "sslpassword=${SSL_PASSWORD}"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, tc.file, tc.line+"\n")
			fs, err := Scan(context.Background(), dir)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			var db int
			for _, f := range fs {
				for _, v := range tc.values {
					assertNoLeak(t, f.ID+" evidence", f.Evidence, v, 4)
				}
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					db++
				}
			}
			if db != 1 {
				t.Fatalf("want one SEC-DB_CONNECTION_STRING finding, got %d of %v", db, idsFound(fs))
			}

			// The spans are what the redaction replaces; the evidence window
			// is 120 characters and may not reach the end of a long line.
			matches := make([][][]int, len(patterns))
			for i := range patterns {
				matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(tc.line, -1)
			}
			redacted, _ := redactSpans(tc.line, lineSecretSpans(newLineIndex(tc.line), patterns, matches))
			got := map[string]bool{}
			for _, sp := range lineSecretSpans(newLineIndex(tc.line), patterns, matches) {
				got[tc.line[sp[0]:sp[1]]] = true
			}
			for _, v := range tc.values {
				if !got[v] {
					t.Errorf("credential %q is not one redacted span; spans: %q", v, keys(got))
				}
			}
			for _, keep := range tc.keep {
				if !strings.Contains(redacted, keep) {
					t.Errorf("redaction lost %q: %q", keep, redacted)
				}
			}
		})
	}
}

// The further properties change what is redacted and nothing else: the match,
// the rule, the identifier and the finding's own marker are those of the
// password the rule matched.
func TestJDBCFurtherCredentialsKeepDetectionAndIdentity(t *testing.T) {
	first, second := "First"+"7Pw11", "Other"+"8Pw22"
	line := `String DB_URL = "jdbc:postgresql://h/a?sslpassword=` + second + `&user=u&password=` + first + `";`
	got := dbConnectionFindings(t, "Db.java", line)
	if len(got) != 1 {
		t.Fatalf("want one finding, got %d", len(got))
	}
	if got[0].RuleID != "secrets/DB_CONNECTION_STRING" {
		t.Errorf("rule id moved: %q", got[0].RuleID)
	}
	if got[0].Secret == nil || got[0].Secret.Identifier != "DB_URL" {
		t.Errorf("identifier moved: %+v", got[0].Secret)
	}
	if want := RedactValue(first); !strings.Contains(got[0].Evidence, want) {
		t.Errorf("the matched password's marker %s is not in %q", want, got[0].Evidence)
	}

	// A connection string with no password property is still not this rule's
	// to report, whatever else it carries.
	if got := dbConnectionFindings(t, "application.yml", `url: jdbc:postgresql://h/app?user=app&sslmode=require`); len(got) != 0 {
		t.Errorf("a URL with no credential fired %d findings", len(got))
	}
}

// Several connection strings on one line are each read once, and none of
// their credentials is left out: one that an earlier connection string reached
// is not read again, and one it did not reach is read from its own start.
func TestSeveralJDBCStringsOnOneLineAreEachRedacted(t *testing.T) {
	p1, t1, p2, t2 := "First"+"7Pw11", "Other"+"8Pw22", "Third"+"9Pw33", "Fourth"+"6Pw44"

	cases := []struct {
		name   string
		line   string
		values []string // none may be readable after redaction
		spans  []string // each is exactly one redacted span of the line
		keep   []string
	}{
		{
			name:   "two string literals",
			line:   `List.of("jdbc:mysql://h1/a?password=` + p1 + `&token=` + t1 + `", "jdbc:mysql://h2/b?sslpassword=` + t2 + `&password=` + p2 + `");`,
			values: []string{p1, t1, p2, t2},
			spans:  []string{p1, t1, p2, t2},
			keep:   []string{"jdbc:mysql://h1/a", "jdbc:mysql://h2/b"},
		},
		{
			name:   "no literal, a comma between them",
			line:   `urls=jdbc:mysql://h1/a?password=` + p1 + `&token=` + t1 + `,jdbc:mysql://h2/b?password=` + p2 + `&sslpassword=` + t2,
			values: []string{p1, t1, p2, t2},
			keep:   []string{"jdbc:mysql://h1/a"},
		},
		{
			name:   "no literal, a space between them",
			line:   `urls=jdbc:mysql://h1/a?password=` + p1 + `&token=` + t1 + ` jdbc:mysql://h2/b?sslpassword=` + t2 + `&password=` + p2,
			values: []string{p1, t1, p2, t2},
			spans:  []string{p1, t1, p2, t2},
			keep:   []string{"jdbc:mysql://h1/a", "jdbc:mysql://h2/b"},
		},
		{
			name:   "the second has no password of its own",
			line:   `urls=jdbc:mysql://h1/a?password=` + p1 + `&x=1,jdbc:mysql://h2/b?token=` + t2 + `&y=2`,
			values: []string{p1, t2},
			keep:   []string{"jdbc:mysql://h1/a", "y=2"},
		},
		{
			// What a window that starts inside a string literal looks like:
			// its literals are the text between the real ones.
			name:   "quotes read inside out",
			line:   `", "jdbc:mysql://h1/a?password=` + p1 + `&token=` + t1 + `", "jdbc:mysql://h2/b?sslpassword=` + t2 + `&password=` + p2 + `"`,
			values: []string{p1, t1, p2, t2},
			keep:   []string{"jdbc:mysql://h1/a"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := make([][][]int, len(patterns))
			for i := range patterns {
				matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(tc.line, -1)
			}
			spans := lineSecretSpans(newLineIndex(tc.line), patterns, matches)
			redacted, _ := redactSpans(tc.line, spans)
			for _, v := range tc.values {
				assertNoLeak(t, "the redacted line", redacted, v, 4)
			}
			got := map[string]bool{}
			for _, sp := range spans {
				got[tc.line[sp[0]:sp[1]]] = true
			}
			for _, v := range tc.spans {
				if !got[v] {
					t.Errorf("credential %q is not one redacted span; spans: %q", v, keys(got))
				}
			}
			for _, keep := range tc.keep {
				if !strings.Contains(redacted, keep) {
					t.Errorf("redaction lost %q: %q", keep, redacted)
				}
			}
		})
	}
}

// A line of thousands of JDBC connection strings costs what it costs when
// whitespace separates them and no string literal holds them, which is where
// each connection string ends within a few bytes. The further properties of a
// connection string are looked for up to its end, and nothing but whitespace
// ends one that sits in no literal, so each match read on to the end of the
// window: a window cost its matches times its bytes, and 200 KB of
// comma-separated URLs took ten times what they took before their further
// properties were read. A window that starts inside a literal sees quoted URLs
// the same way, with spaces between them or not. The bound is loose on
// purpose, and the best of three runs is taken.
func TestLineOfJDBCStringsCostsNoMoreWithoutWhitespace(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	line := func(quote, sep, tail string) string {
		var b strings.Builder
		for i := 0; b.Len() < 200_000; i++ {
			fmt.Fprintf(&b, `%sjdbc:mysql://h.invalid/db?user=u&password=pw%08d%s%s%s`, quote, i, tail, quote, sep)
		}
		b.WriteString("\n")
		return b.String()
	}
	best := func(content string) time.Duration {
		min := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			s := time.Now()
			scanOne(t, "data.txt", content)
			if d := time.Since(s); d < min {
				min = d
			}
		}
		return min
	}
	for _, tail := range []string{"&useSSL=true", "&sslpassword=x9y8z7w6&token=t1u2v3w4"} {
		spaced := best(line("", " ", tail))
		for _, c := range []struct{ name, quote, sep string }{
			{"bare, commas", "", ","},
			{"quoted, commas", `"`, ","},
			{"quoted, spaces", `"`, " "},
		} {
			got := best(line(c.quote, c.sep, tail))
			t.Logf("%s, %s: %v (bare, spaces: %v)", tail, c.name, got, spaced)
			if got > 6*spaced+200*time.Millisecond {
				t.Errorf("%s, %s: 200 KB of URLs took %v, and %v bare with spaces between them", tail, c.name, got, spaced)
			}
		}
	}
}
