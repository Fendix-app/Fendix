package secrets

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPythonCredentialContext(t *testing.T) {
	const scheme = "postgres://user:"
	const prefix = "url = f\"" + scheme
	const end = "@db.invalid/app\""
	const db = "SEC-DB_CONNECTION_STRING"
	const password = "SEC-HARDCODED_PASSWORD"
	const sample = "fixture" + "-credential"
	for _, tc := range []struct {
		name, file, line, id string
		count                int
	}{
		{"field", "settings.py", prefix + "{password}" + end, db, 0},
		{"comment", "settings.py", "# " + prefix + "{password}" + end, db, 1},
		{"lookup", "settings.py", prefix + "{env['DATABASE_PASSWORD']}" + end, db, 0},
		{"ordinary string", "settings.py", "url = \"" + scheme + "{password}" + end, db, 1},
		{"escaped braces", "settings.py", prefix + "{{password}}" + end, db, 1},
		{"literal suffix", "settings.py", prefix + "{password}-extra" + end, db, 1},
		{"quoted constant", "settings.py", prefix + "{'literal'}" + end, db, 1},
		{"non python", "settings.txt", prefix + "{password}" + end, db, 1},
		{"neighbor", "settings.py", prefix + "{password}" + end + "; other = \"" + scheme + sample + end, db, 1},
		{"schema gloss", "api.py", "# (AccountPassword: \"Normalize Unicode before validating the length\"), documented here", password, 0},
		{"unrelated phrase", "api.py", "# (AccountPassword: \"alpha bravo charlie delta\")", password, 1},
		{"assignment", "api.py", "AccountPassword = \"" + sample + "\"", password, 1},
		{"credential comment", "api.py", "# password: \"" + sample + "\"", password, 1},
		{"compound assignment", "api.py", "class Login:\n    AccountPassword: \"" + sample + "\"", password, 1},
		{"same line", "api.py", "# (AccountPassword: \"Normalize Unicode before validating the length\") password=\"" + sample + "\"", password, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			writeFile(t, d, tc.file, tc.line+"\n")
			got, err := Scan(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, f := range got {
				if f.ID == tc.id {
					count++
				}
				if strings.Contains(f.Evidence, sample) {
					t.Error("credential appears unredacted")
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
}

// A URL whose password slot is a replacement field is dropped only when the
// file shows no literal credential for it: none elsewhere in the URL, and none
// assigned to the name the field reads.
func TestPythonDatabaseURLFieldKeepsLiteralCredentials(t *testing.T) {
	const sample = "fixture" + "-credential"
	const url = "url = f\"postgres://user:{password}@db.invalid/app"
	const lookup = "url = f\"postgres://user:{env['DATABASE_PASSWORD']}@db.invalid/app\"\n"
	for _, tc := range []struct {
		name, body string
		count      int
	}{
		{"query secret", url + "?sslpassword=" + sample + "\"\n", 1},
		{"later query secret", url + "?sslmode=require&sslpassword=" + sample + "\"\n", 1},
		{"query token", url + "?authMechanismProperties=AWS_SESSION_TOKEN:" + sample + "\"\n", 1},
		{"query secret with a field in it", url + "?sslpassword={ssl}-" + sample + "\"\n", 1},
		{"query secret past the scan", url + "?sslcert={env['CERT']}&options=" + strings.Repeat("x", connectionURLScan) + "&sslpassword=" + sample + "\"\n", 1},
		{"query field", url + "?sslpassword={ssl}\"\n", 0},
		{"query lookup", url + "?sslpassword={env['SSL_PASSWORD']}\"\n", 0},
		{"query options", url + "?sslmode=require&sslkey=/certs/client.pem\"\n", 0},

		{"assigned before", "password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"assigned after", "def build():\n    " + url + "\"\n\npassword = '" + sample + "'\n", 1},
		{"annotated", "password: str = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"parameter default", "def build(host, password=\"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"parameter after an annotated one", "def build(host: str, password=\"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"annotated parameters", "def build(host: str, password: str = \"" + sample + "\"):\n    " + url + "\"\n", 1},
		{"generic annotation", "password: Annotated[Optional[str], 'db'] = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"union annotation", "password: str | None = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"one-line branch", "if debug: password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"chained", "password = fallback = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"unpacked", "password, user = \"" + sample + "\", \"app\"\n" + url + "\"\n", 1},
		{"chained with an attribute", "password = self.password = \"" + sample + "\"\n" + url + "\"\n", 1},
		{"unpacked second", "user, password = load(), \"" + sample + "\"\n" + url + "\"\n", 1},
		{"mapping entry", "env = {'DATABASE_PASSWORD': '" + sample + "'}\n" + lookup, 1},
		{"mapping assignment", "env['DATABASE_PASSWORD'] = '" + sample + "'\n" + lookup, 1},

		{"environment", "password = os.environ[\"DB_PASSWORD\"]\n" + url + "\"\n", 0},
		{"empty default", "password = \"\"\n" + url + "\"\n", 0},
		{"comparison", "if password == \"" + sample + "\":\n    pass\n" + url + "\"\n", 0},
		{"another field", "password = f\"{vault_value}\"\n" + url + "\"\n", 0},
		{"mapping entry for a variable", "errors = {'password': 'This field is required'}\n" + url + "\"\n", 0},
		{"variable for a mapping entry", "DATABASE_PASSWORD = 'name of the setting'\n" + lookup, 0},
		{"another name", "label_for_password = \"" + sample + "\"\n" + url + "\"\n", 0},
		{"wrapped arguments before a literal one", "engine = build(\n    user, password, driver=\"" + sample + "\"\n)\n" + url + "\"\n", 0},
		{"unpacked from a call", "user, password = load(client, \"prod\")\n" + url + "\"\n", 0},
		{"unpacked from lookups", "user, password = cfg[\"user\"], cfg[\"password\"]\n" + url + "\"\n", 0},
		{"tested on a one-line branch", "if password: driver = \"" + sample + "\"\n" + url + "\"\n", 0},
		{"argument before a literal one", "engine = build(password, driver=\"" + sample + "\")\n" + url + "\"\n", 0},
		{"attribute", "form.password = \"" + sample + "\"\n" + url + "\"\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			writeFile(t, d, "settings.py", tc.body)
			got, err := Scan(context.Background(), d)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, f := range got {
				if f.ID == "SEC-DB_CONNECTION_STRING" {
					count++
				}
				if strings.Contains(f.Evidence, sample) {
					t.Errorf("credential appears unredacted: %s", f.Evidence)
				}
			}
			if count != tc.count {
				t.Fatalf("got %d matches, want %d", count, tc.count)
			}
		})
	}
}

// A credential in the query of a userinfo URL is part of the match, so it is
// redacted like the password, in any kind of file.
func TestConnectionStringQueryCredentialRedacted(t *testing.T) {
	const first, second = "first" + "-credential", "second" + "-credential"
	const line = "db.url=postgres://user:" + first + "@db.invalid/app?sslmode=require&sslpassword=" + second + "&connect_timeout=10"
	d := t.TempDir()
	writeFile(t, d, "app.properties", line+"\n")
	got, err := Scan(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	ev := got[0].Evidence
	if strings.Contains(ev, first) || strings.Contains(ev, second) {
		t.Errorf("credential appears unredacted: %s", ev)
	}
	if keep := "@db.invalid/app?sslmode=require&sslpassword=["; !strings.Contains(ev, keep) {
		t.Errorf("evidence lost %q: %s", keep, ev)
	}

	// A ; or & that starts no property is part of the credential, as in a JDBC
	// password.
	for _, tail := range []string{";rest-of-it", "&rest-of-it", ";rest-of-it&connect_timeout=10"} {
		d := t.TempDir()
		writeFile(t, d, "app.properties", "u=redis://a:"+first+"@h.invalid/?sslpassword="+second+tail+"\n")
		got, err := Scan(context.Background(), d)
		if err != nil || len(got) != 1 {
			t.Fatalf("got %d findings, %v; want 1", len(got), err)
		}
		if ev := got[0].Evidence; strings.Contains(ev, "rest-of-it") {
			t.Errorf("part of the credential appears unredacted: %s", ev)
		}
	}

	// Only the values are redacted: the property after one stays readable.
	spans := queryCredentialSpans(line, strings.IndexByte(line, '@'), len(line))
	if len(spans) != 1 || line[spans[0][0]:spans[0][1]] != second {
		t.Errorf("spans = %v, want the sslpassword value only", spans)
	}

	// The rule's match stops at the first quote. In a URL that opens a string
	// literal, a quote of the other kind and an escaped quote are part of the
	// credential, and the literal's own closing quote ends it.
	for _, tc := range []struct{ file, text string }{
		{"app.properties", "url=\"redis://a:" + first + "@h.invalid/?sslpassword=it's-" + second + "\"\n"},
		{"app.properties", "url='redis://a:" + first + "@h.invalid/?sslpassword=say-\"" + second + "\"'\n"},
		{"settings.py", "URL = \"redis://a:" + first + "@h.invalid/?sslpassword=a\\\"" + second + "\"\n"},
	} {
		d := t.TempDir()
		writeFile(t, d, tc.file, tc.text)
		got, err := Scan(context.Background(), d)
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: got %d findings, %v; want 1", tc.text, len(got), err)
		}
		if ev := got[0].Evidence; strings.Contains(ev, second) {
			t.Errorf("part of the credential appears unredacted: %s", ev)
		}
	}
	// What follows the literal is not part of the URL.
	const list = "u = [\"redis://a:" + first + "@h/?token=" + second + "\", \"other=shown\"]"
	d = t.TempDir()
	writeFile(t, d, "app.properties", list+"\n")
	if got, err = Scan(context.Background(), d); err != nil || len(got) != 1 {
		t.Fatalf("got %d findings, %v; want 1", len(got), err)
	}
	if ev := got[0].Evidence; !strings.Contains(ev, "other=shown") || strings.Contains(ev, second) {
		t.Errorf("evidence = %s, want the query credential redacted and the next literal shown", ev)
	}
}

// Where a URL ends decides how much of a credential in its query is redacted,
// and where it ends depends on what the URL is written in. Every embedding
// below writes the same credentials by its own escaping rule, so the test knows
// which bytes of the line are the credential. All of them are redacted and
// nothing else is, except in the cells listed: there the text does not say
// where the URL ends, and the list is what was decided for each.
func TestConnectionStringQueryCredentialWithQuote(t *testing.T) {
	const first, second = "first" + "-credential", "second" + "-credential"
	const url = "redis://a:" + first + "@h.invalid/?sslpassword="
	long := strings.Repeat("x", 2*connectionURLScan)

	same := func(s string) string { return s }
	backslash := func(quote string) func(string) string {
		return strings.NewReplacer(`\`, `\\`, quote, `\`+quote).Replace
	}
	doubled := func(quote string) func(string) string {
		return strings.NewReplacer(quote, quote+quote).Replace
	}
	json := backslash(`"`)
	embeddings := []struct {
		name  string
		write func(string) string // the credential, as this embedding spells it
		line  func(string) string // the line around the URL
	}{
		{"bare", same, func(u string) string { return "URL=" + u }},
		{"bare, then a word", same, func(u string) string { return "URL=" + u + " other=shown" }},
		{"opens a literal", json, func(u string) string { return `u = "` + u + `"` }},
		{"opens a single-quoted literal", backslash(`'`), func(u string) string { return `u = '` + u + `'` }},
		{"opens a literal, then another", json, func(u string) string { return `u = ["` + u + `", "other=shown"]` }},
		{"opens a triple-quoted literal", json, func(u string) string { return `u = """` + u + `"""` }},
		{"inside a literal", json, func(u string) string { return `u = "dsn=` + u + `"` }},
		{"inside a literal, then another", json, func(u string) string { return `u = ["dsn=` + u + `", "other=shown"]` }},
		{"escaped once", func(s string) string { return json(json(s)) }, func(u string) string {
			return `{"b":"{\"u\":\"` + u + `\",\"k\":\"shown\"}"}`
		}},
		{"escaped twice", func(s string) string { return json(json(json(s))) }, func(u string) string {
			return `{"a":"{\"b\":\"{\\\"u\\\":\\\"` + u + `\\\",\\\"k\\\":\\\"shown\\\"}\"}"}`
		}},
		{"doubled apostrophes", doubled(`'`), func(u string) string { return `url: '` + u + `'` }},
		{"doubled apostrophes, inside a literal", doubled(`'`), func(u string) string { return `dsn: 'x=` + u + `'` }},
		{"doubled quotes", doubled(`"`), func(u string) string { return `name,"` + u + `",shown` }},
		{"prose", same, func(u string) string { return "Don't use " + u + " here" }},
	}
	credentials := []struct{ name, value string }{
		{"plain", second},
		{"apostrophe", "it's-" + second},
		{"quote", `a"` + second},
		{"quoted", "'" + second + "'"},
		{"apostrophe, then a comma", "a'," + second},
		{"quote, then a comma", `a",` + second},
		{"backslash, then a quote", `a\"` + second},
		{"backslash, then an apostrophe", `a\'` + second},
		{"two apostrophes", "a''" + second},
		{"two quotes", `a""` + second},
		{"ends with a quote", second + `"`},
		{"ends with an apostrophe", second + "'"},
		{"longer than the scan", "it's-" + second + long},
	}

	type cell struct{ embedding, credential string }
	// More than the credential is redacted: what follows it, up to the next
	// whitespace. "*" is every credential of the embedding.
	//
	//   - A quote directly followed by the same quote is read as a doubled
	//     one (YAML, SQL, CSV), so the end of a triple-quoted literal, and a
	//     credential that ends with an escaped quote, take the closing quote
	//     with them.
	//   - A URL longer than the scan has no end that was found.
	over := map[cell]string{
		{"opens a literal", "ends with a quote"}:                          `"`,
		{"opens a single-quoted literal", "quoted"}:                       `'`,
		{"opens a single-quoted literal", "ends with an apostrophe"}:      `'`,
		{"opens a literal, then another", "ends with a quote"}:            `",`,
		{"opens a triple-quoted literal", "*"}:                            `""`,
		{"opens a triple-quoted literal", "ends with a quote"}:            `"""`,
		{"inside a literal", "ends with a quote"}:                         `"`,
		{"inside a literal, then another", "ends with a quote"}:           `",`,
		{"opens a literal", "longer than the scan"}:                       `"`,
		{"opens a single-quoted literal", "longer than the scan"}:         `'`,
		{"opens a literal, then another", "longer than the scan"}:         `",`,
		{"opens a triple-quoted literal", "longer than the scan"}:         `"""`,
		{"inside a literal", "longer than the scan"}:                      `"`,
		{"inside a literal, then another", "longer than the scan"}:        `",`,
		{"escaped once", "longer than the scan"}:                          `\",\"k\":\"shown\"}"}`,
		{"escaped twice", "longer than the scan"}:                         `\\\",\\\"k\\\":\\\"shown\\\"}\"}"}`,
		{"doubled apostrophes", "longer than the scan"}:                   `'`,
		{"doubled apostrophes, inside a literal", "longer than the scan"}: `'`,
		{"doubled quotes", "longer than the scan"}:                        `",shown`,
	}
	// Less than the credential is redacted, and the rest of it shows. Prose
	// with an apostrophe before the URL reads as an open literal, which a later
	// apostrophe closes when a delimiter follows it; a credential that holds
	// exactly that cannot be told from the end of a literal.
	short := map[cell]string{
		{"prose", "quoted"}:                   "'",
		{"prose", "apostrophe, then a comma"}: "'," + second,
		{"prose", "ends with an apostrophe"}:  "'",
	}

	for _, e := range embeddings {
		for _, c := range credentials {
			t.Run(e.name+"/"+c.name, func(t *testing.T) {
				written := e.write(c.value)
				line := e.line(url + written)
				want := written
				extra, isOver := over[cell{e.name, c.name}]
				if !isOver {
					extra, isOver = over[cell{e.name, "*"}]
				}
				shown, isShort := short[cell{e.name, c.name}]
				switch {
				case isOver:
					want += extra
				case isShort:
					want = strings.TrimSuffix(want, shown)
				}

				// Another rule may report the quoted value too; no evidence shows it.
				n := 0
				for _, f := range scanOne(t, "app.properties", line+"\n") {
					if f.ID == "SEC-DB_CONNECTION_STRING" {
						n++
					}
					if !isShort && strings.Contains(f.Evidence, second) {
						t.Errorf("part of the credential appears unredacted: %s", f.Evidence)
					}
				}
				if n != 1 {
					t.Fatalf("got %d connection string findings, want 1", n)
				}
				matches := make([][][]int, len(patterns))
				for i := range patterns {
					matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(line, -1)
				}
				var spans []string
				for _, sp := range lineSecretSpans(newLineIndex(line), patterns, matches) {
					spans = append(spans, line[sp[0]:sp[1]])
				}
				if len(spans) != 2 || spans[0] != first || spans[1] != want {
					got := fmt.Sprintf("%.90q", spans)
					t.Errorf("redacted spans = %s, want the password and %.90q", got, want)
				}
			})
		}
	}
}

// A line of thousands of connection strings costs what it costs without their
// queries. The search for a credential in a URL's query read on to the end of
// the string literal the URL sits in, and to the end of the window when the
// window starts inside one, so a window cost its URLs times its bytes. The bound
// is loose on purpose, and the best of three runs is taken.
func TestLineOfConnectionStringsCostsNoMoreWithQueries(t *testing.T) {
	if testing.Short() {
		t.Skip("timing")
	}
	line := func(password, tail string) string {
		var b strings.Builder
		b.WriteString("[")
		for i := 0; b.Len() < 200_000; i++ {
			fmt.Fprintf(&b, `"postgres://app:%s%08d@h.invalid/db%s",`, password, i, tail)
		}
		b.WriteString("0]\n")
		return b.String()
	}
	best := func(content string) time.Duration {
		min := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			s := time.Now()
			scanOne(t, "data.json", content)
			if d := time.Since(s); d < min {
				min = d
			}
		}
		return min
	}
	// A reference is not reported, and its span is still worked out.
	for _, password := range []string{"pw", "rds!db-403f5acc-6752-4edd-a4a9-"} {
		plain, query := best(line(password, "_sslmode_require")), best(line(password, "?sslmode=require"))
		if query > 6*plain+200*time.Millisecond {
			t.Errorf("password %q: 200 KB of URLs took %v with a query and %v without", password, query, plain)
		}
	}
	// JSON inside a string: the quote before each URL is an escaped one, and so
	// is the one after it, which is where the URL ends.
	escaped := func(tail string) string {
		return `{"body":"` + strings.ReplaceAll(line("pw", tail), `"`, `\"`) + `"}` + "\n"
	}
	if plain, query := best(escaped("_sslmode_require")), best(escaped("?sslmode=require")); query > 6*plain+200*time.Millisecond {
		t.Errorf("escaped JSON: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
	// A URL in the middle of a literal, with a credential in its query. A window
	// that starts inside a literal sees each of these as outside one.
	inside := func(tail string) string {
		return strings.ReplaceAll(line("pw", tail), `"postgres:`, `"dsn=postgres:`)
	}
	if plain, query := best(inside("_sslpassword_abcdefgh")), best(inside("?sslpassword=abcdefgh")); query > 6*plain+200*time.Millisecond {
		t.Errorf("inside a literal: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
	// A quote that closes no literal follows each URL, and the line has no
	// whitespace: no URL has an end within the scan, and each is redacted from
	// there to the end of the window.
	open := func(tail string) string {
		return strings.ReplaceAll(strings.ReplaceAll(line("pw", tail), `"postgres:`, `"y=postgres:`), `",`, `"z`)
	}
	if plain, query := best(open("_sslpassword_abcdefgh")), best(open("?sslpassword=abcdefgh")); query > 6*plain+200*time.Millisecond {
		t.Errorf("no end within the scan: 200 KB of URLs took %v with a query and %v without", query, plain)
	}
}

// The rule's match ends at any whitespace, and the password is extended to the
// last @ before a space or a tab only, so the password can end after the match
// does. The query is then empty, not a slice that ends before it starts.
func TestConnectionStringPasswordPastTheMatch(t *testing.T) {
	const first = "first" + "-credential"
	for _, line := range []string{
		"u=redis://a:" + first + "@x\f@h.invalid/?sslpassword=later",
		"u = \"redis://a:" + first + "@x\v@h.invalid/?sslpassword=later\"",
	} {
		got := scanOne(t, "app.properties", line+"\n")
		if len(got) != 1 {
			t.Fatalf("%q: got %d findings, want 1", line, len(got))
		}
		if strings.Contains(got[0].Evidence, first) {
			t.Errorf("credential appears unredacted: %s", got[0].Evidence)
		}
	}
}
