package secrets

import (
	"context"
	"strings"
	"testing"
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
	spans := queryCredentialSpans(line, strings.IndexByte(line, '@'))
	if len(spans) != 1 || line[spans[0][0]:spans[0][1]] != second {
		t.Errorf("spans = %v, want the sslpassword value only", spans)
	}
}
