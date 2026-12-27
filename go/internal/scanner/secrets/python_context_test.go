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
