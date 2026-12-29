package secrets

import (
	"strings"
	"testing"
	"time"
)

// A call that signs or verifies a token takes its key as the second argument,
// or as key=. When that argument is a string literal the literal is the key,
// and the line of a finding about that call must not print it. Nothing else in
// the call is touched: the options and algorithm names are what the finding is
// about, and they are not secret.
//
// The values are joined at run time so no credential-shaped literal sits in
// this file.
func TestRedactTextRedactsTheLiteralKeyOfATokenCall(t *testing.T) {
	key, short := "Jw7t"+"Kq2ZxLm9RdVb", "Jw7t"+"Kq2Zx"
	m, ms := RedactValue(key), RedactValue(short)

	for _, tc := range []struct {
		name, text, want string
	}{
		{"decode, the options kept as written",
			`return jwt.decode(token, "` + key + `", options={"verify_signature": False})`,
			`return jwt.decode(token, "` + m + `", options={"verify_signature": False})`},
		{"a key shorter than a credential usually is",
			`return jwt.decode(token, "` + short + `", algorithms=None)`,
			`return jwt.decode(token, "` + ms + `", algorithms=None)`},
		{"the key given by name",
			`claims = jwt.decode(token, algorithms=["HS256"], key="` + key + `")`,
			`claims = jwt.decode(token, algorithms=["HS256"], key="` + m + `")`},
		{"encode, single quotes",
			`tok = jwt.encode(payload, '` + key + `', algorithm='HS256')`,
			`tok = jwt.encode(payload, '` + m + `', algorithm='HS256')`},
		{"a bytes literal",
			`jwt.decode(token, b"` + key + `", algorithms=["HS256"])`,
			`jwt.decode(token, b"` + m + `", algorithms=["HS256"])`},
		{"a module path that ends in the library",
			`data = jose.jwt.decode(tok, "` + key + `")`,
			`data = jose.jwt.decode(tok, "` + m + `")`},
		{"JavaScript verify",
			`const p = jsonwebtoken.verify(token, '` + key + `', { algorithms: ['none'] });`,
			`const p = jsonwebtoken.verify(token, '` + m + `', { algorithms: ['none'] });`},
		{"JavaScript sign",
			`const t = jwt.sign({ sub: id }, "` + key + `");`,
			`const t = jwt.sign({ sub: id }, "` + m + `");`},
		{"a first argument that is itself a call with arguments",
			`jwt.decode(get_token(request, "bearer"), "` + key + `", algorithms=["HS256"])`,
			`jwt.decode(get_token(request, "bearer"), "` + m + `", algorithms=["HS256"])`},
		{"a line cut inside the options",
			`return jwt.decode(token, "` + key + `", options={"verify_sig...`,
			`return jwt.decode(token, "` + m + `", options={"verify_sig...`},
		{"two calls on one line",
			`a, b = jwt.decode(t1, "` + key + `"), jwt.decode(t2, "` + short + `")`,
			`a, b = jwt.decode(t1, "` + m + `"), jwt.decode(t2, "` + ms + `")`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactText(tc.text); got != tc.want {
				t.Errorf("RedactText:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// A line cut inside the key has no closing quote. What is left of the key is
// still key, to the end of the text.
func TestRedactTextRedactsATokenCallKeyThatTheCutDivided(t *testing.T) {
	key := "Jw7t" + "Kq2ZxLm9RdVb"
	got := RedactText(`return jwt.decode(token, "` + key[:10])
	if strings.Contains(got, key[:4]) || !strings.HasPrefix(got, `return jwt.decode(token, "[REDACTED `) {
		t.Errorf("got %q", got)
	}
}

// A token call whose key is not a literal holds no key, and comes out byte for
// byte as it went in: a variable, a lookup by a quoted name, an interpolated
// or empty literal, and literals in every other argument.
func TestRedactTextLeavesATokenCallWithoutALiteralKey(t *testing.T) {
	for _, text := range []string{
		`return jwt.decode(token, SECRET_KEY, options={"verify_signature": False}, algorithms=["HS256"])`,
		`jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])`,
		`jwt.decode(token, settings.KEY, audience="my-api", issuer="https://issuer.example")`,
		`const claims = jwt.decode(token);`,
		`jwt.decode(request.headers["Authorization"].split(" ")[1], options={"verify_signature": False})`,
		`jwt.decode(token, f"{settings.KEY}", algorithms=["HS256"])`,
		`jwt.decode(token, "%s" % key, algorithms=["HS256"])`,
		`jwt.decode(token, "", algorithms=["none"])`,
		`jwt.decode(token, key=signing_key, algorithms=["RS256"])`,
		`jwt.decode("eyJ" + rest, key, options={"verify_signature": False})`,
		`log.info("decoded %s", jwt.decode(token, key))`,
		`payload = base64.decode(data, "utf-8")`,
		`claims = decode(token, "not-a-key-of-a-named-library")`,
		`jwt.get_unverified_header(token)["kid"]`,
		// A key another analyzer already masked, and one already redacted.
		`return jwt.decode(token, "…", options={"verify_signature": False})`,
		`return jwt.decode(token, "` + RedactValue("Jw7t"+"Kq2ZxLm9RdVb") + `", options={"verify_signature": False})`,
	} {
		if got := RedactText(text); got != text {
			t.Errorf("changed:\n was %q\n got %q", text, got)
		}
	}
}

// Where a rule has said the call signs or verifies a token, the call needs no
// library name in front of it: `from jwt import decode` leaves none.
func TestRedactTokenCallTextReadsACallWithNoLibraryName(t *testing.T) {
	key := "Jw7t" + "Kq2ZxLm9RdVb"
	text := `claims = decode(token, "` + key + `", options={"verify_signature": False})`
	want := `claims = decode(token, "` + RedactValue(key) + `", options={"verify_signature": False})`
	if got := RedactTokenCallText(text); got != want {
		t.Errorf("RedactTokenCallText:\n got %q\nwant %q", got, want)
	}
	if got := RedactText(text); got != text {
		t.Errorf("RedactText read a call with no library name:\n got %q", got)
	}
	// It is RedactText otherwise: the same patterns, the same text left alone.
	for _, same := range []string{
		`payload = base64.decode(data)`,
		`claims = decode(token, key, algorithms=["HS256"])`,
		`cursor.execute("SELECT * FROM t WHERE id = " + uid)`,
	} {
		if got := RedactTokenCallText(same); got != same {
			t.Errorf("changed:\n was %q\n got %q", same, got)
		}
	}
}

// A long line of token calls that never close must not cost each call a read
// to the end of the line: the arguments of a call are read a bounded distance.
// The reference is the same length of text with no call in it.
func TestRedactTextOnALineOfOpenTokenCallsCostsNoMoreThanPlainText(t *testing.T) {
	const size = 600_000
	cost := func(unit string) time.Duration {
		text := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		_ = RedactText(text)
		return time.Since(start)
	}
	plain := cost("x = compute(y) ")
	for _, unit := range []string{"jwt.decode(a, ", "jwt.decode(((( ", `jwt.decode(t, "`} {
		if got, limit := cost(unit), 6*plain+200*time.Millisecond; got > limit {
			t.Errorf("%q repeated to %d bytes took %v, plain text %v (limit %v)", unit, size, got, plain, limit)
		}
	}
}
