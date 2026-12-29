package semgrep

import (
	"strings"
	"unicode/utf8"

	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// secretsCategory is the metadata.category of a rule whose match is a
// credential, or a statement that holds one.
const secretsCategory = "secrets"

// secretsLine renders the source a secrets rule matched as the two strings its
// finding publishes: the evidence a reader sees and the sink.
//
// A secrets rule matches the line the credential is on, so the line is the one
// thing its finding must not carry. Every string literal is replaced, whatever
// its shape: the rule has already said the statement holds a credential, and
// `looksLikeCredential` is a test for what may enter an identity, not for what
// is safe to print. It passes a short password and a hyphenated one.
//
// Evidence takes the marker the secrets scanner writes in place of each
// literal's content (secrets.RedactLiterals), so one credential reads the same
// whichever analyzer reported it, and the quotes stay. The sink takes the fixed
// `"…"` of maskStringLiterals in place of the whole literal.
//
// The source is rendered whole and cut afterwards. Cutting first leaves a
// literal with no closing quote, which no pattern for a closed literal matches,
// and then the first 200 bytes of a long key are printed as they stand.
//
// Neither string is part of a secrets finding's identity, which reads the rule
// and the file alone (models.secretIdentity), so nothing here re-identifies one.
func secretsLine(source string) (evidenceText, sink string) {
	ev, markers := secrets.RedactLiterals(source)

	var sk strings.Builder
	prev := 0
	for _, l := range secrets.Literals(source) {
		sk.WriteString(source[prev:l.Start])
		sk.WriteString(`"…"`)
		prev = l.End
	}
	sk.WriteString(source[prev:])

	return cutOutside(ev, markers), cutOutside(sk.String(), nil)
}

// cutOutside bounds text at evidenceMaxLen, as mapResult bounds every other
// line, without ending inside a redaction marker or a character. A marker cut
// short reads as a shorter value than it stands for.
func cutOutside(text string, markers [][2]int) string {
	if len(text) <= evidenceMaxLen {
		return text
	}
	cut := evidenceMaxLen
	for _, m := range markers {
		if m[0] < cut && cut < m[1] {
			cut = m[0]
			break
		}
	}
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return strings.TrimRight(text[:cut], " \t") + "..."
}
