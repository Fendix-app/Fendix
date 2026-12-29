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
// Evidence takes the marker the secrets scanner writes (secrets.RedactValue),
// so one credential reads the same whichever analyzer reported it. The sink
// takes the fixed `"…"` of maskStringLiterals.
//
// The source is rendered whole and cut afterwards. Cutting first leaves a
// literal with no closing quote, which no pattern for a closed literal matches,
// and then the first 200 bytes of a long key are printed as they stand.
//
// Neither string is part of a secrets finding's identity, which reads the rule
// and the file alone (models.secretIdentity), so nothing here re-identifies one.
func secretsLine(source string) (evidenceText, sink string) {
	spans := literalSpans(source)

	var ev, sk strings.Builder
	var markers [][2]int
	prev := 0
	for _, sp := range spans {
		ev.WriteString(source[prev:sp.start])
		sk.WriteString(source[prev:sp.start])
		start := ev.Len()
		ev.WriteString(secrets.RedactValue(source[sp.inner:sp.innerEnd]))
		markers = append(markers, [2]int{start, ev.Len()})
		sk.WriteString(`"…"`)
		prev = sp.end
	}
	ev.WriteString(source[prev:])
	sk.WriteString(source[prev:])

	return cutOutside(ev.String(), markers), cutOutside(sk.String(), nil)
}

// literalSpan is one string literal in a line of source: its quotes at
// start..end, its content at inner..innerEnd.
type literalSpan struct {
	start, end      int
	inner, innerEnd int
}

// literalSpans finds the string literals in source, left to right.
//
// It reads quoting, not a language: a literal opens at `"`, `'` or a backtick
// (three of the first two open a triple-quoted one), a backslash takes the
// next byte with it, and the literal closes at the same quote. That is enough
// for the languages the bundled rules cover, and it errs one way only. A
// literal that never closes runs to the end of the text: the rest of a
// multi-line string is credential, and an apostrophe in a trailing comment
// costs the words after it and nothing else.
//
// An empty literal holds nothing and is left as written.
func literalSpans(source string) []literalSpan {
	var spans []literalSpan
	for i := 0; i < len(source); {
		q := source[i]
		if q != '"' && q != '\'' && q != '`' {
			i++
			continue
		}
		width := 1
		if q != '`' && strings.HasPrefix(source[i:], strings.Repeat(string(q), 3)) {
			width = 3
		}
		closing := strings.Repeat(string(q), width)
		inner := i + width
		innerEnd, end := len(source), len(source)
		for j := inner; j < len(source); j++ {
			if source[j] == '\\' {
				j++
				continue
			}
			if strings.HasPrefix(source[j:], closing) {
				innerEnd, end = j, j+width
				break
			}
		}
		if innerEnd > inner {
			spans = append(spans, literalSpan{start: i, end: end, inner: inner, innerEnd: innerEnd})
		}
		i = end
	}
	return spans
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
