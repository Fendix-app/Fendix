package semgrep

import (
	"strings"
	"unicode/utf8"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// secretsCategory is the metadata.category of a rule whose match is a
// credential, or a statement that holds one.
const secretsCategory = "secrets"

// operationRules are the bundled rules of category `secrets` that name an
// operation and not a statement that holds a credential: a weak hash over a
// password, a legacy cipher, a generator that is not for tokens. The line such
// a rule matches is published as any other rule's line is. Replacing its
// literals removed an alphabet, a prefix and a mapping key, none of them a
// credential, and with them what tells two matches in one file apart.
//
// The set is closed and decided by rule id, so a stored finding is read the
// same way as a match (StatementRule). A rule of the category that is not
// listed, a custom one included, is a statement rule: that is the safe side.
var operationRules = map[string]bool{
	"python-md5-used-for-password":       true,
	"python-sha1-used-for-password":      true,
	"python-legacy-cipher-import":        true,
	"python-random-for-token-generation": true,
	"python-random-token-assignment":     true,
}

// statementRule reports whether a rule of this category and id matches a
// statement that holds a credential, so its finding publishes that statement
// through secretsLine.
func statementRule(category, ruleID string) bool {
	return category == secretsCategory && !operationRules[ruleID]
}

// StatementRule reports whether a finding is one of a Semgrep rule whose match
// is a statement that holds a credential: what statementRule says of a match,
// for a finding read back from a report. A finding that records no Semgrep
// tier is not one: another analyzer writes the category too, and its line is
// not a statement a rule said holds a credential.
func StatementRule(tier models.SourceTier, category, ruleID string) bool {
	return tier.IsSemgrep() && statementRule(category, ruleID)
}

// secretsLine renders the source a secrets rule matched as the two strings its
// finding publishes: the evidence a reader sees and the sink.
//
// A secrets rule matches the line the credential is on, so the line is the one
// thing its finding must not carry. `looksLikeCredential` is a test for what
// may enter an identity, not for what is safe to print: it passes a short
// password and a hyphenated one. The rule has already said the statement holds
// a credential, so a literal is replaced whatever its shape.
//
// Evidence takes the marker the secrets scanner writes in place of each
// literal's content (secrets.RedactLiterals), so one credential reads the same
// whichever analyzer reported it, and the quotes stay.
//
// The sink takes the fixed `"…"` of maskStringLiterals in place of the whole
// literal, with one exception: a literal that indexes a mapping (indexLiteral)
// is a name, as the variable beside it is, and stays unless it has the shape
// of a credential. The sink is what tells two matches of one rule in one file
// apart, since their identity is the rule and the file, and it is what a
// consumer of the report compares between two scans. `cfg["a"] = "…"` and
// `cfg["b"] = "…"` are two statements. A short credential used as an index is
// left in the sink, as it was before this function existed.
//
// The source is rendered whole and cut afterwards. Cutting first leaves a
// literal with no closing quote, which no pattern for a closed literal matches,
// and then the first 200 bytes of a long key are printed as they stand.
//
// Neither string is part of a secrets finding's identity, which reads the rule
// and the file alone (models.secretIdentity), so nothing here re-identifies one.
func secretsLine(source string) (evidenceText, sink string) {
	ev, markers := secrets.RedactLiterals(source)
	return cutOutside(ev, markers), cutOutside(statementSink(source), nil)
}

// statementSink is the sink of a statement that holds a credential: source
// with every literal replaced by `"…"` except a name that indexes a mapping.
// A literal that already is the mask is left as it stands, closed or cut, so
// a sink rendered twice is the sink rendered once.
func statementSink(source string) string {
	var sb strings.Builder
	prev := 0
	for _, l := range secrets.Literals(source) {
		content := source[l.Inner:l.InnerEnd]
		if content == "…" || (indexLiteral(source, l) && !looksLikeCredential(content)) {
			continue
		}
		sb.WriteString(source[prev:l.Start])
		sb.WriteString(`"…"`)
		prev = l.End
	}
	sb.WriteString(source[prev:])
	return sb.String()
}

// indexLiteral reports whether a literal is the whole index of a subscript on
// an expression: `cfg["name"]`, `load()["name"]`, `a["x"]["y"]`. The bracket
// must stand directly on a name, a closing parenthesis or a closing bracket,
// and nothing but spaces may stand between the brackets and the literal.
//
// A list of one value is not an index: `["value"]` after `=`, `(`, a comma or
// a space is a value, and so is one after a keyword (`return["value"]`). An
// index built from more than the literal (`cfg["a" + suffix]`) is not one
// either. Each of those is replaced, which is the safe side.
func indexLiteral(source string, l secrets.Literal) bool {
	i := l.Start
	for i > 0 && source[i-1] == ' ' {
		i--
	}
	if i < 2 || source[i-1] != '[' {
		return false
	}
	open := i - 1
	j := l.End
	for j < len(source) && source[j] == ' ' {
		j++
	}
	if j >= len(source) || source[j] != ']' {
		return false
	}
	switch c := source[open-1]; {
	case c == ')' || c == ']':
		return true
	case !identByte(c):
		return false
	}
	start := open
	for start > 0 && identByte(source[start-1]) {
		start--
	}
	return !valueKeywords[source[start:open]]
}

func identByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c >= utf8.RuneSelf
}

// valueKeywords are the words after which a bracket opens a list, not a
// subscript, in the languages a rule of this kind is written for.
var valueKeywords = map[string]bool{
	"return": true, "yield": true, "await": true, "in": true, "not": true, "and": true, "or": true,
	"if": true, "else": true, "elif": true, "is": true, "assert": true, "raise": true, "del": true,
	"for": true, "while": true, "with": true, "lambda": true, "from": true, "import": true, "print": true,
	"case": true, "typeof": true, "new": true, "delete": true, "throw": true, "void": true, "of": true,
}

// cutSuffix is what mapResult appends to a line it cut at evidenceMaxLen.
const cutSuffix = "..."

// StoredStatementText renders the evidence and the sink a report holds for a
// statement rule's finding as a scan publishes them now (secretsLine). A
// report an earlier release wrote holds the statement as written, with only
// the credential-shaped literals of its sink masked.
//
// What is stored was cut at evidenceMaxLen before any literal was replaced, so
// the cut can stand inside a literal: that literal runs to the end and is
// replaced whole, and the three dots of the cut stay after it. Nothing is cut
// again here; the text grows by its markers.
//
// Text this function returned is returned unchanged: a marker is not redacted
// again, `"…"` stands for itself and an index name is still one.
func StoredStatementText(evidenceText, sink string) (string, string) {
	return storedText(evidenceText, func(s string) string {
		ev, _ := secrets.RedactLiterals(s)
		return ev
	}), storedText(sink, statementSink)
}

// storedText applies render to stored text, keeping the dots of a cut outside
// what render reads as the last literal.
func storedText(text string, render func(string) string) string {
	body, cut := strings.CutSuffix(text, cutSuffix)
	if !cut {
		return render(text)
	}
	return render(body) + cutSuffix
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
	return strings.TrimRight(text[:cut], " \t") + cutSuffix
}
