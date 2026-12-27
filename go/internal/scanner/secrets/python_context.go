package secrets

import (
	"regexp"
	"strings"
)

// Check only the captured field, after redaction spans have been computed.
// A literal password in another URL on this line must still be reported.
var pythonDBField = regexp.MustCompile(`^\{[a-zA-Z_][a-zA-Z0-9_]*(?:\[(?:'[a-zA-Z_][a-zA-Z0-9_]*'|"[a-zA-Z_][a-zA-Z0-9_]*")\])?\}$`)

// A parenthesized schema annotation in a Python comment may have a type
// name ending in Password. The detector starts matching at that suffix.
// Limit the exception to a prose gloss, never an assignment or bare key.
var schemaTypePrefix = regexp.MustCompile(`\([A-Z][a-zA-Z0-9]{1,62}$`)
var schemaGloss = regexp.MustCompile(`^Password:[ \t]+"[a-zA-Z]+(?:[ -][a-zA-Z]+){3,}"\)`)
var schemaVocabulary = regexp.MustCompile(`(?i)\b(?:normaliz(?:e|ation)|NFC|Unicode|validation|length)\b`)

func pythonNonCredential(rel, rule, line string, sub []int, start, end int, first bool) bool {
	if !first || !strings.HasSuffix(rel, ".py") || sub[0] > 256 {
		return false
	}
	pos := sub[0]
	switch rule {
	case "DB_CONNECTION_STRING":
		// Only a sole field at the start of a Python f-string URL.
		// Unformatted strings, escaped braces, and literal fragments stay.
		if pos < 2 || len(sub) < 4 || sub[2] != start || sub[3] != end ||
			(line[pos-1] != '"' && line[pos-1] != '\'') ||
			(line[pos-2] != 'f' && line[pos-2] != 'F') {
			return false
		}
		if (pos > 2 && !strings.ContainsRune(" \t=:([,{", rune(line[pos-3]))) ||
			strings.Contains(line[:pos-2], "#") {
			return false
		}
		return pythonDBField.MatchString(line[start:end])
	case "HARDCODED_PASSWORD":
		if pos == 0 || line[pos] != 'P' || !strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			return false
		}
		return schemaTypePrefix.MatchString(line[:pos]) && schemaVocabulary.MatchString(schemaGloss.FindString(line[pos:]))
	}
	return false
}

// IsPythonFixtureAssignment recognises a complete single-line literal for
// the Semgrep Python assignment rule. The caller must also verify test
// provenance. An incomplete line, a second assignment, an escaped literal,
// and a provider token never qualify. No assignment name is evidence.
func IsPythonFixtureAssignment(line string) bool {
	m := pythonStringAssignment.FindStringSubmatch(line)
	if m == nil || m[1] != m[3] || containsProviderToken(m[2]) {
		return false
	}
	value := m[2]
	if extendedSynthetic(value) || exampleHost.MatchString(value) || logSentinel.MatchString(value) {
		return true
	}
	// A test label alone proves nothing. Require a wholly sequential
	// alphanumeric sample in the credential slot, with no trailing bytes.
	parts := testSequence.FindStringSubmatch(value)
	return parts != nil && sequencePrefix(parts[1]) == len(parts[1])
}

var (
	pythonStringAssignment = regexp.MustCompile(`^[a-zA-Z_]\w*[ \t]*=[ \t]*(["'])([^"'\\\r\n]+)(["'])$`)
	exampleHost            = regexp.MustCompile(`(?i)^(?:[a-z0-9-]+\.)+example\.(?:com|org|net|invalid|test)$`)
	logSentinel            = regexp.MustCompile(`(?i)^(?:[a-z]{2,32}[-_])?(?:code|token|secret|password)[-_]do[-_]not[-_]log$`)
	testSequence           = regexp.MustCompile(`(?i)^(?:test|dummy|mock)[-_](?:[a-z]{2,32}[-_])?(?:secret|key|token|password)[-_]([0-9a-z]{8,})$`)
)
