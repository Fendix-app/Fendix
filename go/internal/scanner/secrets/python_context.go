package secrets

import (
	"regexp"
	"strings"
)

// Check only the captured field, after redaction spans have been computed.
// A literal password in another URL on this line must still be reported.
var pythonDBField = regexp.MustCompile(`^\{([a-zA-Z_][a-zA-Z0-9_]*)(?:\[('[a-zA-Z_][a-zA-Z0-9_]*'|"[a-zA-Z_][a-zA-Z0-9_]*")\])?\}$`)

// A parenthesized schema annotation in a Python comment may have a type
// name ending in Password. The detector starts matching at that suffix.
// Limit the exception to a prose gloss, never an assignment or bare key.
var schemaTypePrefix = regexp.MustCompile(`\([A-Z][a-zA-Z0-9]{1,62}$`)
var schemaGloss = regexp.MustCompile(`^Password:[ \t]+"[a-zA-Z]+(?:[ -][a-zA-Z]+){3,}"\)`)
var schemaVocabulary = regexp.MustCompile(`(?i)\b(?:normaliz(?:e|ation)|NFC|Unicode|validation|length)\b`)

// pythonNonCredential reports whether a match in a Python file holds no
// credential. For a database URL that answer is provisional: field is the name
// its password is read from (pythonItem before the key of a mapping), and the
// match stays a finding when the file gives that name a literal
// (dropPythonFields).
func pythonNonCredential(rel, rule, line string, sub []int, start, end int, first bool) (skip bool, field string) {
	if !first || !strings.HasSuffix(rel, ".py") || sub[0] > 256 {
		return false, ""
	}
	pos := sub[0]
	switch rule {
	case "DB_CONNECTION_STRING":
		// Only a sole field at the start of a Python f-string URL.
		// Unformatted strings, escaped braces, and literal fragments stay.
		if pos < 2 || len(sub) < 4 || sub[2] != start || sub[3] != end ||
			(line[pos-1] != '"' && line[pos-1] != '\'') ||
			(line[pos-2] != 'f' && line[pos-2] != 'F') {
			return false, ""
		}
		if (pos > 2 && !strings.ContainsRune(" \t=:([,{", rune(line[pos-3]))) ||
			strings.Contains(line[:pos-2], "#") {
			return false, ""
		}
		m := pythonDBField.FindStringSubmatch(line[start:end])
		if m == nil {
			return false, ""
		}
		// The password is a field; the rest of the URL may still hold a literal
		// credential, which the match is then reported for.
		for _, sp := range queryCredentialSpans(line, end) {
			if pythonReplacementField.ReplaceAllString(line[sp[0]:sp[1]], "") != "" {
				return false, ""
			}
		}
		if m[2] != "" {
			return true, pythonItem + strings.Trim(m[2], `'"`)
		}
		return true, m[1]
	case "HARDCODED_PASSWORD":
		if pos == 0 || line[pos] != 'P' || !strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			return false, ""
		}
		return schemaTypePrefix.MatchString(line[:pos]) && schemaVocabulary.MatchString(schemaGloss.FindString(line[pos:])), ""
	}
	return false, ""
}

// pythonReplacementField is one f-string replacement field.
var pythonReplacementField = regexp.MustCompile(`\{[^{}]*\}`)

// pythonItem marks the key of a mapping, so that {"password": "Required"} is
// not read as a value of the variable password.
const pythonItem = "[]"

// pythonLiteralBinding matches a name given a non-empty string literal: an
// assignment (annotated or not), a parameter default or keyword, an item
// assignment (env['NAME'] = "..."), or a dict entry ('NAME': "..."). An
// f-string is not a literal, and an attribute (form.NAME) is another name.
var pythonLiteralBinding = regexp.MustCompile(
	`(?:^|[^\w.])(?:([A-Za-z_]\w*)(?:\s*:\s*[A-Za-z_][\w.\[\], |]*)?\s*:?=|['"]([A-Za-z_]\w*)['"]\s*(?:\]\s*=|:))\s*\(?\s*(?:[bBrRuU]{1,2})?(?:"""[^"]|'''[^']|"[^"]|'[^'])`)

// notePythonLiterals records the names one line gives a string literal. It errs
// towards recording: a name of the same spelling in another scope keeps a
// finding, never drops one.
func (ls *lineScanner) notePythonLiterals(line string) {
	if !ls.python || !strings.ContainsAny(line, `"'`) || !strings.ContainsAny(line, "=:") {
		return
	}
	for _, m := range pythonLiteralBinding.FindAllStringSubmatch(line, -1) {
		if ls.literals == nil {
			ls.literals = map[string]bool{}
		}
		name := strings.Clone(m[1]) // a submatch would keep the whole line in memory
		if m[2] != "" {
			name = pythonItem + m[2]
		}
		ls.literals[name] = true
	}
}

// dropPythonFields removes the database URLs whose password is a field, except
// those the file gives a literal. The assignment may follow the URL (a module
// constant below the function that reads it), so this waits for the whole file.
func (ls *lineScanner) dropPythonFields() []emitted {
	kept := ls.out[:0]
	for _, e := range ls.out {
		if e.pythonField == "" || ls.literals[e.pythonField] {
			kept = append(kept, e)
		}
	}
	return kept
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
