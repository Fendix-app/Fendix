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

// pythonDrop is a database URL in a Python file that holds no credential of
// its own: every credential in it is a replacement field. Its finding is
// dropped unless the file can put a value it writes into one of the fields
// (pythonBindings), or goes on with the URL in another literal.
type pythonDrop struct {
	fields []pythonField
	// closed is set when the URL ends where its literal does. The literal
	// starts at offset at of the line and what follows it at offset after: read
	// with the statement they are in (notePythonDrop). line is the URL's.
	closed    bool
	at, after int
	line      int
}

// pythonField is a replacement field: {name} or {name['key']}.
type pythonField struct{ name, key string }

// pythonNonCredential reports whether a match in a Python file holds no
// credential. For a database URL that answer is provisional, and drop says
// what it depends on (dropPythonFields).
func pythonNonCredential(rel, rule string, ix *lineIndex, sub []int, start, end int, first bool) (skip bool, drop *pythonDrop) {
	line := ix.line
	if !first || !strings.HasSuffix(rel, ".py") || sub[0] > 256 {
		return false, nil
	}
	pos := sub[0]
	switch rule {
	case "DB_CONNECTION_STRING":
		// Only a sole field at the start of a Python f-string URL.
		// Unformatted strings, escaped braces, and literal fragments stay.
		if pos < 2 || len(sub) < 4 || sub[2] != start || sub[3] != end ||
			(line[pos-1] != '"' && line[pos-1] != '\'') ||
			(line[pos-2] != 'f' && line[pos-2] != 'F') {
			return false, nil
		}
		if (pos > 2 && !strings.ContainsRune(" \t=:([,{", rune(line[pos-3]))) ||
			strings.Contains(line[:pos-2], "#") {
			return false, nil
		}
		drop = &pythonDrop{}
		field := func(text string) bool {
			m := pythonDBField.FindStringSubmatch(text)
			if m != nil {
				drop.fields = append(drop.fields, pythonField{m[1], strings.Trim(m[2], `'"`)})
			}
			return m != nil
		}
		if !field(line[start:end]) {
			return false, nil
		}
		// The password is a field; the rest of the URL may still hold a
		// credential: a literal one, which the match is reported for, or
		// another field. A URL whose end was not found is not known to hold
		// none.
		stop, found := connectionURLEnd(ix, sub, end)
		if !found || stop >= len(line) {
			return false, nil
		}
		for _, sp := range queryCredentialSpans(line, end, stop) {
			value := line[sp[0]:sp[1]]
			if pythonReplacementField.ReplaceAllString(value, "") != "" {
				return false, nil
			}
			for _, f := range pythonReplacementField.FindAllString(value, -1) {
				if !field(f) {
					return false, nil // an expression: not followed
				}
			}
		}
		if line[stop] == line[pos-1] {
			drop.closed, drop.at, drop.after = true, pos-2, stop+1
		}
		return true, drop
	case "HARDCODED_PASSWORD":
		if pos == 0 || line[pos] != 'P' || !strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			return false, nil
		}
		return schemaTypePrefix.MatchString(line[:pos]) && schemaVocabulary.MatchString(schemaGloss.FindString(line[pos:])), nil
	}
	return false, nil
}

// pythonContinuation matches what continues a string literal: another literal
// (implicit concatenation), or an operator or a method call on it.
var pythonContinuation = regexp.MustCompile(`^(?:(?:[bBrRuUfF]{1,2})?["']|[+%.])`)

// pythonReplacementField is one f-string replacement field.
var pythonReplacementField = regexp.MustCompile(`\{[^{}]*\}`)

// pythonItem marks the key of a mapping, so that {"password": "Required"} is
// not read as a value of the variable password.
const pythonItem = "[]"

const (
	// pythonLiteralNames is how many names given a literal are kept for one
	// file, and pythonNameBytes how long one of them can be.
	pythonLiteralNames = 1 << 14
	pythonNameBytes    = 256
)

// pythonLiteral matches the start of a non-empty string literal. An f-string is
// not one.
const pythonLiteral = `\(?\s*(?:[bBrRuU]{1,2})?(?:"""[^"]|'''[^']|"[^"]|'[^'])`

// pythonTargetText is the text of one assignment target: a name, an attribute
// or an item (os.environ['NAME']).
const pythonTargetText = `[\w.\[\]'"]+`

var (
	// NAME = "...", a chain of targets (A = B = "..."), a parameter default, a
	// keyword argument or a walrus.
	pythonAssigned = regexp.MustCompile(
		`(?:^|[^\w.\[\]'"])((?:` + pythonTargetText + `\s*=\s*)*` + pythonTargetText + `)\s*:?=\s*` + pythonLiteral)

	// NAME: annotation = "...". A comma belongs to the annotation only inside
	// brackets, so in (host: str, password="...") it is not host that is given
	// the literal. A name after a keyword (if NAME: x = "...") is not annotated.
	pythonAnnotated = regexp.MustCompile(
		`(?:^|[(,:;])\s*([A-Za-z_]\w*)\s*:\s*` + pythonAnnotation + `(?:\s*\|\s*` + pythonAnnotation + `)*\s*=\s*` + pythonLiteral)

	// NAME, OTHER = "...", "...". Which value goes to which name is not worked
	// out: every name is recorded. A literal passed to a call (load(env, "prod"))
	// is not a value, and the space before = tells the statement from a wrapped
	// line of arguments (NAME, driver="...").
	pythonUnpacked = regexp.MustCompile(
		`^\s*\(?(` + pythonTargetText + `(?:\s*,\s*` + pythonTargetText + `)+)\)?\s+=\s*(?:(?:[^()]|\((?:[^()]|\([^()]*\))*\))*,\s*)?` + pythonLiteral)

	// 'NAME': "..." in a mapping.
	pythonEntry = regexp.MustCompile(`['"]([A-Za-z_]\w*)['"]\s*:\s*` + pythonLiteral)

	// The name a target binds. An attribute (form.NAME) is another name.
	pythonTarget = regexp.MustCompile(`^(?:([A-Za-z_]\w*)|.*\[['"]([A-Za-z_]\w*)['"]\])$`)
)

// pythonAnnotation is one member of a type annotation, with brackets up to three
// deep, or a quoted one.
const pythonAnnotation = `(?:[A-Za-z_][\w.]*(?:\[(?:[^\[\]]|\[(?:[^\[\]]|\[[^\[\]]*\])*\])*\])?|"[^"]*"|'[^']*')`

// notePythonLiterals records the names one line gives a string literal. It errs
// towards recording: a name of the same spelling in another scope keeps a
// finding, never drops one.
func (ls *lineScanner) notePythonLiterals(line string) {
	if !ls.python || ls.bindings.unsure || !strings.ContainsAny(line, `"'`) {
		return
	}
	note := func(name string) {
		if ls.bindings.unsure || ls.literals[name] {
			return
		}
		if len(name) > pythonNameBytes || len(ls.literals) >= pythonLiteralNames {
			// More than is kept for one file: it is not followed.
			ls.bindings.giveUp()
			ls.literals = nil
			return
		}
		if ls.literals == nil {
			ls.literals = map[string]bool{}
		}
		ls.literals[strings.Clone(name)] = true // a submatch would keep the whole line in memory
	}
	noteTargets := func(targets, sep string) {
		for _, t := range strings.Split(targets, sep) {
			if m := pythonTarget.FindStringSubmatch(strings.TrimSpace(t)); m == nil {
				continue
			} else if m[2] != "" {
				note(pythonItem + m[2])
			} else {
				note(m[1])
			}
		}
	}
	if strings.Contains(line, "=") {
		for _, m := range pythonAssigned.FindAllStringSubmatch(line, -1) {
			noteTargets(m[1], "=")
		}
		if strings.Contains(line, ",") {
			if m := pythonUnpacked.FindStringSubmatch(line); m != nil {
				noteTargets(m[1], ",")
			}
		}
	}
	if strings.Contains(line, ":") {
		for _, m := range pythonAnnotated.FindAllStringSubmatch(line, -1) {
			note(m[1])
		}
		for _, m := range pythonEntry.FindAllStringSubmatch(line, -1) {
			note(pythonItem + m[1])
		}
	}
}

// pythonGuard is deferred around the reading of a Python file. The reader only
// ever removes findings, so if it fails on what a file holds it stops
// following that file, which keeps them all, and the scan goes on.
func (ls *lineScanner) pythonGuard() {
	if recover() != nil {
		ls.bindings.giveUp()
	}
}

// notePythonLine takes one window of a Python file, before it is scanned: the
// names it gives a literal, the statement it belongs to, and whether it goes
// on with a URL that ended the line before it.
func (ls *lineScanner) notePythonLine(seg segment) {
	if !ls.python {
		return
	}
	defer ls.pythonGuard()
	ls.notePythonLiterals(seg.text)
	b := &ls.bindings
	if b.unsure {
		return
	}
	if !seg.first || !seg.last {
		// A line longer than a window is not read as a statement.
		b.giveUp()
		return
	}
	// The lines with no text are not passed here.
	if seg.lineno != ls.pythonLine+1 {
		b.gap()
	}
	ls.pythonLine = seg.lineno
	if ls.openURL != 0 && !b.unsure {
		// Blank lines and comments stand between a literal and what follows
		// it, and so do the brackets that close the groups it is in.
		t, _ := pythonCloseGroups(strings.TrimLeft(seg.text, " \t\f"), b.depth, b.groups)
		if t != "" && t != `\` && t[0] != '#' {
			ls.pythonContinued(ls.openURL, t)
			ls.openURL = 0
		}
	}
	b.read(seg.text)
	if !b.open() {
		ls.openURL = 0 // the statement is over
	}
}

// pythonContinued records that the URL on that line goes on in what follows
// its literal: another literal, or an operator that joins one. What it adds is
// not read.
func (ls *lineScanner) pythonContinued(line int, rest string) {
	if !pythonContinuation.MatchString(rest) {
		return
	}
	if ls.continued == nil {
		ls.continued = map[int]bool{}
	}
	ls.continued[line] = true
}

// notePythonDrop is called for a database URL that holds no credential of its
// own, on the line it was found on. What follows the literal goes on with the
// URL only where it follows the literal itself: after the brackets of a group,
// but not after those of a call the literal is an argument of.
func (ls *lineScanner) notePythonDrop(drop *pythonDrop, lineno int, line string) {
	defer ls.pythonGuard()
	drop.line = lineno
	b := &ls.bindings
	if b.unsure || !drop.closed {
		return
	}
	depth, groups := b.bracketsAt(drop.at)
	rest, _ := pythonCloseGroups(strings.TrimRight(strings.TrimLeft(line[drop.after:], " \t"), " \t\r"), depth, groups)
	if rest == "" || rest == `\` || rest[0] == '#' {
		// The last thing on its line: the next line can go on with it, while
		// the statement does.
		if b.open() {
			ls.openURL = lineno
		}
		return
	}
	ls.pythonContinued(lineno, rest)
}

// dropPythonFields removes the database URLs that hold no credential of their
// own, except those the file can put a value it writes into, and those it goes
// on with in another literal. A binding may follow the URL (a module constant
// below the function that reads it), so this waits for the whole file; when
// the file was not read to its end, or not all of it could be followed,
// nothing is removed.
func (ls *lineScanner) dropPythonFields(whole bool) []emitted {
	candidate := false
	for _, e := range ls.out {
		candidate = candidate || e.python != nil
	}
	if !candidate {
		return ls.out
	}
	held := ls.pythonFollowed(whole)
	if held == nil {
		return ls.out
	}
	kept := ls.out[:0]
	for _, e := range ls.out {
		if e.python == nil || ls.continued[e.python.line] || ls.pythonWrites(e.python.fields, held) {
			kept = append(kept, e)
		}
	}
	return kept
}

// pythonFollowed finishes the reading of the file and returns the names that
// can hold a value it writes, or nil when the file was not followed to its
// end.
func (ls *lineScanner) pythonFollowed(whole bool) (held map[string]bool) {
	defer ls.pythonGuard() // held is then nil
	ls.bindings.finish()
	if !whole || ls.bindings.unsure {
		return nil
	}
	return ls.pythonHeld()
}

// pythonWrites reports whether the file can put a value it writes into one of
// the fields.
func (ls *lineScanner) pythonWrites(fields []pythonField, held map[string]bool) bool {
	for _, f := range fields {
		if held[f.name] || (f.key != "" && held[pythonItem+f.key]) || ls.pythonUnbound(f.name) {
			return true
		}
	}
	return false
}

// pythonUnbound reports whether a star import can have bound the name: the
// file does not bind it, and has one.
func (ls *lineScanner) pythonUnbound(name string) bool {
	b := &ls.bindings
	return b.star && !b.bound[name] && !strings.HasPrefix(name, pythonItem)
}

// pythonHeld returns the names, and the keys of mappings, that can hold a
// value the file writes: those given a literal, those bound in a way that is
// not known to take the value from outside the file, those a star import can
// have bound, and those that take their value from one of these. It is worked
// out once for the file, from the names outwards, so that a long chain of
// names costs its length.
func (ls *lineScanner) pythonHeld() map[string]bool {
	b := &ls.bindings
	held := map[string]bool{}
	var work []string
	hold := func(name string) {
		if !held[name] {
			held[name] = true
			work = append(work, name)
		}
	}
	for name := range ls.literals {
		hold(name)
	}
	for name := range b.kept {
		hold(name)
	}
	// users are the names that take a value from each name.
	users := map[string][]string{}
	for name, deps := range b.deps {
		for _, d := range deps {
			users[d] = append(users[d], name)
			if ls.pythonUnbound(d) {
				hold(d)
			}
		}
	}
	for len(work) > 0 {
		name := work[len(work)-1]
		work = work[:len(work)-1]
		for _, user := range users[name] {
			hold(user)
		}
	}
	return held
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
