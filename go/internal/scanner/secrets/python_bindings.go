package secrets

import (
	"regexp"
	"strconv"
	"strings"
)

// Which names of a Python file can hold a value the file writes.
//
// A database URL whose credentials are all replacement fields
// (f"postgres://app:{password}@host/db") holds no credential of its own. Its
// finding is dropped only when the file cannot put a value it writes into one
// of those fields. NAME = "literal" is one way to (notePythonLiterals). The
// others are found here, by exclusion: a name keeps the finding unless every
// way the file binds it is one of the few known to take the value from outside
// the file, which are the environment, a prompt and a parameter. A fallback
// (os.getenv("NAME", "literal"), ... or "literal"), a call, an attribute, a
// loop, an import and a name of another module keep it; so does a name another
// such name is assigned from.
//
// The file is read one statement at a time, as text: brackets, string literals
// and line joins are followed, and nothing else of the grammar is. What that
// cannot follow keeps every finding of the file (unsure): a statement or a line
// too long to keep, brackets too deep, a literal or a bracket that never
// closes, an assignment to what is no target, more names than are recorded, a
// write to the environment under a key that is not written out, and code that
// binds names by other means than a statement (exec, globals(), setattr,
// __setitem__, sys.modules).
//
// Names are not scoped: a binding anywhere in the file counts for a field
// anywhere, which can keep a finding and never drops one. A parameter takes
// what the file passes at its position to a function of that name, and by
// keyword to anything; under a decorator that is called with arguments
// (@click.option("--password", default="literal")) it can take any of them.
// A reader of the environment (os, getenv, env, config) is one only while the
// file leaves its name alone.
//
// Not followed: a function called through another name or by another function
// (partial, a thread's target), a call of what a call gives (type(self)(...)),
// the parameters of a lambda, the environment
// written through another name or by a test's fixture (monkeypatch.setenv,
// patch.dict), and anything another file does.
type pythonBindings struct {
	unsure bool

	// The statement being read: its text with comments blanked and string
	// literals masked (mask), and its source, at the same offsets.
	masked, source []byte
	depth          int  // brackets open
	quote          byte // the quote of a literal that goes on to the next line
	triple         bool
	fill           byte
	joined         bool // the last line ended with a backslash that joins the next

	// Which of the open brackets are groups: a ( that calls nothing, so that
	// what follows its ) goes on with what it holds. line is the last line
	// read, masked, and lineDepth and lineGroups what was open before it.
	groups, lineGroups uint64
	lineDepth          int
	line               []byte

	records int                         // what is recorded below, counted against pythonRecordBytes
	nodes   int                         // the names made up so far (together)
	bound   map[string]bool             // names the file binds
	kept    map[string]bool             // names bound in a way that can hold a value it writes
	deps    map[string][]string         // the names their other bindings take a value from
	star    bool                        // the file has a star import
	params  map[string][][]string       // the parameters of each function of a name
	classes map[string]bool             // the classes the file defines
	calls   map[string][]pythonArgument // what the calls of a name pass, by position

	// decorated is set while the decorators read since the last statement
	// include one that is called with arguments.
	decorated bool
}

// pythonArgument is what the file passes at one position of the calls of one
// name: a value it writes (kept), or the values of other names.
type pythonArgument struct {
	kept bool
	deps []string
}

// What a byte of a string literal is masked with.
const (
	pyLiteral   = 0x01
	pyFormatted = 0x02 // an f-string
	pyUnread    = 0x03 // an f-string of several lines, whose text is not kept
)

const (
	// pythonStatementBytes is the longest Python statement whose text is kept.
	pythonStatementBytes = 32 << 10
	// pythonExpressionBytes is the longest expression read for where its value
	// comes from; a longer one is taken to be written in the file.
	pythonExpressionBytes = 512
	// pythonNesting bounds an expression inside an expression and a statement
	// after a compound statement's colon.
	pythonNesting = 8
	// pythonBrackets is how deep the brackets of a statement are followed.
	// Each level is read again by what reads the level above it.
	pythonBrackets = 32
	// pythonRecordBytes is how much is recorded about one file: its names, the
	// names they take values from and the arguments of its calls. A statement
	// can name thousands on each side of its = sign.
	pythonRecordBytes = 4 << 20
	// pythonRecordCost is what one record is counted as, besides its text.
	pythonRecordCost = 32
	// pythonSources is how many names one name, or one position of the calls
	// of a name, is followed to. With more, it counts as holding a value the
	// file writes.
	pythonSources = 64
	// pythonArguments is how many positions of a call are told apart; the
	// later ones count as the last.
	pythonArguments = 16
	// pythonArgumentBytes is what one position of the calls of a name costs.
	pythonArgumentBytes = 32
	// pythonKeywordArgument marks, among the calls, what is passed by keyword
	// under a name, and pythonUnpackedKeywords a callee that is passed a
	// mapping to unpack.
	pythonKeywordArgument  = "="
	pythonUnpackedKeywords = "=*"
	// pythonDirectCall marks what is passed to a name with its receiver, if it
	// has one: the arguments go to the parameters from the first.
	pythonDirectCall = "."
	// pythonNode starts a name made up for the value of one statement.
	pythonNode = "()"
)

var (
	// Code that binds names without a statement that names them. A method of
	// that name (session.exec(...), monkeypatch.setattr(...)) acts on another
	// object; the ways to reach this module as an object, sys.modules and
	// builtins, are listed with them.
	pythonDynamic = regexp.MustCompile(`(?:^|[^.\w])exec\b|(?:^|[^.\w])(?:globals|locals|vars|setattr)\s*\(|__dict__|__setitem__|builtins|\bsys\s*\.\s*modules\b`)
	// The words pythonDynamic can match on. A statement with none of them,
	// which is nearly every one, is not tried against it.
	pythonDynamicWords = [...]string{"exec", "globals", "locals", "vars", "setattr", "__dict__", "__setitem__", "builtins", "modules"}
	// NAME := value, the targets of a loop or a comprehension, and the name
	// that with, except or a pattern binds.
	pythonWalrus = regexp.MustCompile(`([A-Za-z_]\w*)\s*:=`)
	pythonLoop   = regexp.MustCompile(`\bfor\b([^:=]*?)\bin\b`)
	pythonAs     = regexp.MustCompile(`\bas\s+([A-Za-z_]\w*)`)
	// ... as (NAME, OTHER): the bracket that opens the targets.
	pythonAsGroup = regexp.MustCompile(`\bas\s*[(\[]`)
	pythonWord    = regexp.MustCompile(`[A-Za-z_]\w*`)
	pythonFrom    = regexp.MustCompile(`^from\s+(\S+)\s+import\b(.*)$`)
	// MAPPING.setdefault("KEY", value and MAPPING.update(KEY=value
	pythonSetDefault = regexp.MustCompile(`\.setdefault\s*\(`)
	pythonUpdate     = regexp.MustCompile(`\.update\s*\(`)
)

// pythonKeywords are the words that a bracket after them does not call.
var pythonKeywords = map[string]bool{
	"and": true, "as": true, "assert": true, "await": true, "del": true, "elif": true, "else": true,
	"except": true, "for": true, "from": true, "if": true, "import": true, "in": true, "is": true, "lambda": true,
	"not": true, "or": true, "raise": true, "return": true, "while": true, "with": true, "yield": true,
}

// giveUp stops following the file, and lets go of what was recorded.
func (b *pythonBindings) giveUp() {
	*b = pythonBindings{unsure: true}
}

// record counts one more thing to keep for the file, of n bytes, and reports
// whether there is room for it.
func (b *pythonBindings) record(n int) bool {
	if b.unsure {
		return false
	}
	if b.records += n + pythonRecordCost; b.records > pythonRecordBytes {
		b.giveUp()
		return false
	}
	return true
}

// gap is called when lines with no text come before the next one. A line join
// ends there, and the statement with it, and a literal that a backslash
// continued is not closed.
func (b *pythonBindings) gap() {
	if b.joined || (b.quote != 0 && !b.triple) {
		b.giveUp()
	}
}

// read takes the next line of the file.
func (b *pythonBindings) read(line string) {
	if b.unsure {
		return
	}
	inside, fill := b.quote != 0, b.fill
	m, through := b.mask(line)
	if b.unsure {
		return
	}
	b.line, b.lineDepth, b.lineGroups = m, b.depth, b.groups
	if through {
		return // a line of a literal's text
	}
	// A backslash at the end of the line joins the next one.
	b.joined = false
	if b.quote == 0 {
		n := len(m)
		for n > 0 && (m[n-1] == ' ' || m[n-1] == '\t' || m[n-1] == '\f') {
			n--
		}
		if n > 0 && m[n-1] == '\\' {
			m[n-1] = ' '
			b.joined = true
		}
	}
	for i, c := range m {
		switch c {
		case '(', '[', '{':
			if b.depth >= pythonBrackets {
				b.giveUp()
				return
			}
			if bit := uint64(1) << b.depth; c == '(' && pythonGroup(m, i) {
				b.groups |= bit
			} else {
				b.groups &^= bit
			}
			b.depth++
		case ')', ']', '}':
			if b.depth--; b.depth < 0 {
				b.giveUp()
				return
			}
		}
	}
	if len(b.masked) > 0 {
		sep := byte(' ')
		if inside {
			sep = fill
		}
		b.masked, b.source = append(b.masked, sep), append(b.source, '\n')
	}
	b.masked, b.source = append(b.masked, m...), append(b.source, line...)
	if len(b.masked) > pythonStatementBytes {
		b.giveUp()
		return
	}
	if b.quote == 0 && b.depth == 0 && !b.joined {
		b.statement(string(b.masked), string(b.source))
		b.masked, b.source = b.masked[:0], b.source[:0]
	}
}

// open reports whether the last line read left its statement unfinished.
func (b *pythonBindings) open() bool {
	return b.unsure || len(b.masked) > 0 || b.quote != 0
}

// bracketsAt returns how many brackets are open at an offset of the last line
// read, and which of them are groups.
func (b *pythonBindings) bracketsAt(at int) (depth int, groups uint64) {
	depth, groups = b.lineDepth, b.lineGroups
	for i := 0; i < at && i < len(b.line); i++ {
		switch c := b.line[i]; c {
		case '(', '[', '{':
			if depth < pythonBrackets {
				if bit := uint64(1) << depth; c == '(' && pythonGroup(b.line, i) {
					groups |= bit
				} else {
					groups &^= bit
				}
			}
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return depth, groups
}

// pythonGroup reports whether the ( at offset i of a masked line calls nothing.
func pythonGroup(m []byte, i int) bool {
	end := i
	for end > 0 && (m[end-1] == ' ' || m[end-1] == '\t') {
		end--
	}
	if end == 0 {
		return true
	}
	if c := m[end-1]; c == ')' || c == ']' {
		return false // what a call or a subscript gives is called
	} else if !isPythonNameByte(c) {
		return true
	}
	start := end
	for start > 0 && isPythonNameByte(m[start-1]) {
		start--
	}
	return pythonKeywords[string(m[start:end])]
}

// pythonCloseGroups takes from the start of t the brackets that close groups,
// of depth open brackets.
func pythonCloseGroups(t string, depth int, groups uint64) (string, int) {
	for strings.HasPrefix(t, ")") && depth > 0 && depth <= pythonBrackets && groups&(1<<(depth-1)) != 0 {
		depth--
		t = strings.TrimLeft(t[1:], " \t\f")
	}
	return t, depth
}

// finish is called at the end of the file. What the file passes to its
// functions is what their parameters take; a class is called for its __init__.
func (b *pythonBindings) finish() {
	if b.open() {
		b.giveUp()
		return
	}
	// What the calls of the file's classes pass, and whether one unpacks a
	// mapping.
	var made []pythonArgument
	unpacked := false
	classes := []string{"cls", "__class__"} // what a method calls its class
	for class := range b.classes {
		classes = append(classes, class)
	}
	for _, class := range classes {
		unpacked = unpacked || len(b.calls[pythonUnpackedKeywords+class]) > 0
		for _, args := range [][]pythonArgument{b.calls[class], b.calls[pythonDirectCall+class]} {
			for i, a := range args {
				for len(made) <= i {
					made = append(made, pythonArgument{})
				}
				made[i].kept = made[i].kept || a.kept
				made[i].deps = append(made[i].deps, a.deps...)
			}
		}
	}
	collected := false
	for name, defs := range b.params {
		all := len(b.calls[pythonUnpackedKeywords+name]) > 0 || (name == "__init__" && unpacked)
		for _, params := range defs {
			b.pass(b.calls[pythonDirectCall+name], params)
			if len(params) > 0 && (params[0] == "self" || params[0] == "cls") {
				params = params[1:]
			}
			b.pass(b.calls[name], params)
			if name == "__init__" {
				b.pass(made, params)
			}
			for _, param := range params {
				if strings.HasPrefix(param, "**") {
					collected = true // it takes the arguments passed by keyword
				}
				param = strings.TrimLeft(param, "*")
				if a := b.calls[pythonKeywordArgument+param]; len(a) > 0 {
					b.bind(param, !a[0].kept, a[0].deps)
				}
				if all {
					b.keep(param)
				}
			}
		}
	}
	if !collected {
		return
	}
	for name, a := range b.calls {
		if key, ok := strings.CutPrefix(name, pythonKeywordArgument); ok && !strings.HasPrefix(key, "*") && len(a) > 0 {
			b.bind(pythonItem+key, !a[0].kept, a[0].deps)
		}
	}
}

// pass gives the parameters what the calls pass at their positions.
func (b *pythonBindings) pass(args []pythonArgument, params []string) {
	for i, param := range params {
		if i >= pythonArguments {
			i = pythonArguments - 1
		}
		if strings.HasPrefix(param, "*") {
			// *NAME takes the rest of them, and those after it are given by
			// keyword.
			for ; !strings.HasPrefix(param, "**") && i < len(args); i++ {
				b.bind(param[1:], !args[i].kept, args[i].deps)
			}
			return
		}
		if i >= len(args) {
			return
		}
		b.bind(param, !args[i].kept, args[i].deps)
	}
}

// mask returns the line with its comment blanked and its string literals
// masked: each becomes "..." with every byte between the quotes replaced by
// the literal's fill, and its prefix letters by spaces. A triple-quoted literal
// is masked the same way, its extra quotes as text, so that brackets, quotes
// and = signs are those of the code. The length does not change. through
// reports that the literal open before the line is still open after it: the
// line is all text.
func (b *pythonBindings) mask(line string) (out []byte, through bool) {
	out = []byte(line)
	i := 0
	if b.quote != 0 {
		i = b.maskLiteral(out, 0)
		through = b.quote != 0
	}
	for i < len(out) {
		switch c := out[i]; {
		case c == '#':
			for ; i < len(out); i++ {
				out[i] = ' '
			}
		case c == '"' || c == '\'':
			// The letters before the quote are its prefix, unless a name
			// runs into them.
			p := i
			for p > 0 && i-p < 2 && strings.IndexByte("bBrRuUfF", out[p-1]) >= 0 {
				p--
			}
			if p > 0 && isPythonNameByte(out[p-1]) {
				p = i
			}
			formatted := false
			for k := p; k < i; k++ {
				formatted = formatted || out[k] == 'f' || out[k] == 'F'
				out[k] = ' '
			}
			b.quote = c
			b.triple = i+2 < len(out) && out[i+1] == c && out[i+2] == c
			switch {
			case !formatted:
				b.fill = pyLiteral
			case b.triple:
				b.fill = pyUnread
			default:
				b.fill = pyFormatted
			}
			out[i] = '"'
			i++
			if b.triple {
				out[i], out[i+1] = b.fill, b.fill
				i += 2
			}
			i = b.maskLiteral(out, i)
		default:
			i++
		}
	}
	if b.quote != 0 && !b.triple {
		// Only a backslash at the end of the line continues such a literal.
		n := 0
		for n < len(line) && line[len(line)-1-n] == '\\' {
			n++
		}
		if n%2 == 0 {
			b.giveUp()
		} else {
			b.fill = pyUnread
		}
	}
	return out, through
}

// maskLiteral masks the literal that is open at i and returns the offset after
// it. The literal stays open (b.quote) when the line ends first.
func (b *pythonBindings) maskLiteral(out []byte, i int) int {
	for i < len(out) {
		c := out[i]
		switch {
		case c == '\\':
			out[i] = b.fill
			if i+1 < len(out) {
				out[i+1] = b.fill
			}
			i += 2
		case c != b.quote:
			out[i] = b.fill
			i++
		case !b.triple:
			out[i] = '"'
			b.quote = 0
			return i + 1
		case i+2 < len(out) && out[i+1] == c && out[i+2] == c:
			out[i], out[i+1], out[i+2] = b.fill, b.fill, '"'
			b.quote = 0
			return i + 3
		default:
			out[i] = b.fill
			i++
		}
	}
	return len(out)
}

func isPythonNameByte(c byte) bool {
	return c == '_' || c >= 0x80 || (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z')
}

func isPythonName(s string) bool {
	if s == "" || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isPythonNameByte(s[i]) {
			return false
		}
	}
	return true
}

// pythonTrim trims the white space of m, and s to the same extent.
func pythonTrim(m, s string) (string, string) {
	const space = " \t\n\f\v\r"
	t := strings.TrimLeft(m, space)
	s = s[len(m)-len(t):]
	m = strings.TrimRight(t, space)
	return m, s[:len(m)]
}

// pythonTop returns the offset of the first byte of set outside brackets, at
// or after from, or -1.
func pythonTop(m string, from int, set string) int {
	depth := 0
	for i := from; i < len(m); i++ {
		switch c := m[i]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		case depth == 0 && strings.IndexByte(set, c) >= 0:
			return i
		}
	}
	return -1
}

// pythonTopWord returns the offset of the keyword outside brackets, at or
// after from, or -1.
func pythonTopWord(m string, from int, word string) int {
	depth := 0
	for i := from; i < len(m); i++ {
		switch c := m[i]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		case depth == 0 && c == word[0] && strings.HasPrefix(m[i:], word) &&
			(i == 0 || !isPythonNameByte(m[i-1])) &&
			(i+len(word) == len(m) || !isPythonNameByte(m[i+len(word)])):
			return i
		}
	}
	return -1
}

// pythonSplit cuts m and s at each sep outside brackets.
func pythonSplit(m, s string, sep byte) (ms, ss []string) {
	set := string(sep)
	start := 0
	for {
		i := pythonTop(m, start, set)
		if i < 0 {
			return append(ms, m[start:]), append(ss, s[start:])
		}
		ms, ss = append(ms, m[start:i]), append(ss, s[start:i])
		start = i + 1
	}
}

// pythonClose returns the offset of the bracket that closes the one at open,
// or -1.
func pythonClose(m string, open int) int {
	depth := 0
	for i := open; i < len(m); i++ {
		switch m[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// pythonOpen returns the offset of the bracket that the one at close closes,
// or -1.
func pythonOpen(m string, close int) int {
	depth := 0
	for i := close; i >= 0; i-- {
		switch m[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// pythonKey reads a subscript or a first argument that names what is looked
// up: a string literal, whose text is returned when it is a name, or a name.
func pythonKey(m, s string) (key string, ok bool) {
	m, s = pythonTrim(m, s)
	if isPythonName(m) {
		return "", true
	}
	if len(m) < 2 || m[0] != '"' || m[len(m)-1] != '"' || strings.Trim(m[1:len(m)-1], string(rune(pyLiteral))) != "" {
		return "", false
	}
	if key = s[1 : len(s)-1]; !isPythonName(key) {
		key = ""
	}
	return key, true
}

func (b *pythonBindings) keep(name string) {
	b.bind(name, false, nil)
}

// addSource adds a name to those a value is taken from, once, and reports whether
// there was room for it.
func (b *pythonBindings) addSource(list []string, name string) ([]string, bool) {
	for _, have := range list {
		if have == name {
			return list, true
		}
	}
	if len(list) >= pythonSources || !b.record(len(name)) {
		return list, false
	}
	return append(list, strings.Clone(name)), true
}

// bind records one binding of a name: clean when the value comes from outside
// the file or from the names in deps. A name that takes its value from more
// names than are followed counts as one that holds a value the file writes.
func (b *pythonBindings) bind(name string, clean bool, deps []string) {
	if name == "" || b.unsure {
		return
	}
	if b.bound == nil {
		b.bound, b.kept, b.deps = map[string]bool{}, map[string]bool{}, map[string][]string{}
	}
	if !b.bound[name] {
		if !b.record(len(name)) {
			return
		}
		name = strings.Clone(name) // a slice of the statement would keep all of it
		b.bound[name] = true
	}
	if b.kept[name] {
		return
	}
	clean = clean && len(deps) <= pythonSources
	held, known := b.deps[name]
	for _, d := range deps {
		if !clean {
			break
		}
		if held, clean = b.addSource(held, d); b.unsure {
			return
		}
	}
	if !known || !clean {
		name = strings.Clone(name)
	}
	if !clean {
		delete(b.deps, name)
		b.kept[name] = true
	} else if len(held) > 0 {
		b.deps[name] = held
	}
}

// statement reads one logical line: its calls, and its simple statements,
// between semicolons.
func (b *pythonBindings) statement(m, s string) {
	for _, word := range pythonDynamicWords {
		if strings.Contains(m, word) {
			if pythonDynamic.MatchString(m) {
				b.giveUp()
				return
			}
			break
		}
	}
	b.callSites(m, s)
	for start := 0; start <= len(m) && !b.unsure; {
		end := pythonTop(m, start, ";")
		if end < 0 {
			end = len(m)
		}
		b.simple(m[start:end], s[start:end], 0)
		start = end + 1
	}
}

// callSites reads the calls of a statement, the inner ones first.
func (b *pythonBindings) callSites(m, s string) {
	if strings.IndexByte(m, '(') < 0 {
		return
	}
	var opens [pythonBrackets]int
	depth := 0
	for i := 0; i < len(m) && !b.unsure; i++ {
		switch m[i] {
		case '(', '[', '{':
			if depth < len(opens) {
				opens[depth] = i
			}
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return
			}
			if depth--; depth < len(opens) && m[opens[depth]] == '(' && m[i] == ')' {
				b.call(m, s, opens[depth], i, depth)
			}
		}
	}
}

// call reads one call, whose brackets are at open and close, inside depth
// others. What it passes at a position is what a function of the callee's name
// is given there, and what it passes by keyword is what a parameter of that
// name is given, whatever is called (finish). An argument more than
// pythonNesting brackets deep is not read: it counts as written in the file.
func (b *pythonBindings) call(m, s string, open, close, depth int) {
	end := open
	for end > 0 && (m[end-1] == ' ' || m[end-1] == '\t') {
		end--
	}
	start := end
	for start > 0 && isPythonNameByte(m[start-1]) {
		start--
	}
	callee := m[start:end]
	if !isPythonName(callee) || pythonKeywords[callee] {
		return // a group, or a call of what an expression gives
	}
	before := strings.TrimRight(m[:start], " \t")
	for _, word := range [...]string{"def", "class"} {
		if strings.HasSuffix(before, word) && (len(before) == len(word) || !isPythonNameByte(before[len(before)-len(word)-1])) {
			return // its parameters, or its bases
		}
	}
	ms, ss := pythonSplit(m[open+1:close], s[open+1:close], ',')
	// The arguments of NAME(...) go to the parameters from the first, and
	// those of OBJECT.NAME(...) to the ones after self. A class is passed the
	// receiver (Base.__init__(self, ...)): where the object can be one, they
	// can go to either.
	bound, direct := callee, pythonDirectCall+callee
	if start == 0 || m[start-1] != '.' {
		bound = ""
	} else {
		receiver := pythonBase(m, start-1)
		receiver = receiver[strings.LastIndexByte(receiver, '.')+1:]
		first := strings.Trim(ms[0], " \t")
		if first != "self" && first != "cls" && !b.classes[receiver] && (receiver == "" || receiver[0] < 'A' || receiver[0] > 'Z') {
			direct = ""
		}
	}
	record := func(position int, rest, clean bool, deps []string) {
		if bound != "" {
			b.argument(bound, position, rest, clean, deps)
		}
		if direct != "" {
			b.argument(direct, position, rest, clean, deps)
		}
	}
	position, spread := 0, false
	for i := range ms {
		am, as := pythonTrim(ms[i], ss[i])
		switch {
		case am == "":
		case strings.HasPrefix(am, "**"):
			// A mapping it unpacks can name any parameter.
			b.argument(pythonUnpackedKeywords+callee, 0, false, false, nil)
		case am[0] == '*':
			// What it unpacks goes to this position and to those after it.
			record(position, true, false, nil)
			spread = true
		default:
			name, vm, vs, keyword := pythonKeyword(am, as)
			if !keyword {
				vm, vs = am, as
			}
			clean, deps := false, []string(nil)
			if depth < pythonNesting {
				clean, deps = b.clean(vm, vs, 0)
			}
			switch {
			case keyword:
				b.argument(pythonKeywordArgument+name, 0, false, clean, deps)
			case !spread:
				record(position, false, clean, deps)
				position++
			}
		}
	}
}

// argument records what one call passes at a position of the calls of a name:
// with rest, at that position and all after it.
func (b *pythonBindings) argument(callee string, position int, rest, clean bool, deps []string) {
	if b.unsure {
		return
	}
	if position >= pythonArguments {
		position = pythonArguments - 1
	}
	last := position
	if rest {
		last = pythonArguments - 1
	}
	args, known := b.calls[callee]
	if more := last + 1 - len(args); more > 0 {
		if !b.record(len(callee) + more*pythonArgumentBytes) {
			return
		}
		args = append(args, make([]pythonArgument, more)...)
	}
	for i := position; i <= last; i++ {
		a := &args[i]
		keep := rest || !clean
		for _, d := range deps {
			if a.kept || keep {
				break
			}
			var ok bool
			if a.deps, ok = b.addSource(a.deps, d); b.unsure {
				return
			} else if !ok {
				keep = true
			}
		}
		if keep {
			*a = pythonArgument{kept: true}
		}
	}
	if b.calls == nil {
		b.calls = map[string][]pythonArgument{}
	}
	if !known {
		callee = strings.Clone(callee)
	}
	b.calls[callee] = args
}

// pythonKeyword splits a keyword argument, NAME=value.
func pythonKeyword(m, s string) (name, vm, vs string, ok bool) {
	eq := pythonTop(m, 0, "=")
	if eq <= 0 || (eq+1 < len(m) && m[eq+1] == '=') {
		return "", "", "", false
	}
	if name = strings.TrimRight(m[:eq], " \t"); !isPythonName(name) {
		return "", "", "", false
	}
	vm, vs = pythonTrim(m[eq+1:], s[eq+1:])
	return name, vm, vs, true
}

// pythonLeading returns the word a statement starts with, or nothing when it
// starts with something else.
func pythonLeading(m string) string {
	if at := pythonWord.FindStringIndex(m); at != nil && at[0] == 0 {
		return m[:at[1]]
	}
	return ""
}

// simple reads one simple statement, or a compound statement's header and the
// statement after its colon.
func (b *pythonBindings) simple(m, s string, nesting int) {
	m, s = pythonTrim(strings.TrimPrefix(m, "\ufeff"), strings.TrimPrefix(s, "\ufeff"))
	if nesting > pythonNesting {
		b.giveUp()
		return
	}
	if m == "" {
		return // a comment: it leaves the decorators above it standing
	}
	decorated := b.decorated
	b.decorated = m[0] == '@' && (decorated || pythonCalledWith(m))
	word := pythonLeading(m)
	if word == "async" {
		m, s = pythonTrim(m[len(word):], s[len(word):])
		word = pythonLeading(m)
	}
	if word == "import" || word == "from" {
		b.imports(m)
		return
	}
	if strings.Contains(m, ":=") {
		for _, w := range pythonWalrus.FindAllStringSubmatch(m, -1) {
			b.keep(w[1])
		}
	}
	if strings.Contains(m, "for") {
		for _, l := range pythonLoop.FindAllStringSubmatch(m, -1) {
			for _, name := range pythonWord.FindAllString(l[1], -1) {
				b.keep(name)
			}
		}
	}
	if strings.Contains(m, ".setdefault") {
		b.setDefaults(m, s)
	}
	if strings.Contains(m, ".update") {
		b.updates(m, s)
	}
	header := false
	switch word {
	case "def":
		b.function(m, s, decorated)
		header = true
	case "class":
		if name := pythonWord.FindString(m[len(word):]); name != "" && b.record(len(name)) {
			if b.classes == nil {
				b.classes = map[string]bool{}
			}
			b.classes[strings.Clone(name)] = true
			b.keep(name) // it holds no string, and a call of it can give anything
		}
		header = true
	case "with", "except":
		for _, a := range pythonAs.FindAllStringSubmatch(m, -1) {
			b.keep(a[1])
		}
		// ... as (NAME, OTHER)
		for _, loc := range pythonAsGroup.FindAllStringIndex(m, -1) {
			if open := loc[1] - 1; pythonClose(m, open) > open {
				end := pythonClose(m, open) + 1
				b.target(m[open:end], s[open:end], false, nil)
			}
		}
		header = true
	case "for", "while", "if", "elif", "else", "try", "finally":
		header = true
	case "return", "raise", "assert", "del", "pass", "break", "continue", "global", "nonlocal", "yield", "await":
		return
	}
	if word == "case" || word == "match" {
		// match SUBJECT: and case PATTERN:, which binds the names of its
		// pattern. A name of that spelling is followed by an operator.
		rest := strings.TrimLeft(m[len(word):], " \t")
		if colon := pythonTop(m, 0, ":"); colon >= 0 && rest != "" && !strings.ContainsRune("=:.,", rune(rest[0])) {
			if word == "case" {
				for _, name := range pythonWord.FindAllString(m[len(word):colon], -1) {
					b.keep(name)
				}
			}
			header = true
		}
	}
	if !header {
		b.assign(m, s)
		return
	}
	from := 0
	if word == "def" {
		// The colon after the parameters, not one inside them.
		if open := strings.IndexByte(m, '('); open >= 0 {
			if from = pythonClose(m, open); from < 0 {
				return
			}
		}
	}
	if colon := pythonTop(m, from, ":"); colon >= 0 && colon+1 < len(m) {
		b.simple(m[colon+1:], s[colon+1:], nesting+1)
	}
}

// pythonOutside reports whether a module of that name gives values from
// outside the file: the environment, a prompt, a reader of an environment
// file, or a function that only encodes its argument.
func pythonOutside(module string) bool {
	switch module {
	case "os", "getpass", "urllib", "urllib.parse":
		return true
	case "decouple", "environ", "environs", "starlette.config":
		return true
	}
	return false
}

// imports reads an import statement. An imported name holds what another
// module wrote, which is not read: it keeps the finding.
func (b *pythonBindings) imports(m string) {
	list, outside, from := strings.TrimPrefix(m, "import"), false, false
	if f := pythonFrom.FindStringSubmatch(strings.ReplaceAll(m, "\n", " ")); f != nil {
		list, outside, from = f[2], pythonOutside(f[1]), true
		if strings.Contains(list, "*") {
			b.star = b.star || !outside
			return
		}
	} else if strings.HasPrefix(m, "from") {
		b.giveUp()
		return
	}
	for _, item := range strings.Split(strings.NewReplacer("(", " ", ")", " ").Replace(list), ",") {
		f := strings.Fields(item)
		if len(f) == 0 {
			continue
		}
		if len(f) != 1 && !(len(f) == 3 && f[1] == "as") {
			b.giveUp()
			return
		}
		name := f[len(f)-1]
		if !from {
			outside = pythonOutside(f[0])
			if len(f) == 1 {
				name, _, _ = strings.Cut(name, ".") // import a.b binds a
				outside = pythonOutside(name)
			}
		}
		b.bind(name, outside, nil)
	}
}

// pythonCalledWith reports whether a decorator is called with arguments:
// @NAME(...), and not @NAME or @NAME().
func pythonCalledWith(m string) bool {
	for i := 0; i < len(m); i++ {
		if m[i] != '(' {
			continue
		}
		if rest := strings.TrimLeft(m[i+1:], " \t\r\n\f"); rest == "" || rest[0] != ')' {
			return true
		}
	}
	return false
}

// function reads def NAME(PARAMETERS). decorated says that a decorator above
// it is called with arguments.
func (b *pythonBindings) function(m, s string, decorated bool) {
	name := pythonWord.FindString(m[len("def"):])
	b.keep(name) // it holds no string, and a call of it can give anything
	open := strings.IndexByte(m, '(')
	if open < 0 {
		return
	}
	end := pythonClose(m, open)
	if end < 0 {
		return
	}
	var params []string
	ms, ss := pythonSplit(m[open+1:end], s[open+1:end], ',')
	for i := range ms {
		pm, ps := pythonTrim(ms[i], ss[i])
		stars := ""
		for strings.HasPrefix(pm, "*") {
			pm, ps = pythonTrim(pm[1:], ps[1:])
			if len(stars) < 2 {
				stars += "*"
			}
		}
		param := pythonWord.FindString(pm)
		if param == "" || !strings.HasPrefix(pm, param) {
			if stars == "*" && pm == "" {
				params = append(params, stars) // those after it are given by keyword
			}
			continue
		}
		// A parameter takes its value from its default, from the calls of the
		// function (finish), and from a decorator that is called with
		// arguments, which can pass it any of them.
		if decorated {
			b.keep(param)
		} else if eq := pythonTop(pm, len(param), "="); eq >= 0 {
			clean, deps := b.clean(pm[eq+1:], ps[eq+1:], 0)
			b.bind(param, clean, deps)
		} else {
			b.bind(param, true, nil)
		}
		if !b.record(len(param)) {
			return
		}
		params = append(params, stars+strings.Clone(param))
	}
	if name == "" || len(params) == 0 || !b.record(len(name)) {
		return
	}
	if b.params == nil {
		b.params = map[string][][]string{}
	}
	if _, ok := b.params[name]; !ok {
		name = strings.Clone(name)
	}
	b.params[name] = append(b.params[name], params)
}

// setDefaults reads MAPPING.setdefault(KEY, value): one more value the key can
// hold.
func (b *pythonBindings) setDefaults(m, s string) {
	for _, loc := range pythonSetDefault.FindAllStringIndex(m, -1) {
		open := loc[1] - 1
		end := pythonClose(m, open)
		if end < 0 {
			continue
		}
		ms, ss := pythonSplit(m[open+1:end], s[open+1:end], ',')
		if len(ms) < 2 {
			continue
		}
		clean, deps := b.clean(ms[1], ss[1], 0)
		b.item(pythonBase(m, loc[0]), ms[0], ss[0], clean, deps)
	}
}

// item records a value written to MAPPING[KEY]. A key that is written out is
// that key in every mapping. Under any other key the value is one more the
// mapping can hold; the environment, which is read in more ways than by its
// name, is then not followed.
func (b *pythonBindings) item(mapping, km, ks string, clean bool, deps []string) {
	key, ok := pythonKey(km, ks)
	switch {
	case ok && key != "":
		b.bind(pythonItem+key, clean, deps)
	case pythonEnvironment(mapping):
		b.giveUp()
	default:
		// NAME[...][KEY] is one more value the name can give.
		root := pythonWord.FindString(mapping)
		if root != "" && strings.HasPrefix(mapping, root) && !strings.ContainsAny(mapping[len(root):], ".(") {
			b.bind(root, clean, deps)
		}
	}
}

// pythonEnvironment reports whether the text names the process environment.
func pythonEnvironment(mapping string) bool {
	return mapping == "os.environ" || mapping == "environ"
}

// pythonBase returns the dotted name that ends at offset end: the object a
// method is called on.
func pythonBase(m string, end int) string {
	start := end
	for start > 0 && (isPythonNameByte(m[start-1]) || m[start-1] == '.') {
		start--
	}
	return m[start:end]
}

// updates reads MAPPING.update(KEY=value, {"KEY": value}, other). What is not
// read key by key is one more value the mapping can hold, and the environment
// is then not followed.
func (b *pythonBindings) updates(m, s string) {
	for _, loc := range pythonUpdate.FindAllStringIndex(m, -1) {
		open := loc[1] - 1
		end := pythonClose(m, open)
		if end < 0 {
			continue
		}
		mapping := pythonBase(m, loc[0])
		ms, ss := pythonSplit(m[open+1:end], s[open+1:end], ',')
		for i := range ms {
			am, as := pythonTrim(ms[i], ss[i])
			if am == "" {
				continue
			}
			if name, vm, vs, ok := pythonKeyword(am, as); ok {
				clean, deps := b.clean(vm, vs, 0)
				b.bind(pythonItem+name, clean, deps)
				continue
			}
			if b.entries(am, as) {
				continue
			}
			if pythonEnvironment(mapping) {
				b.giveUp()
				return
			}
			if isPythonName(mapping) {
				clean, deps := b.clean(am, as, 0)
				b.bind(mapping, clean, deps)
			}
		}
	}
}

// entries binds the keys of a mapping display, {"KEY": value}, and reports
// whether m is one whose keys are all written out.
func (b *pythonBindings) entries(m, s string) bool {
	m, s = pythonTrim(m, s)
	if len(m) < 2 || m[0] != '{' || pythonClose(m, 0) != len(m)-1 {
		return false
	}
	ms, ss := pythonSplit(m[1:len(m)-1], s[1:len(s)-1], ',')
	for i := range ms {
		em, es := pythonTrim(ms[i], ss[i])
		if em == "" {
			continue
		}
		colon := pythonTop(em, 0, ":")
		if colon < 0 {
			return false
		}
		key, ok := pythonKey(em[:colon], es[:colon])
		if !ok || key == "" {
			return false
		}
		clean, deps := b.clean(em[colon+1:], es[colon+1:], 0)
		b.bind(pythonItem+key, clean, deps)
	}
	return true
}

// assign reads TARGET = TARGET = VALUE, TARGET += VALUE and NAME: TYPE, and
// reports whether the statement is one of them.
func (b *pythonBindings) assign(m, s string) bool {
	var cuts []int
	augmented := false
	depth := 0
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth > 0 {
				depth--
			}
		case c != '=' || depth != 0:
		case i+1 < len(m) && m[i+1] == '=':
			i++ // ==
		case i > 0 && strings.IndexByte("+-*/%&|^@", m[i-1]) >= 0,
			i > 1 && (m[i-1] == '<' || m[i-1] == '>') && m[i-2] == m[i-1]:
			cuts, augmented = append(cuts, i), true
		case i > 0 && strings.IndexByte("!<>:", m[i-1]) >= 0:
			// != <= >= :=
		default:
			cuts = append(cuts, i)
		}
	}
	// The = of a lambda's parameter is not the statement's.
	if lambda := pythonTopWord(m, 0, "lambda"); lambda >= 0 {
		for len(cuts) > 0 && cuts[len(cuts)-1] > lambda {
			cuts = cuts[:len(cuts)-1]
		}
	}
	switch {
	case len(cuts) == 0:
		// NAME: TYPE declares a name and gives it no value.
		colon := pythonTop(m, 0, ":")
		if colon < 0 {
			return false
		}
		if name := strings.TrimRight(m[:colon], " \t"); isPythonName(name) {
			b.bind(name, true, nil)
			return true
		}
		return false
	case augmented:
		t := strings.TrimRight(m[:cuts[0]], "+-*/%&|^@<>")
		if pythonEnvironment(strings.Trim(t, " \t")) {
			// os.environ |= {"KEY": value}
			if !b.entries(m[cuts[0]+1:], s[cuts[0]+1:]) {
				b.giveUp()
			}
			return true
		}
		b.target(t, s[:len(t)], false, nil)
		return true
	}
	last := cuts[len(cuts)-1]
	clean, deps := b.clean(m[last+1:], s[last+1:], 0)
	if len(deps) > 1 && (len(cuts) > 1 || strings.IndexByte(m[:last], ',') >= 0) {
		deps = b.together(deps)
	}
	start := 0
	for _, c := range cuts {
		if strings.Trim(m[start:c], " \t") == "os.environ" {
			// The environment is replaced: by what, key by key.
			if !b.entries(m[last+1:], s[last+1:]) {
				b.giveUp()
				return true
			}
		} else {
			b.target(m[start:c], s[start:c], clean, deps)
		}
		start = c + 1
	}
	return true
}

// together returns one name that stands for those in deps, so that the many
// targets of one statement cost one record each and not one for each of the
// names its value comes from.
func (b *pythonBindings) together(deps []string) []string {
	b.nodes++
	node := pythonNode + strconv.Itoa(b.nodes)
	b.bind(node, true, deps)
	return []string{node}
}

// target binds the names of one assignment target: a name, the members of a
// tuple, or MAPPING[KEY]. An attribute is another object's name, and text that
// is none of these is not a statement that can be followed.
func (b *pythonBindings) target(m, s string, clean bool, deps []string) {
	m, s = pythonTrim(m, s)
	if colon := pythonTop(m, 0, ":"); colon >= 0 {
		m, s = pythonTrim(m[:colon], s[:colon]) // NAME: TYPE = value
	}
	for strings.HasPrefix(m, "*") {
		m, s = pythonTrim(m[1:], s[1:])
	}
	if len(m) >= 2 && (m[0] == '(' || m[0] == '[') && pythonClose(m, 0) == len(m)-1 {
		b.target(m[1:len(m)-1], s[1:len(s)-1], clean, deps)
		return
	}
	if ms, ss := pythonSplit(m, s, ','); len(ms) > 1 {
		// Which value goes to which name is not worked out.
		for i := range ms {
			b.target(ms[i], ss[i], clean, deps)
		}
		return
	}
	// type NAME = ... names an alias.
	if rest := strings.TrimPrefix(m, "type"); len(rest) < len(m) && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
		m, s = pythonTrim(rest, s[len(m)-len(rest):])
	}
	switch {
	case m == "":
	case isPythonName(m):
		b.bind(m, clean, deps)
	case strings.HasSuffix(m, "]"):
		open := pythonOpen(m, len(m)-1)
		if open <= 0 {
			b.giveUp()
			return
		}
		b.item(strings.TrimRight(m[:open], " \t"), m[open+1:len(m)-1], s[open+1:len(s)-1], clean, deps)
	case pythonAttribute(m):
	default:
		b.giveUp()
	}
}

// pythonAttribute reports whether m ends with .NAME.
func pythonAttribute(m string) bool {
	i := len(m)
	for i > 0 && isPythonNameByte(m[i-1]) {
		i--
	}
	return i < len(m) && strings.HasSuffix(strings.TrimRight(m[:i], " \t"), ".")
}

// clean reports whether the expression can only give a value that comes from
// outside the file, and the names whose values it can give. It knows a few
// forms and says no to every other:
//
//	None, True, False, ""
//	NAME, NAME["KEY"], NAME.get("KEY"), NAME.get("KEY", clean)
//	os.environ["KEY"], os.environ.get("KEY"), os.getenv("KEY"), each with a
//	  clean fallback, and env("KEY"), env.str("KEY"), config("KEY")
//	getpass.getpass(...), input(...)
//	os.environ, os.environ.copy(), dict(os.environ)
//	Env(...), Config(...), AutoConfig(...), RepositoryEnv(...): what reads an
//	  environment file, with options and the types of settings for arguments
//	quote_plus(clean), quote(clean), str(clean)
//	clean.strip(), clean.encode(), clean.decode()
//	f"{NAME}{NAME['KEY']}", with nothing but fields
//	(clean), clean, clean   |   clean or clean   |   clean if ... else clean
//
// A form that starts with a name (os, getenv, config, quote) is that form only
// while the file leaves the name alone: the name is one of those returned.
func (b *pythonBindings) clean(m, s string, nesting int) (bool, []string) {
	m, s = pythonTrim(m, s)
	if len(m) > pythonExpressionBytes || nesting > pythonNesting {
		return false, nil
	}
	for len(m) >= 2 && m[0] == '(' && pythonClose(m, 0) == len(m)-1 {
		m, s = pythonTrim(m[1:len(m)-1], s[1:len(s)-1])
	}
	if m == "" {
		return false, nil
	}
	all := func(ms, ss []string) (bool, []string) {
		var deps []string
		for i := range ms {
			if strings.Trim(ms[i], " \t\n") == "" && i == len(ms)-1 && i > 0 {
				continue // (value,)
			}
			clean, d := b.clean(ms[i], ss[i], nesting+1)
			if !clean {
				return false, nil
			}
			deps = append(deps, d...)
		}
		return true, deps
	}
	if ms, ss := pythonSplit(m, s, ','); len(ms) > 1 {
		return all(ms, ss)
	}
	if i := pythonTopWord(m, 0, "if"); i > 0 {
		j := pythonTopWord(m, i, "else")
		if j < 0 {
			return false, nil
		}
		return all([]string{m[:i], m[j+len("else"):]}, []string{s[:i], s[j+len("else"):]})
	}
	for _, word := range []string{"or", "and"} {
		if i := pythonTopWord(m, 0, word); i > 0 {
			return all([]string{m[:i], m[i+len(word):]}, []string{s[:i], s[i+len(word):]})
		}
	}

	switch m {
	case "None", "True", "False", `""`:
		return true, nil
	case "os.environ":
		return true, []string{"os"}
	}
	if isPythonName(m) {
		switch m {
		case "lambda", "not", "await", "yield":
			return false, nil
		}
		return true, []string{m}
	}
	if m[0] == '"' && m[len(m)-1] == '"' {
		// An f-string of fields only gives what its fields give.
		if len(m) < 3 || strings.Trim(m[1:len(m)-1], string(rune(pyFormatted))) != "" {
			return false, nil
		}
		text := s[1 : len(s)-1]
		if pythonReplacementField.ReplaceAllString(text, "") != "" {
			return false, nil
		}
		var deps []string
		for _, f := range pythonReplacementField.FindAllString(text, -1) {
			field := pythonDBField.FindStringSubmatch(f)
			if field == nil {
				return false, nil
			}
			deps = append(deps, field[1])
			if field[2] != "" {
				deps = append(deps, pythonItem+strings.Trim(field[2], `'"`))
			}
		}
		return true, deps
	}
	switch m[len(m)-1] {
	case ']':
		open := pythonOpen(m, len(m)-1)
		if open <= 0 {
			return false, nil
		}
		base := strings.TrimRight(m[:open], " \t")
		key, ok := pythonKey(m[open+1:len(m)-1], s[open+1:len(s)-1])
		if !ok || !(base == "os.environ" || isPythonName(base)) {
			return false, nil
		}
		root, _, _ := strings.Cut(base, ".")
		deps := []string{root}
		if key != "" {
			deps = append(deps, pythonItem+key)
		}
		return true, deps
	case ')':
		open := pythonOpen(m, len(m)-1)
		if open <= 0 {
			return false, nil
		}
		return b.cleanCall(m, s, open, nesting)
	}
	return false, nil
}

// cleanCall is clean for CALLEE(ARGUMENTS), whose bracket opens at open.
func (b *pythonBindings) cleanCall(m, s string, open, nesting int) (bool, []string) {
	callee := strings.TrimRight(m[:open], " \t")
	var ms, ss []string
	if strings.Trim(m[open+1:len(m)-1], " \t\n") != "" {
		ms, ss = pythonSplit(m[open+1:len(m)-1], s[open+1:len(s)-1], ',')
		if strings.Trim(ms[len(ms)-1], " \t\n") == "" {
			ms, ss = ms[:len(ms)-1], ss[:len(ss)-1] // a trailing comma
		}
	}
	// arg is argument i, without its keyword.
	arg := func(i int) (string, string) {
		am, as := pythonTrim(ms[i], ss[i])
		if _, vm, vs, ok := pythonKeyword(am, as); ok {
			return vm, vs
		}
		return am, as
	}
	// rest is clean for the arguments from i on. With options, an argument
	// that is a string literal or a name is an option of the call, not a value
	// it gives.
	rest := func(i int, options bool) (bool, []string) {
		var deps []string
		for ; i < len(ms); i++ {
			am, as := arg(i)
			if _, option := pythonKey(am, as); options && option {
				continue
			}
			clean, d := b.clean(am, as, nesting+1)
			if !clean {
				return false, nil
			}
			deps = append(deps, d...)
		}
		return true, deps
	}
	// The callee is what it is taken for only while its first name is.
	root, _, _ := strings.Cut(callee, ".")
	named := func(clean bool, deps []string) (bool, []string) {
		if !clean {
			return false, nil
		}
		return true, append(deps, root)
	}
	switch callee {
	case "os.environ.get", "os.getenv", "environ.get", "getenv", "env", "env.str", "config":
		// A reader of the environment: the key, then a fallback.
		if len(ms) == 0 {
			return false, nil
		}
		key, ok := pythonKey(ms[0], ss[0])
		if !ok {
			return false, nil
		}
		clean, deps := rest(1, false)
		if key != "" {
			deps = append(deps, pythonItem+key)
		}
		return named(clean, deps)
	case "getpass.getpass", "getpass", "input":
		if len(ms) > 1 {
			return false, nil
		}
		return named(rest(0, true))
	case "os.environ.copy", "environ.copy":
		return named(len(ms) == 0, nil)
	case "dict":
		if len(ms) == 1 {
			switch a := strings.Trim(ms[0], " \t\n"); a {
			case "os.environ":
				return named(true, []string{"os"})
			case "environ":
				return named(true, []string{a})
			}
		}
		return false, nil
	case "quote_plus", "quote", "urllib.parse.quote_plus", "urllib.parse.quote", "parse.quote_plus", "parse.quote", "str":
		// Encodes its first argument; the others are options.
		if len(ms) == 0 {
			return false, nil
		}
		am, as := arg(0)
		clean, deps := b.clean(am, as, nesting+1)
		if !clean {
			return false, nil
		}
		clean, more := rest(1, true)
		return named(clean, append(deps, more...))
	}
	dot := strings.LastIndexByte(callee, '.')
	switch callee[dot+1:] {
	case "Env", "Config", "AutoConfig", "RepositoryEnv", "RepositoryIni":
		// What reads an environment file. A string among its arguments is a
		// path or a prefix; the others are the types of settings, their
		// defaults and what it reads from.
		var deps []string
		for i := range ms {
			am, as := arg(i)
			if _, text := pythonKey(am, as); text && !isPythonName(am) {
				continue
			}
			clean, d := b.clean(am, as, nesting+1)
			if !clean {
				return false, nil
			}
			deps = append(deps, d...)
		}
		return named(true, deps)
	}
	if dot <= 0 {
		return false, nil
	}
	switch callee[dot+1:] {
	case "get":
		// MAPPING.get("KEY", fallback)
		base := callee[:dot]
		if !isPythonName(base) || len(ms) == 0 {
			return false, nil
		}
		key, ok := pythonKey(ms[0], ss[0])
		if !ok {
			return false, nil
		}
		clean, deps := rest(1, false)
		if !clean {
			return false, nil
		}
		deps = append(deps, base)
		if key != "" {
			deps = append(deps, pythonItem+key)
		}
		return true, deps
	case "strip", "lstrip", "rstrip", "encode", "decode":
		clean, deps := b.clean(m[:dot], s[:dot], nesting+1)
		if !clean {
			return false, nil
		}
		clean, more := rest(0, true)
		return clean, append(deps, more...)
	}
	return false, nil
}
