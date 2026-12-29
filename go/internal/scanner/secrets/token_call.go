package secrets

import (
	"regexp"
	"sort"
	"strings"
)

// tokenCallRE matches the opening of a call that signs or verifies a token:
// group 1 is the dotted path the function is called on (empty for a call by
// its bare name), group 2 the function.
var tokenCallRE = regexp.MustCompile(`((?:[A-Za-z_$][\w$]*\s*\.\s*)*)\b(decode|encode|verify|sign)\s*\(`)

// tokenLibraryNames are what the path of a token call contains: the module or
// object of the libraries that sign and verify tokens (PyJWT, python-jose,
// Authlib, jsonwebtoken, jose).
var tokenLibraryNames = []string{"jwt", "jws", "jose", "jsonwebtoken"}

// tokenKeyNames are the names the key of a token call is passed by.
var tokenKeyNames = map[string]bool{"key": true, "secret": true}

// argumentNameRE matches the name of an argument passed by name; `==` is a
// comparison, not a name.
var argumentNameRE = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=(?:[^=]|$)`)

// tokenCallKeySpans returns the content of each string literal that is the key
// of a call that signs or verifies a token.
//
// Such a call takes its key second, or by the name key or secret, in every
// library the bundled rules cover. Only a literal that opens that argument is
// taken, with its string prefix if it has one: it is the key, or the start of
// one that is concatenated. A name, a lookup such as os.environ["JWT_SECRET"],
// an interpolated literal and an empty one are not a key written in the
// source, and every other argument is left as it is: the options and the
// algorithm names are what a finding about the call reports.
//
// The call is recognised by the library in its path (jwt.decode,
// jose.jwt.encode, jsonwebtoken.verify). bare also takes a call by its bare
// name (`from jwt import decode`), for text a rule has already said is a
// token call; a method on any other object is never taken, since
// raw.decode("utf-8", "ignore") is on most such lines.
//
// A key that a call wraps (bytes("..."), an environment default) is not
// recognised here.
func tokenCallKeySpans(text string, bare bool) [][2]int {
	calls := tokenCallRE.FindAllStringSubmatchIndex(text, -1)
	if calls == nil {
		return nil
	}
	lits := Literals(text)
	var spans [][2]int
	for _, c := range calls {
		if !tokenCallee(text, c, bare) {
			continue
		}
		positional := 0
		for _, arg := range callArguments(text, c[1], lits) {
			value := arg[0]
			isKey := false
			if m := argumentNameRE.FindStringSubmatchIndex(text[arg[0]:arg[1]]); m != nil {
				isKey = tokenKeyNames[text[arg[0]+m[2]:arg[0]+m[3]]]
				value = arg[0] + m[3]
				for value < arg[1] && text[value] != '=' {
					value++
				}
				value++
			} else {
				isKey = positional == 1
				positional++
			}
			if !isKey {
				continue
			}
			if sp, ok := openingLiteral(text, value, arg[1], lits); ok {
				spans = append(spans, sp)
			}
		}
	}
	return spans
}

// tokenCallee reports whether the call matched by c is one that signs or
// verifies a token.
func tokenCallee(text string, c []int, bare bool) bool {
	path := strings.ToLower(text[c[2]:c[3]])
	if path == "" {
		// A bare name, unless it is a method on an expression: `x().decode(`.
		i := c[4] - 1
		for i >= 0 && (text[i] == ' ' || text[i] == '\t') {
			i--
		}
		return bare && (i < 0 || text[i] != '.')
	}
	for _, name := range tokenLibraryNames {
		if strings.Contains(path, name) {
			return true
		}
	}
	return false
}

// maxCallBytes is how far into a call its arguments are read. The key is the
// second argument, so it starts well inside; the bound keeps a long line of
// calls that never close from costing each of them a read to the end of it.
const maxCallBytes = 4 << 10

// callArguments returns the extent of each argument of the call whose opening
// parenthesis ends at open. Brackets nest and a string literal is passed over
// whole, so a comma inside either divides nothing. A call the text ends inside
// (a line that was cut) ends with the text, and one longer than maxCallBytes
// is read that far.
func callArguments(text string, open int, lits []Literal) [][2]int {
	var args [][2]int
	limit := len(text)
	if open+maxCallBytes < limit {
		limit = open + maxCallBytes
	}
	depth, start := 0, open
	li := sort.Search(len(lits), func(k int) bool { return lits[k].Start >= open })
	for i := open; i < limit; i++ {
		for li < len(lits) && lits[li].Start < i {
			li++
		}
		if li < len(lits) && lits[li].Start == i {
			i = lits[li].End - 1
			continue
		}
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return append(args, [2]int{start, i})
			}
			depth--
		case ',':
			if depth == 0 {
				args = append(args, [2]int{start, i})
				start = i + 1
			}
		}
	}
	if limit < start {
		limit = start
	}
	return append(args, [2]int{start, limit})
}

// maskedLiteral is what stands in a sink for a literal an analyzer took out of
// it (the Semgrep scanner's maskStringLiterals): no value is left to replace.
const maskedLiteral = "…"

// openingLiteral returns the content of the string literal that opens
// text[from:to], after an optional string prefix (b, r, u, f and their pairs).
// It reports false when the text opens with anything else, and for a literal
// that names no value of its own: an empty one, a placeholder, an f-string
// that interpolates, one an analyzer already masked.
func openingLiteral(text string, from, to int, lits []Literal) ([2]int, bool) {
	for from < to && (text[from] == ' ' || text[from] == '\t') {
		from++
	}
	prefix := from
	for from < to && from-prefix < 2 && strings.IndexByte("bBrRuUfF", text[from]) >= 0 {
		from++
	}
	k := sort.Search(len(lits), func(k int) bool { return lits[k].Start >= from })
	if k == len(lits) || lits[k].Start != from {
		return [2]int{}, false
	}
	l := lits[k]
	content := text[l.Inner:l.InnerEnd]
	interpolated := strings.ContainsAny(text[prefix:from], "fF") && strings.Contains(content, "{")
	if placeholderValue(content) || interpolated || content == maskedLiteral {
		return [2]int{}, false
	}
	return [2]int{l.Inner, l.InnerEnd}, true
}
