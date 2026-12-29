package secrets

import "strings"

// Literal is one string literal in a line of source: its quotes at Start..End,
// its content at Inner..InnerEnd.
type Literal struct {
	Start, End      int
	Inner, InnerEnd int
}

// Literals finds the string literals in source, left to right.
//
// It reads quoting, not a language: a literal opens at `"`, `'` or a backtick
// (three of the first two open a triple-quoted one), a backslash takes the
// next byte with it, and the literal closes at the same quote. That is enough
// for the languages the bundled rules cover, and it errs one way only. A
// literal that never closes runs to the end of the text: the rest of a
// multi-line string is credential, and an apostrophe in a trailing comment
// costs the words after it and nothing else.
//
// An empty literal holds nothing and is not returned.
func Literals(source string) []Literal {
	var out []Literal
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
			out = append(out, Literal{Start: i, End: end, Inner: inner, InnerEnd: innerEnd})
		}
		i = end
	}
	return out
}

// RedactLiterals returns source with the content of every string literal
// replaced by its marker (RedactValue), and where each marker stands in the
// result. The quotes stay, as they do around a value the scanner redacts, so a
// reader still sees a string where one stood. Content that already is one
// marker is left: redacting it again would describe the marker, not the value.
//
// It is for a line that a rule has said holds a credential, where the shape of
// a literal says nothing about whether it is safe to print.
func RedactLiterals(source string) (redacted string, markers [][2]int) {
	var sb strings.Builder
	prev := 0
	for _, l := range Literals(source) {
		content := source[l.Inner:l.InnerEnd]
		if markerRE.FindString(content) == content {
			continue
		}
		sb.WriteString(source[prev:l.Inner])
		start := sb.Len()
		sb.WriteString(redactionMarker(content))
		markers = append(markers, [2]int{start, sb.Len()})
		prev = l.InnerEnd
	}
	sb.WriteString(source[prev:])
	return sb.String(), markers
}
