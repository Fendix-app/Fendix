package secrets

import (
	"regexp"
	"strings"
)

// connectionStringSpans returns the credential spans of one
// DB_CONNECTION_STRING match (R-013).
//
// The rule's regex finds a connection string and marks where its password
// starts, but its capture stops at the first ; & ' " or whitespace (JDBC
// properties) or at the first @ (URL userinfo). All of those can occur inside
// a password, and redacting only the capture published the rest:
// `password={Pw;RestOfSecret9}` was evidence `password=[REDACTED len=3];RestOfSecret9}`.
// This function decides where the password ENDS, and errs towards redacting
// more: when the end is ambiguous, the extra text is redacted, never shown.
//
//   - URL userinfo (scheme://user:PASSWORD@host): the password runs to the
//     LAST @ of the authority, which ends at the first / ? # whitespace or
//     closing quote after the capture, as URL parsers split userinfo from the
//     host at the last @. A credential in the URL's query
//     (?sslpassword=VALUE) is a further span, which connectionQuerySpans
//     returns.
//   - JDBC property (password=PASSWORD): a value that starts with { is a SQL
//     Server braced value and runs to its closing } (}} is an escaped brace).
//     Any other value runs to the next ; or & (or &amp;) that starts another
//     key=value property, to the closing quote of the string literal it sits
//     in (a backslash escapes the next byte), or to whitespace that starts
//     another connection string; outside a literal, otherwise to the end of
//     the line. So an unencoded & or ; that does not start a property, a quote
//     of the other kind, a space inside a literal, $, @ and %-escapes are all
//     part of the password.
//   - Every further password= property of the same connection string is
//     returned as a span too: FindAll resumes after the first match and only
//     restarts at a new `jdbc:`, so a second password in one URL was never
//     matched and was published in full. A property with another name that
//     holds a credential (sslpassword=, token=) is a further span, which
//     jdbcPropertySpans returns.
//
// The match itself, and so detection, is unchanged; only the redacted extent
// grows. The first span starts where the capture does, so the identifier and
// placeholder classification still see the value at the same place.
func connectionStringSpans(line string, sub []int) [][2]int {
	if len(sub) >= 4 && sub[2] >= 0 {
		start, end := sub[2], sub[3]
		return [][2]int{{start, userinfoPasswordEnd(line, end)}}
	}
	if len(sub) < 6 || sub[4] < 0 {
		return nil
	}
	start := sub[4]
	quote := literalQuote(line, start)
	end := propertyValueEnd(line, start, quote)
	if end < sub[5] {
		end = sub[5]
	}
	spans := [][2]int{{start, end}}

	// Further password properties of the same connection string.
	stop := connectionStringEnd(line, end, quote)
	lower := strings.ToLower(line)
	for pos := end; pos < stop; {
		i := strings.Index(lower[pos:stop], "password=")
		if i < 0 {
			break
		}
		k := pos + i
		vs := k + len("password=")
		pos = vs
		if k == 0 || !strings.ContainsRune("?;&", rune(line[k-1])) {
			continue // `xpassword=`, or not a property boundary
		}
		if vs >= stop || strings.ContainsRune("$&;\"' \t", rune(line[vs])) {
			continue // empty, or an interpolation the rule does not report
		}
		ve := propertyValueEnd(line, vs, quote)
		if ve > stop {
			ve = stop
		}
		spans = append(spans, [2]int{vs, ve})
		pos = ve
	}
	return spans
}

// queryCredentialRE matches a credential in the query of a URL, or among the
// properties of a JDBC connection string: a property named for one
// (sslpassword=), or one inside a property's value
// (authMechanismProperties=AWS_SESSION_TOKEN:...). pass and auth name one as a
// whole word (pass=, db_pass=, x-auth=), not as the end of another (bypass=,
// oauth=) or the start of one (authSource=). A path to a key file (sslkey=) is
// not a credential. The match ends where the value starts.
var queryCredentialRE = regexp.MustCompile(`(?i)[?&;=,](?:[\w.\-]*(?:password|passwd|pwd|passphrase|secret|token|(?:access|account|api|secret|shared)[_\-]?key)|(?:[\w.\-]*[_.\-])?(?:pass|auth))[=:]`)

// connectionFurtherSpans returns the credentials of a window's connection
// strings that are not the password the rule matched: those in the query of a
// userinfo URL (connectionQuerySpans) and those in the other properties of a
// JDBC connection string (jdbcPropertySpans). subs holds the rule's matches in
// the window, in order.
func connectionFurtherSpans(ix *lineIndex, subs [][]int) [][2]int {
	var spans [][2]int
	read := 0 // how far the properties of the window's JDBC strings were read
	for _, sub := range subs {
		switch {
		case len(sub) >= 4 && sub[2] >= 0:
			spans = append(spans, connectionQuerySpans(ix, sub)...)
		case len(sub) >= 6 && sub[4] >= 0:
			spans, read = jdbcPropertySpans(ix, sub, read, spans)
		}
	}
	return spans
}

// jdbcPropertySpans appends the values of the properties of one JDBC
// connection string that are named for a credential (queryCredentialRE):
// sslpassword=, trustCertificateKeyStorePassword=, token=. The rule matches
// password= only, so these were published in full, before the matched password
// and after it. The matched password itself is connectionStringSpans' to
// return and is left out.
//
// The properties are read from the start of the match to the end of the
// connection string, which is where connectionStringSpans ends it: the quote
// that closes its string literal, whitespace that starts another connection
// string, or the end of the window. A value ends as a password does
// (propertyValueEnd), and never runs into the matched password.
//
// read is how far an earlier connection string of the window was read, and the
// result is how far this one has been. Nothing is read twice: a connection
// string in no literal ends at whitespace only, so on a line of thousands of
// them with none in between each one reaches the end of the window, and
// reading each to its end cost the window its matches times its bytes. A
// property of a later connection string that an earlier one reached is given
// the earlier one's reading of where its value ends, which is the longer one.
func jdbcPropertySpans(ix *lineIndex, sub []int, read int, spans [][2]int) ([][2]int, int) {
	line := ix.line
	if read >= len(line) {
		return spans, read
	}
	start := sub[4]
	var quote byte
	if open := ix.enclosingQuoteBefore(start); open >= 0 {
		quote = line[open]
	}
	end := propertyValueEnd(line, start, quote)
	if end < sub[5] {
		end = sub[5]
	}
	stop := connectionStringEnd(line, end, quote)
	pos := sub[0]
	if pos < read {
		pos = read
	}
	for pos < stop {
		m := queryCredentialRE.FindStringIndex(line[pos:stop])
		if m == nil {
			break
		}
		vs := pos + m[1]
		pos = vs
		if vs >= start && vs <= end {
			pos = end // the matched password
			continue
		}
		if vs >= stop || strings.IndexByte("$&;\"' \t", line[vs]) >= 0 {
			continue // empty, or an interpolation the rule does not report
		}
		ve := propertyValueEnd(line, vs, quote)
		if ve > stop {
			ve = stop
		}
		if vs < start && ve > start {
			ve = start
		}
		spans = append(spans, [2]int{vs, ve})
		pos = ve
	}
	if stop > read {
		read = stop
	}
	return spans, read
}

// connectionQuerySpans returns the credentials in the query of a userinfo URL
// (?sslpassword=VALUE). They are part of the match, and were published in full.
// Where the query ends depends on the string literal around the URL, so this
// takes the window's index and is kept apart from connectionStringSpans, which
// every match calls several times.
//
// A URL whose end was not found within the scan is redacted from there to the
// next whitespace when it has a query: a credential may run on, or start, past
// the scan, and nothing past it was read.
func connectionQuerySpans(ix *lineIndex, sub []int) [][2]int {
	if len(sub) < 4 || sub[2] < 0 {
		return nil
	}
	line := ix.line
	end := userinfoPasswordEnd(line, sub[3])
	stop, found := connectionURLEnd(ix, sub, end)
	spans := queryCredentialSpans(line, end, stop)
	if !found && strings.IndexByte(line[end:stop], '?') >= 0 {
		spans = append(spans, [2]int{stop, ix.spaceAt(stop)})
	}
	return spans
}

// connectionURLEnd returns where the URL of a userinfo match ends, given where
// its password does, and whether that end was found. The rule's match ends at
// whitespace or at the first quote, and a quote can be part of the URL. The URL
// ends at whitespace, or at the quote that closes the string literal it sits
// in. Which quote that is depends on how the literal is written:
//
//   - A URL that opens a literal ("postgres://...") ends at the next quote of
//     that kind that no backslash escapes.
//   - A URL that opens an escaped literal (\"postgres://...\", JSON held in a
//     string, to any depth) ends at the next quote of that kind that is escaped
//     as deep as the opening one or less deep. One escaped deeper is a quote in
//     the URL. See escapeDepth.
//   - Any other URL in a literal ("dsn=postgres://...") ends where that literal
//     closes, as the window's index has it: at an unescaped quote of its kind
//     that something which can follow a literal follows (closesLiteral). The
//     index reads an apostrophe in prose as the start of a literal, so a quote
//     alone is not taken for its end.
//   - A URL in no literal ends at whitespace only.
//
// A quote directly followed by the same quote is a doubled one, which is how
// YAML, SQL and CSV write a quote inside a literal: it is part of the URL.
//
// The quote before the URL is read in preference to the index, which knows the
// literals of its own window: a window that starts inside one sees them inside
// out. It then takes a URL in a literal for one in none, and the URL runs on to
// the next whitespace; so does the redaction of a credential in its query.
// Every rule above errs that way: where the text does not say whether a quote
// ends the URL, it does not. The cases are listed in
// TestConnectionStringQueryCredentialWithQuote.
//
// The end is looked for within connectionURLScan bytes of the match's end, so
// that a line of thousands of URLs costs each one a bounded scan and a lookup,
// not a pass over the window. When it is not found there, found is false and
// the result is that bound; the end of the window is an end that was found.
//
// The result is never before end: the match ends at any whitespace and the
// password is extended over a form feed, so the password can end after the
// match does.
func connectionURLEnd(ix *lineIndex, sub []int, end int) (stop int, found bool) {
	line := ix.line
	from := sub[1]
	if from < end {
		from = end
	}
	var quote, outer byte
	depth := -1 // of the quote the URL opens a literal with, when it opens one
	if open := sub[0] - 1; open >= 0 && (line[open] == '"' || line[open] == '\'') {
		quote, depth = line[open], escapeDepth(backslashesBefore(line, open))
	}
	if depth != 0 {
		if open := ix.enclosingQuoteBefore(sub[0]); open >= 0 {
			outer = line[open]
		}
	}
	limit := len(line)
	if limit > from+connectionURLScan {
		limit = from + connectionURLScan
	}
	for i := from; i < limit; i++ {
		c := line[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' {
			return i, true
		}
		if c != '"' && c != '\'' {
			continue
		}
		d := escapeDepth(backslashesBefore(line, i))
		if c == quote && d > 0 && d <= depth {
			// The backslashes that escape the closing quote are not the URL's.
			if s := i - (1<<d - 1); s > end {
				return s, true
			}
			return end, true
		}
		if i+1 < len(line) && line[i+1] == c {
			i++
			continue
		}
		if d == 0 && ((c == quote && depth == 0) || (c == outer && closesLiteral(line, i+1))) {
			return i, true
		}
	}
	return limit, limit == len(line)
}

// connectionURLScan is how far past the end of the match the end of the URL is
// looked for.
const connectionURLScan = 1 << 10

// backslashesBefore returns the length of the run of backslashes that ends
// just before i.
func backslashesBefore(line string, i int) int {
	n := 0
	for ; i > 0 && line[i-1] == '\\'; i-- {
		n++
	}
	return n
}

// escapeDepth returns how many string literals deep the quote after a run of
// run backslashes is escaped. A literal written inside a literal has each of
// its quotes and backslashes escaped once more, so a quote that delimits a
// literal d deep follows 2^d-1 backslashes: none, one (\"), three (\\\"),
// seven. An even run is escaped backslashes before a quote that is not
// escaped; an odd one is such pairs, a backslash that escapes, and the same
// question one literal further in.
func escapeDepth(run int) int {
	d := 0
	for ; run%2 == 1; run /= 2 {
		d++
	}
	return d
}

// closesLiteral reports whether what stands at i can follow the closing quote
// of a string literal: the end of the line, whitespace, or a delimiter.
func closesLiteral(line string, i int) bool {
	return i >= len(line) || strings.IndexByte(" \t\r\n\f,;)]}>", line[i]) >= 0
}

// queryCredentialSpans returns the credentials in the query of the URL whose
// userinfo password ends at end and which itself ends at stop. A value ends
// there or at a & or ; that starts another property; any other & or ; is part
// of the credential.
func queryCredentialSpans(line string, end, stop int) [][2]int {
	if stop <= end {
		return nil
	}
	query := strings.IndexByte(line[end:stop], '?')
	if query < 0 {
		return nil
	}
	query += end
	var spans [][2]int
	for pos := query; pos < stop; {
		m := queryCredentialRE.FindStringIndex(line[pos:stop])
		if m == nil {
			break
		}
		start := pos + m[1]
		pos = start
		for pos < stop && !(strings.IndexByte("&;", line[pos]) >= 0 && startsProperty(line, pos)) {
			pos++
		}
		if pos > start {
			spans = append(spans, [2]int{start, pos})
		}
	}
	return spans
}

// userinfoPasswordEnd extends a userinfo password whose capture ends at the
// first @ to the last @ of the authority.
func userinfoPasswordEnd(line string, end int) int {
	last := -1
	for i := end; i < len(line); i++ {
		c := line[i]
		if c == '/' || c == '?' || c == '#' || c == '"' || c == '\'' || c == ' ' || c == '\t' {
			break
		}
		if c == '@' {
			last = i
		}
	}
	if last > end {
		return last
	}
	return end
}

// literalQuote returns the quote byte of the string literal that encloses
// position pos on the line, or 0 when pos is outside any literal.
func literalQuote(line string, pos int) byte {
	if open := enclosingQuote(line[:pos]); open >= 0 {
		return line[open]
	}
	return 0
}

// propertyStartRE matches the start of a key=value property.
var propertyStartRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.\-]*=`)

// connStartRE matches the start of another connection string or URL.
var connStartRE = regexp.MustCompile(`(?i)^(?:jdbc:|[a-z][a-z0-9+.\-]*://)`)

// startsProperty reports whether the delimiter at i (; or &) begins another
// key=value property. `&amp;` counts as an XML-escaped &.
func startsProperty(line string, i int) bool {
	j := i + 1
	if line[i] == '&' && strings.HasPrefix(line[j:], "amp;") {
		j += len("amp;")
	}
	return propertyStartRE.MatchString(line[j:])
}

// startsConnectionString reports whether the whitespace run at i is followed
// by another connection string.
func startsConnectionString(line string, i int) bool {
	j := i
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	return connStartRE.MatchString(line[j:])
}

// propertyValueEnd returns the end of the property value starting at vs.
func propertyValueEnd(line string, vs int, quote byte) int {
	if vs < len(line) && line[vs] == '{' {
		for i := vs + 1; i < len(line); i++ {
			if line[i] != '}' {
				continue
			}
			if i+1 < len(line) && line[i+1] == '}' {
				i++ // }} is an escaped brace inside the value
				continue
			}
			return i + 1
		}
		// Unterminated brace: fall through and redact to the plain end.
	}
	for i := vs; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == '\\':
			i++
		case quote != 0 && c == quote:
			return i
		case (c == ';' || c == '&') && startsProperty(line, i):
			return i
		case (c == ' ' || c == '\t') && startsConnectionString(line, i):
			return i
		}
	}
	return len(strings.TrimRight(line, " \t\r\n"))
}

// connectionStringEnd returns where the connection string holding position
// from ends: the closing quote of its literal, whitespace that starts another
// connection string, or the end of the line.
func connectionStringEnd(line string, from int, quote byte) int {
	for i := from; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == '\\':
			i++
		case quote != 0 && c == quote:
			return i
		case (c == ' ' || c == '\t') && startsConnectionString(line, i):
			return i
		}
	}
	return len(line)
}
