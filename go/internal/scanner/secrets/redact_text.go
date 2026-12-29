package secrets

import (
	"regexp"
	"sort"
	"strings"
)

// RedactText returns text with the credentials in it replaced by their
// markers. It is for text the scanner did not read as a line of a file: the
// evidence, the sink or a taint step of another analyzer's finding, which is a
// line of the same source and can hold what the scanner redacts in its own
// finding one line further down.
//
// Three kinds of span are replaced:
//
//   - every span a pattern of the scanner captures in the text, reported or
//     not, as lineSecretSpans collects them for a line;
//   - three forms that carry a credential in a line of code and that the
//     scanner has no rule for, so they are redacted and never reported:
//     basic authentication in a curl command (-u name:PASSWORD), a password
//     in the userinfo of a URL of any scheme, and a credential in the query
//     of a URL (queryCredentialRE);
//   - the literal key of a call that signs or verifies a token, made on a
//     token library (tokenCallKeySpans).
//
// A marker already in the text stands for a value that is gone: it is not
// read as a value, and no span reaches into it. Text with nothing to redact is
// returned as it was given, byte for byte.
//
// The text is usually a line that was cut to a length, so a credential that
// the cut divides is matched only if what is left still has its shape.
func RedactText(text string) string { return redactText(text, false) }

// RedactTokenCallText is RedactText for text that a rule has said is a call
// that signs or verifies a token: the call is also read when it is made by its
// bare name, with no library in front of it.
func RedactTokenCallText(text string) string { return redactText(text, true) }

func redactText(text string, bareTokenCall bool) string {
	if text == "" {
		return text
	}
	return redactOutsideMarkers(text, textSpans(text, bareTokenCall))
}

// awsAccessKeyRule is the rule id of the scanner's finding for an AWS access
// key id.
const awsAccessKeyRule = "secrets/AWS_ACCESS_KEY"

// RedactStoredEvidence is RedactText for the evidence of one of the scanner's
// own findings, as a report holds it. The report can be one an earlier release
// wrote, whose evidence carries a marker for what the rule matched and, in
// clear, a credential that stood beside the match: the secret half of an AWS
// pair, the private_key of a service-account document, another credential
// property of a JDBC connection string. A scan now redacts those with the
// match; this does the same for evidence that was stored before it did.
//
// The match itself is a marker by now, so what a hook of the scanner reads
// from the matched line is read from the rule instead: in the evidence of an
// AWS access key id, a token with the shape of the pair's secret is the
// secret (awsSecretRuns). Evidence a scan of this release wrote has nothing
// left to replace and is returned as it was given.
func RedactStoredEvidence(ruleID, evidence string) string {
	if evidence == "" {
		return evidence
	}
	spans := textSpans(evidence, false)
	if ruleID == awsAccessKeyRule {
		spans = append(spans, awsSecretRuns(evidence)...)
	}
	return redactOutsideMarkers(evidence, spans)
}

// redactOutsideMarkers replaces spans of text by their markers, leaving every
// marker already in the text as it stands.
func redactOutsideMarkers(text string, spans [][2]int) string {
	spans = outsideMarkers(text, spans)
	if len(spans) == 0 {
		return text
	}
	redacted, _ := redactSpans(text, spans)
	return redacted
}

// textSpans returns the credential spans of text. Text longer than a window is
// read in overlapping windows, as the scanner reads a long line, so the cost
// is bounded by the length and a credential shorter than the overlap is seen
// whole in one of them.
func textSpans(text string, bareTokenCall bool) [][2]int {
	if len(text) <= lineWindowBytes {
		return windowSpans(text, bareTokenCall)
	}
	var spans [][2]int
	for base := 0; ; base += lineWindowBytes - lineWindowOverlap {
		end := base + lineWindowBytes
		if end > len(text) {
			end = len(text)
		}
		for _, sp := range windowSpans(text[base:end], bareTokenCall) {
			spans = append(spans, [2]int{sp[0] + base, sp[1] + base})
		}
		if end == len(text) {
			return spans
		}
	}
}

func windowSpans(text string, bareTokenCall bool) [][2]int {
	matches := make([][][]int, len(patterns))
	for i := range patterns {
		matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(text, -1)
	}
	extra := append(textCredentialSpans(text), tokenCallKeySpans(text, bareTokenCall)...)
	return lineSecretSpans(newLineIndex(text), patterns, matches, extra...)
}

// curlUserRE matches basic authentication on a curl command line; the group
// is the password.
var curlUserRE = regexp.MustCompile(`(?i)\bcurl\b[^|;&\n]*?\s(?:-u|--user|-U|--proxy-user)(?:\s+|=)['"]?[^\s:'"]+:([^\s'"]+)`)

// urlUserinfoRE matches a password in the userinfo of a URL of any scheme; the
// group is the password. DB_CONNECTION_STRING reports the database schemes;
// this covers the rest for redaction only.
var urlUserinfoRE = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@'"]+:([^@\s/'"]+)@`)

// urlQueryRE matches the query of a URL: a ? directly followed by a parameter
// name and =, up to whitespace or a quote. The name keeps `cond ? a : b` and
// `obj?.call(token=x)` out.
var urlQueryRE = regexp.MustCompile(`\?[\w.\-\[\]%]+=[^\s"'<>]*`)

// textCredentialSpans returns the spans of the three forms RedactText redacts
// without a rule of the scanner. A value that is a placeholder (%s, {name},
// ${NAME}, <name>, :name) is not a credential and is left.
func textCredentialSpans(text string) [][2]int {
	var spans [][2]int
	for _, re := range []*regexp.Regexp{curlUserRE, urlUserinfoRE} {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if m[2] >= 0 && !placeholderValue(text[m[2]:m[3]]) {
				spans = append(spans, [2]int{m[2], m[3]})
			}
		}
	}
	for _, q := range urlQueryRE.FindAllStringIndex(text, -1) {
		for pos := q[0]; pos < q[1]; {
			m := queryCredentialRE.FindStringIndex(text[pos:q[1]])
			if m == nil {
				break
			}
			vs := pos + m[1]
			ve := vs
			for ve < q[1] && text[ve] != '&' && text[ve] != ';' && text[ve] != '#' {
				ve++
			}
			if ve > vs && !placeholderValue(text[vs:ve]) {
				spans = append(spans, [2]int{vs, ve})
			}
			pos = ve
			if pos == vs {
				pos++
			}
		}
	}
	return spans
}

// placeholderValue reports whether a value is a format placeholder or a
// lookup, not a credential.
func placeholderValue(v string) bool {
	return v == "" || strings.IndexByte("%{$<:", v[0]) >= 0
}

// outsideMarkers returns spans with the extent of every marker in text taken
// out of them, sorted and without overlap.
func outsideMarkers(text string, spans [][2]int) [][2]int {
	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(a, b int) bool { return spans[a][0] < spans[b][0] })
	markers := markerRE.FindAllStringIndex(text, -1)
	var out [][2]int
	end := 0 // of the last span kept
	for _, sp := range spans {
		s, e := sp[0], sp[1]
		if s < end {
			s = end
		}
		for _, m := range markers {
			if m[1] <= s || m[0] >= e {
				continue
			}
			if m[0] > s {
				out = append(out, [2]int{s, m[0]})
			}
			s = m[1]
		}
		if e > s {
			out = append(out, [2]int{s, e})
		}
		if e > end {
			end = e
		}
	}
	return out
}
