package secrets

import (
	"regexp"
	"strings"
)

// Credentials that stand beside a match with no name a pattern reads. Evidence
// is a window over the line, so they were published in the finding of the
// match they stand beside. They are redacted with it and are not reported: the
// rule that matched, its findings and their identifiers are unchanged.

// awsSecretRunRE matches a run of the characters an AWS secret access key is
// made of.
var awsSecretRunRE = regexp.MustCompile(`[A-Za-z0-9/+]+`)

// awsSecretLen is the length of an AWS secret access key.
const awsSecretLen = 40

// awsSecretBesideSpans returns each token on a line with an AWS access key id
// that has the shape of the secret half of the pair: a run of exactly 40
// base64 characters, not padded, with an upper-case letter, a lower-case
// letter and a digit in it. AWS_SECRET_KEY needs `aws…secret` before the
// value, which a tuple or the arguments of a client call do not have:
//
//	AWS_KEYS = ("AKIA…", "wJalr…")
//
// The mix of cases keeps a hex digest or a commit beside a key id as it is,
// and the length a longer blob. subs holds the key ids matched in the window;
// with none there is no pair to complete and the line is not read.
func awsSecretBesideSpans(ix *lineIndex, subs [][]int) [][2]int {
	if len(subs) == 0 {
		return nil
	}
	return awsSecretRuns(ix.line)
}

// awsSecretRuns returns every token of line that has the shape of an AWS
// secret access key, as awsSecretBesideSpans describes it.
func awsSecretRuns(line string) [][2]int {
	var spans [][2]int
	for _, m := range awsSecretRunRE.FindAllStringIndex(line, -1) {
		if m[1]-m[0] != awsSecretLen || (m[1] < len(line) && line[m[1]] == '=') {
			continue
		}
		var upper, lower, digit bool
		for _, c := range []byte(line[m[0]:m[1]]) {
			upper = upper || (c >= 'A' && c <= 'Z')
			lower = lower || (c >= 'a' && c <= 'z')
			digit = digit || (c >= '0' && c <= '9')
		}
		if upper && lower && digit {
			spans = append(spans, [2]int{m[0], m[1]})
		}
	}
	return spans
}

// gcpPrivateKeyRE matches the private_key property of a service-account
// document on one line; the group is its value, to the closing quote or the
// end of the line.
var gcpPrivateKeyRE = regexp.MustCompile(`"private_key"\s*:\s*"((?:[^"\\]|\\.)+)`)

// gcpPrivateKeySpans returns the value of private_key on a line that holds the
// signature of a service-account document, when the value is not a PEM block.
// A PEM block is PRIVATE_KEY's to redact, armour header left readable; any
// other value was published whole. private_key_id names the key and is not
// one. subs holds the signatures matched in the window.
func gcpPrivateKeySpans(ix *lineIndex, subs [][]int) [][2]int {
	if len(subs) == 0 {
		return nil
	}
	line := ix.line
	var spans [][2]int
	for _, m := range gcpPrivateKeyRE.FindAllStringSubmatchIndex(line, -1) {
		value := line[m[2]:m[3]]
		if strings.HasPrefix(value, "-----BEGIN") || placeholderValue(value) {
			continue
		}
		spans = append(spans, [2]int{m[2], m[3]})
	}
	return spans
}
