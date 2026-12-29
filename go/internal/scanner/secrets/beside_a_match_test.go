package secrets

import (
	"context"
	"strings"
	"testing"
)

// besideSpans returns the text of every span the scanner redacts on line.
func besideSpans(line string) (spans map[string]bool, redacted string) {
	matches := make([][][]int, len(patterns))
	for i := range patterns {
		matches[i] = patterns[i].regex.FindAllStringSubmatchIndex(line, -1)
	}
	found := lineSecretSpans(newLineIndex(line), patterns, matches)
	spans = map[string]bool{}
	for _, sp := range found {
		spans[line[sp[0]:sp[1]]] = true
	}
	redacted, _ = redactSpans(line, found)
	return spans, redacted
}

// Evidence is a window over the line, and only what a pattern matched was
// replaced in it. Two credentials stand beside a match with no name a pattern
// reads: the secret half of an AWS key pair written as a tuple or as
// arguments, and the private key of a service-account document when it is not
// a PEM block. Both are redacted with the match. Neither becomes a finding:
// the rule, its count and its identifier are what they were.
//
// The values are joined at run time so no credential-shaped literal sits in
// this file.
func TestCredentialBesideAMatchedOneIsRedacted(t *testing.T) {
	keyID := "AKIA" + "QX7RT2MNB4VC9KLD"
	secret := "Kp7zLm2QxR9vTb4Yw8Nc3HsJd6Gf" + "1Ae5UoViXrMt"
	gcp := "Gc9p" + "Lk3WxQ7zTm"

	for _, tc := range []struct {
		name, file, line, id string
		values               []string
		keep                 []string
	}{
		{"an AWS key pair as a tuple", "a.py", `AWS_KEYS = ("` + keyID + `", "` + secret + `")`, "SEC-AWS_ACCESS_KEY", []string{keyID, secret}, []string{"AWS_KEYS = ("}},
		{"an AWS key pair as arguments", "b.py", `client = boto3.client("s3", "` + keyID + `", "` + secret + `")`, "SEC-AWS_ACCESS_KEY", []string{keyID, secret}, []string{`boto3.client("s3", `}},
		{"an AWS key pair, the secret first", "c.py", `pair = ["` + secret + `", "` + keyID + `"]`, "SEC-AWS_ACCESS_KEY", []string{keyID, secret}, []string{"pair = ["}},
		{"a service-account key that is not PEM", "d.py", `blob = '{"type": "service_account", "private_key": "` + gcp + `", "private_key_id": "k1"}'`, "SEC-GCP_SERVICE_ACCOUNT", []string{gcp}, []string{`"type": "service_account"`, `"private_key_id": "k1"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, tc.file, tc.line+"\n")
			fs, err := Scan(context.Background(), dir)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(fs) != 1 || fs[0].ID != tc.id {
				t.Fatalf("want one %s finding, got %v", tc.id, idsFound(fs))
			}
			for _, v := range tc.values {
				assertNoLeak(t, fs[0].ID+" evidence", fs[0].Evidence, v, 4)
			}
			spans, redacted := besideSpans(tc.line)
			for _, v := range tc.values {
				if !spans[v] {
					t.Errorf("credential %q is not one redacted span; spans: %q", v, keys(spans))
				}
			}
			for _, k := range tc.keep {
				if !strings.Contains(redacted, k) {
					t.Errorf("redaction lost %q: %q", k, redacted)
				}
			}
		})
	}
}

// What is redacted beside a match is a credential's shape and nothing wider:
// a digest or a commit beside a key id is not an AWS secret, a token of
// another length is not one, and without a key id on the line nothing is
// read. A service-account key that is a PEM block is the private-key rule's
// to redact, as it was.
func TestTextBesideAMatchThatIsNoCredentialIsLeft(t *testing.T) {
	keyID := "AKIA" + "QX7RT2MNB4VC9KLD"
	sha := "3f9a1c0b7e2d4a6f8b1c3d5e7f9a0b2c4d6e8f0a"
	long := "Kp7zLm2QxR9vTb4Yw8Nc3HsJd6Gf" + "1Ae5UoViXrMtZ9"
	secret := "Kp7zLm2QxR9vTb4Yw8Nc3HsJd6Gf" + "1Ae5UoViXrMt"

	for _, tc := range []struct{ name, line, stays string }{
		{"a commit beside a key id", `deploy("` + keyID + `", "` + sha + `")`, sha},
		{"a longer token beside a key id", `pair = ("` + keyID + `", "` + long + `")`, long},
		{"a padded blob beside a key id", `pair = ("` + keyID + `", "` + secret + `==")`, secret},
		{"a token of the shape with no key id on the line", `value = "` + secret + `"`, secret},
		{"a service-account key id", `{"type": "service_account", "private_key_id": "` + sha + `"}`, sha},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if spans, _ := besideSpans(tc.line); spans[tc.stays] {
				t.Errorf("%q was redacted on %q", tc.stays, tc.line)
			}
		})
	}

	pem := `{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"}`
	var signature [][]int
	for i := range patterns {
		if patterns[i].id == "GCP_SERVICE_ACCOUNT" {
			signature = patterns[i].regex.FindAllStringSubmatchIndex(pem, -1)
		}
	}
	if len(signature) != 1 {
		t.Fatalf("the service-account signature matched %d times", len(signature))
	}
	if got := gcpPrivateKeySpans(newLineIndex(pem), signature); len(got) != 0 {
		t.Errorf("a PEM private key was taken from the private-key rule: %v", got)
	}
	if _, redacted := besideSpans(pem); !strings.Contains(redacted, "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("the PEM header is gone from the redacted line: %q", redacted)
	}
}
