package engine

import (
	"strings"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
)

// publishedFindings returns the findings as an output of the scan carries
// them: the report, and a baseline saved from it. A credential on a line of
// source is replaced by its marker (redactPublishedText), and so is every
// value the scan authenticated with (reporters.SanitizeFindings).
//
// It runs on findings whose identity is already stamped, and returns a copy:
// what decides, suppresses and counts a finding reads the text as the analyzer
// wrote it.
func (o *Orchestrator) publishedFindings(findings []models.Finding) []models.Finding {
	return reporters.SanitizeFindings(redactPublishedText(findings), o.cfg.Auth, o.cfg.AuthUser2)
}

// RedactPublishedText is redactPublishedText for a report that is rendered
// again (`fendix report`). The report may be one an earlier release wrote,
// with each line as its analyzer found it, and what is stored is not
// rewritten: the credential is replaced in what is rendered from it.
func RedactPublishedText(findings []models.Finding) []models.Finding {
	return redactPublishedText(findings)
}

// redactPublishedText replaces the credentials in the source text of findings
// that are not the secrets scanner's: evidence, sink and the expression of
// each taint step.
//
// An analyzer that reports an injection or a weak token check publishes the
// line it found, and that line can hold a credential: the literal key of a
// jwt.decode call, a password in a curl command, a database URL a taint chain
// starts at. The secrets scanner redacts such a value in its own finding and
// the same value stood in clear one finding further down.
//
// Only a credential is replaced (secrets.RedactText). The sink of a code
// finding is what the hosted backend compares between two scans of a target,
// so a finding with no credential on its line is returned as it was given,
// byte for byte, and one that holds a credential differs in that value alone.
//
// The fingerprint and the occurrences are not recomputed, here or by anything
// that reads a published finding: they were stamped from the text as written
// (models.StampIdentity), so a finding keeps the identity earlier releases
// gave it while its text no longer says what the credential was.
//
// A finding of the secrets scanner is left as it is. Its evidence was redacted
// from the whole line when it was captured, and `fendix verify` compares the
// markers in it with the ones a new read of the file gives.
func redactPublishedText(findings []models.Finding) []models.Finding {
	var out []models.Finding
	for i := range findings {
		f := &findings[i]
		if isNativeSecret(*f) {
			continue
		}
		redact := secrets.RedactText
		if tokenCallRule(*f) {
			redact = secrets.RedactTokenCallText
		}
		ev, sink := redact(f.Evidence), redact(f.Sink)
		var chain []models.TaintLink
		for j := range f.TaintChain {
			expr := redact(f.TaintChain[j].Expr)
			if expr == f.TaintChain[j].Expr {
				continue
			}
			if chain == nil {
				chain = append([]models.TaintLink(nil), f.TaintChain...)
			}
			chain[j].Expr = expr
		}
		if ev == f.Evidence && sink == f.Sink && chain == nil {
			continue
		}
		if out == nil {
			out = append([]models.Finding(nil), findings...)
		}
		out[i].Evidence, out[i].Sink = ev, sink
		if chain != nil {
			out[i].TaintChain = chain
		}
	}
	if out == nil {
		return findings
	}
	return out
}

// tokenCallRule reports whether a finding comes from one of the engine's own
// rules about a call that signs or verifies a token, so the call on its line
// is one whatever name it is made by. Another tool's result is that tool's
// prose under that tool's rule id, and says nothing of the kind.
func tokenCallRule(f models.Finding) bool {
	return f.Source != models.SourceImported && strings.Contains(strings.ToLower(f.RuleID), "jwt")
}
