package engine

import (
	"strings"

	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
	"github.com/Fendix-app/Fendix/go/internal/scanner/semgrep"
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

// redactPublishedText replaces the credentials in the source text of findings:
// evidence, sink and the expression of each taint step.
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
// Two kinds of finding have a line that is a credential's own, and a report
// an earlier release wrote holds that line as that release published it. Each
// is published as a scan publishes it now:
//
//   - a Semgrep rule whose match is the statement a credential is in
//     (semgrep.StatementRule): every literal is replaced in the evidence, and
//     in the sink every literal but a name that indexes a mapping;
//   - the secrets scanner's own finding: a credential that stood beside the
//     match is replaced with it (secrets.RedactStoredEvidence).
//
// The step is stable. A finding it returned is returned unchanged when it is
// given again, so a report this release wrote is rendered again as it is.
//
// The fingerprint and the occurrences are not recomputed, here or by anything
// that reads a published finding: they were stamped from the text as written
// (models.StampIdentity), so a finding keeps the identity earlier releases
// gave it while its text no longer says what the credential was.
func redactPublishedText(findings []models.Finding) []models.Finding {
	var out []models.Finding
	for i := range findings {
		f := &findings[i]
		ev, sink := f.Evidence, f.Sink
		redact := secrets.RedactText
		switch {
		case isNativeSecret(*f):
			ev = secrets.RedactStoredEvidence(f.RuleID, ev)
		case semgrep.StatementRule(f.SourceTier, f.Category, f.RuleID):
			ev, sink = semgrep.StoredStatementText(ev, sink)
		case tokenCallRule(*f):
			redact = secrets.RedactTokenCallText
		}
		ev, sink = redact(ev), redact(sink)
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
