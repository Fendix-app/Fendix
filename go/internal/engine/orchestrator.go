package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Fendix-app/Fendix/go/internal/budget"
	"github.com/Fendix-app/Fendix/go/internal/decision"
	"github.com/Fendix-app/Fendix/go/internal/diagnostic"
	"github.com/Fendix-app/Fendix/go/internal/evidence"
	"github.com/Fendix-app/Fendix/go/internal/gitdiff"
	"github.com/Fendix-app/Fendix/go/internal/logagg"
	"github.com/Fendix-app/Fendix/go/internal/managedci"
	"github.com/Fendix-app/Fendix/go/internal/metrics"
	"github.com/Fendix-app/Fendix/go/internal/models"
	"github.com/Fendix-app/Fendix/go/internal/offline"
	"github.com/Fendix-app/Fendix/go/internal/plugin"
	"github.com/Fendix-app/Fendix/go/internal/reporters"
	"github.com/Fendix-app/Fendix/go/internal/sarifimport"
	"github.com/Fendix-app/Fendix/go/internal/scanner"
	"github.com/Fendix-app/Fendix/go/internal/scanner/deps/govulncheck"
	"github.com/Fendix-app/Fendix/go/internal/scanner/deps/neterr"
	"github.com/Fendix-app/Fendix/go/internal/scanner/deps/npm"
	"github.com/Fendix-app/Fendix/go/internal/scanner/deps/pip"
	"github.com/Fendix-app/Fendix/go/internal/scanner/secrets"
	"github.com/Fendix-app/Fendix/go/internal/scanner/semgrep"
	"github.com/Fendix-app/Fendix/go/internal/scanner/textscan"
	"github.com/Fendix-app/Fendix/go/internal/scope"
)

// Orchestrator coordinates the full scan lifecycle:
// crawl endpoints → run checks → spawn Python → correlate → assign IDs → render report.
type Orchestrator struct {
	cfg     *models.ScanConfig
	spawner *PythonSpawner
	version string
	// engineErr records a failure to resolve the Python taint engine when
	// SAST was requested (cfg.PythonEngine). It is set in NewOrchestrator
	// and turned into a hard, non-zero exit at the top of Run — so a missing
	// engine can never silently degrade an explicit --code/--python-engine
	// scan to native-Go-only output (the silent no-op bug). nil when SAST was
	// not requested or the engine resolved cleanly.
	engineErr error
	// engineMissing records why EnsureEngine could not resolve the Python
	// tree, on the explicit AND the implicit path. Read when recording the
	// python-engine entry so an implicit --code scan without a tree is a
	// visible dependency_missing rather than a stderr line.
	engineMissing error
	// analyzerTimings accumulates wall-clock time per registry analyzer.
	// Managed evidence (contract managed-ci/v2) reports duration_ms per
	// analyzer; nothing else reads it, and an analyzer the engine does not
	// time simply reports 0.
	analyzerTimings map[string]time.Duration
	// codeRoot is the directory the code analyzers scan: --code, or what it
	// resolves to when --code is itself a symbolic link. Set by Run once
	// --code is validated; "" before that.
	codeRoot string
	// metrics is the opt-in product-metrics collector (v0.20). It is a
	// NoopCollector unless FENDIX_METRICS is set, so the scan path pays
	// nothing when metrics are disabled. nil only when an Orchestrator is
	// constructed directly in a test; recordScanMetric guards for that.
	metrics metrics.Collector
}

// NewOrchestrator creates an orchestrator from scan config.
//
// The Python engine directory is resolved lazily: only when cfg.PythonEngine
// is true do we call EnsureEngine. The CLI sets it for --python-engine and
// auto-enables it for --code unless --python-engine=false is explicit.
// Pre-TASK-118 we resolved eagerly and
// logged a WARN if no engine was found, but with the embedded distribution
// dropped that WARN now fires on every scan for the default path — exactly
// the "Python interpreter not required" promise broken at the log level.
// Skip the resolution entirely when the flag is off; runWhiteboxScan never
// gets called in that case so the spawner's empty engineDir is harmless.
func NewOrchestrator(cfg *models.ScanConfig, version string) *Orchestrator {
	engineDir := ""
	var engineErr error
	var engineMissing error
	if cfg.PythonEngine {
		dir, err := EnsureEngine("", version)
		if err != nil {
			// Preserve the historical WARN (TASK-118 log contract). Whether
			// this becomes a hard exit depends on HOW SAST was requested:
			//   - EXPLICIT (--python-engine): record engineErr so Run aborts
			//     with exit 2 — the user asked for the AST taint engine by
			//     name and we have nowhere to run it; silently degrading to
			//     native-Go-only would be the silent-no-op bug.
			//   - IMPLICIT (auto-enabled by --code): leave engineErr nil and
			//     continue with the native-Go scanners. The user didn't opt
			//     into SAST by name, so a plugin/native-only --code scan must
			//     not be aborted just because the optional Python tree is
			//     absent (e.g. CI runners without a python/ on the scan CWD).
			slog.Warn("python engine not available — whitebox scanning disabled", "error", err)
			if cfg.PythonEngineExplicit {
				engineErr = err
			}
			// engineMissing is set on BOTH paths: it feeds the python-engine
			// scanner_status entry (dependency_missing), which must be visible
			// whether or not the missing tree was also fatal to the whole scan.
			engineMissing = err
		} else {
			engineDir = dir
		}
	}

	return &Orchestrator{
		cfg:           cfg,
		spawner:       NewPythonSpawner("", engineDir),
		version:       version,
		engineErr:     engineErr,
		engineMissing: engineMissing,
		metrics:       metrics.FromEnv(""),
	}
}

// NewOrchestratorWithSpawner creates an orchestrator with a custom Python spawner.
func NewOrchestratorWithSpawner(cfg *models.ScanConfig, spawner *PythonSpawner) *Orchestrator {
	return &Orchestrator{
		cfg:     cfg,
		spawner: spawner,
		metrics: metrics.FromEnv(""),
	}
}

// reportVersion is the version string stamped into report metadata
// (SARIF/PDF/JSON). Real builds inject it via NewOrchestrator (-ldflags
// -X main.Version); the WithSpawner test constructor leaves o.version
// empty, so fall back to "dev" there rather than emitting a blank
// version — empty would break Code Scanning provenance / audit
// reproducibility just as the hardcoded "dev" did (FENDIX_VC quality
// finding: report Version was hardcoded "dev").
func reportVersion(v string) string {
	if v == "" {
		return "dev"
	}
	return v
}

// Run executes the full scan pipeline and returns an exit code.
// 0 = no findings above threshold, 1 = findings found, 2 = error.
func (o *Orchestrator) Run(ctx context.Context) int {
	startTime := time.Now()

	// Fail closed when SAST was requested EXPLICITLY but the Python taint
	// engine could not be resolved. NewOrchestrator sets o.engineErr only on
	// that path (cfg.PythonEngineExplicit — the user passed --python-engine by
	// name), so a non-nil engineErr means "the user asked for the AST taint
	// engine and we have nowhere to run it." Exit 2 (error) BEFORE any scanning
	// so we never render a report containing only the native-Go findings as if
	// the SAST engine had run (the silent no-op bug: WARN-then-1-finding-at-
	// exit-0). DAST-only / secrets-only scans, and IMPLICIT --code scans where
	// the engine auto-enabled but isn't present, never reach this branch —
	// engineErr is nil — so they keep the WARN+skip degrade path unchanged.
	if o.engineErr != nil {
		slog.Error("python taint engine could not be resolved and SAST was requested — aborting", "error", o.engineErr)
		fmt.Fprintln(os.Stderr, "fendix: "+o.engineErr.Error())
		return 2
	}

	// Reset per-check WARN aggregator. Real-world scans against unreliable
	// hosts can emit thousands of "request failed" lines without this — one
	// per endpoint per check. logagg caps the WARN volume per check and
	// surfaces the suppressed count via a single Info line at scan end.
	logagg.Reset()

	// Reset the scan-wide active-probe audit log so this run's records
	// don't include leftovers from a previous run in the same process
	// (long-running tests, future server mode).
	scanner.ResetGlobalAuditLog()
	// --verbose writes every per-probe line; otherwise they stop at a byte
	// budget and one exact line counts the rest (OR-28).
	scanner.GlobalProbeLog().SetVerbose(o.cfg.Verbose)

	// --debug-bundle wiring (TASK-102). Setup is a no-op when disabled.
	// When enabled, install a slog tee that captures DEBUG-and-above
	// records into the bundle's buffer alongside a fresh stderr text
	// handler. We restore the previous default before the function
	// returns so subsequent code outside Run sees the original handler.
	//
	// We deliberately install a fresh stderr handler instead of wrapping
	// slog.Default().Handler(). main() installs a concrete TextHandler at
	// process startup, but tests and embedders may construct an
	// Orchestrator directly without that prelude — in which case the
	// stdlib's uninstalled default (*slog.defaultHandler) bridges through
	// log.Default() back to slog.Default(), so wrapping it builds an
	// infinite loop on every log call and deadlocks the log mutex.
	// A fresh text handler is unconditionally safe.
	bundle := diagnostic.New(o.cfg.DebugBundlePath, o.cfg)
	if bundle.Enabled() {
		prevDefault := slog.Default()
		stderrLevel := slog.LevelInfo
		if o.cfg.Verbose {
			stderrLevel = slog.LevelDebug
		}
		stderrHandler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: stderrLevel})
		slog.SetDefault(slog.New(bundle.LogHandler(stderrHandler)))
		defer slog.SetDefault(prevDefault)
	}

	// Apply scan budget controls (TASK-095). MaxDuration wraps the parent
	// context with a deadline immediately so discovery is also bounded by
	// it; MaxRequests is enforced by the budget package's RoundTripper +
	// one-shot ctx cancel and is intentionally armed AFTER discovery so
	// the cap reflects scan-phase requests only (otherwise a small cap
	// like --max-requests 20 would be exhausted by brute-force discovery
	// before any check ran). Both controls implement "soft-stop"
	// semantics: in-flight requests finish, no new ones start.
	budget.Reset()
	if o.cfg.MaxDuration > 0 {
		var cancelDeadline context.CancelFunc
		ctx, cancelDeadline = context.WithTimeout(ctx, o.cfg.MaxDuration)
		defer cancelDeadline()
	}
	ctx, cancelBudget := context.WithCancel(ctx)
	defer cancelBudget()
	// The probe audit log attributes an expired probe context to the engine's
	// own deadline or cancellation only when it knows which context is the
	// scan's.
	scanner.SetScanContext(ctx)
	defer budget.SetCancelFunc(nil) // unregister on Run return

	// 1. Discover endpoints. A hard discovery failure and a zero-endpoint
	// result both used to exit 2 before any report existed; the coverage
	// contract needs the evidence, so both now record `dast` and render the
	// report first. The exit code is unchanged (hardExit below).
	crawler := scanner.NewCrawler(o.cfg)
	endpoints, discoveryErr := crawler.CrawlEndpoints(ctx)
	if discoveryErr != nil {
		slog.Error("endpoint discovery failed — check --url is reachable and --spec is valid YAML/JSON", "error", discoveryErr)
		endpoints = nil
	}

	budget.Reset()
	budget.SetMaxRequests(o.cfg.MaxRequests)
	budget.SetCancelFunc(cancelBudget)

	hardExit := 0
	if discoveryErr != nil {
		hardExit = 2
	}
	// TASK-080: a code-only scan legitimately has zero endpoints (there was
	// never a --url to discover any from) and must not exit 2 for it — the
	// CodePath=="" guard confines this hard failure to a blackbox/hybrid
	// scan that actually needed discovery to find something.
	if len(endpoints) == 0 && o.cfg.CodePath == "" {
		slog.Warn("no endpoints discovered — nothing to scan")
		fmt.Fprintln(os.Stderr, "fendix: no endpoints discovered. Provide --url, --spec, or --code.")
		hardExit = 2
	}
	if len(endpoints) > 0 {
		slog.Info("scanning endpoints", "count", len(endpoints))
	}

	// 2. Build check list from the registry. DefaultChecks() is the single
	// source of truth for ordering (configleak first so its CRITICAL
	// "exposed config file" finding lands before noisier per-endpoint checks
	// on the same path — TASK-133 / Phase 17d corpus signal D2) and for the
	// per-check Enabled(cfg) gate (auth needs cfg.Auth, idor needs AuthUser2,
	// injection needs cfg.EnableActive). The disclaimer fires iff any enabled
	// check is TierActive (i.e. sends attack payloads).
	all := scanner.DefaultChecks()
	var checks []scanner.Check
	active := false
	for _, c := range all {
		if !c.Enabled(o.cfg) {
			continue
		}
		checks = append(checks, c)
		if c.Tier() == scanner.TierActive {
			active = true
		}
	}
	if active {
		scanner.PrintDisclaimer()
	}

	// Build the shared per-scan CheckContext AFTER ResetGlobalAuditLog (above)
	// so CheckContext.Audit aliases this run's fresh currentAuditLog().
	cc := scanner.NewCheckContext(o.cfg)

	// 3. Run checks via worker pool
	pool := NewWorkerPoolChecks(o.cfg.Workers, o.cfg.DelayMs, checks, cc)
	evid := pool.RunEvidence(ctx, o.cfg, endpoints)

	// scanStatus accumulates the per-scanner outcome (F-L7/F-L13/F-L14).
	// Every code-scanner below records ok / skipped / failed here instead
	// of the old bare slog.Warn-and-continue, so failures land in
	// ScanMetadata.ScannerStatus, a scan-end summary line, the SARIF
	// invocations[].executionSuccessful flag, and (opt-in) the exit code.
	var scanStatus scannerStatusList
	// scopeNotes collects the complete lists of what the code analyzers
	// excluded, lost or suppressed, for metadata.coverage.limitations (see
	// capLimitations).
	var scopeNotes []string

	// The black-box entries describe what the check pass did, not what was
	// configured: budget.Stats() covers the check phase because Reset() ran
	// after discovery, and the probe audit log holds every active probe sent.
	_, rejected := budget.Stats()
	scanner.GlobalProbeLog().Flush()
	probePhase := summarizeCheckPhase(ctx, scanner.GlobalAuditRecords(), rejected)
	recordBlackbox(&scanStatus, o.cfg, len(endpoints), discoveryErr, crawler.SpecErr, probePhase)

	// Validate --code once. An unreadable path is an input error for every
	// code analyzer (spec §4.4), recorded identically so a consumer sees one
	// cause, not six different scanner-specific messages. Doing this ONE
	// validation up front — instead of letting each of secrets/semgrep/
	// textscan/govulncheck/pip/npm independently stat the path and produce
	// its own execution_error wording — is what makes "input_error on every
	// code analyzer" an invariant rather than a coincidence of six error
	// messages happening to agree.
	codeConfigured := o.cfg.CodePath != ""
	var codeErr error
	if codeConfigured {
		codeErr = o.validateCodePath()
		if codeErr != nil {
			slog.Error("--code is not a readable directory", "path", o.cfg.CodePath, "error", codeErr)
			for _, name := range []string{AnalyzerSecrets, AnalyzerTextscan, AnalyzerSemgrep, AnalyzerGovulncheck, AnalyzerPip, AnalyzerNpm} {
				scanStatus.fail(name, reporters.ReasonInputError, codeErr)
			}
		}
	}
	codeUsable := codeConfigured && codeErr == nil

	// The directory every code analyzer scans: --code, or the directory it
	// resolves to when --code is itself a symbolic link. Resolved once, here,
	// so every analyzer and the diff allowlist agree on the root (Semgrep
	// does not follow a linked scanning root, and a WalkDir does not descend
	// one). Links below the root are never followed. The report still names
	// --code as given.
	codeRoot := o.cfg.CodePath
	if codeUsable {
		codeRoot = resolveCodeRoot(o.cfg.CodePath)
	}
	o.codeRoot = codeRoot

	// --offline (F-M4/F-H4): load the air-gapped snapshot once. In offline
	// mode the orchestrator MUST NOT make any outbound call — pip/npm
	// consult this snapshot and govulncheck (which needs vuln.go.dev) is
	// recorded SKIPPED. A snapshot that won't load is a hard skip for the
	// dep scanners, NOT a silent fall-through to the network.
	var offlineSnap *offline.Snapshot
	if o.cfg.Offline {
		dbPath := o.cfg.OfflineDBPath
		if dbPath == "" {
			dbPath = offline.DefaultDBPath()
		}
		snap, err := offline.Read(dbPath)
		if err != nil {
			slog.Warn("offline mode: snapshot unavailable — dep-CVE scanners cannot run hermetically", "path", dbPath, "error", err)
		} else {
			offlineSnap = snap
			slog.Info("offline mode: loaded snapshot", "path", dbPath, "advisories", len(snap.Advisories))
		}
	}

	// 3.4. Resolve the diff-aware file allowlist (`fendix scan --diff`).
	// When --diff is set we ask git for the changed files under CodePath
	// and scope the whitebox scanners + SCA gate to that set. A nil
	// allowlist (the default, --diff off) means every scanner walks the
	// full tree, exactly as before — diff mode can only narrow the file
	// set, never change detection logic. If git fails (not a repo, bad
	// ref) we log and fall back to a full scan rather than failing closed:
	// a missing diff context should degrade to "scan everything", which is
	// safe, not "scan nothing", which would silently pass a dirty commit.
	var allow *gitdiff.Allowlist
	if o.cfg.Diff && o.cfg.CodePath != "" {
		changed, derr := gitdiff.ChangedFiles(ctx, gitdiff.Options{
			RepoRoot: codeRoot,
			Ref:      o.cfg.DiffRef,
			Staged:   o.cfg.DiffStaged,
		})
		if derr != nil {
			slog.Warn("diff-aware scan: git diff failed — falling back to full scan",
				"error", derr, "ref", o.cfg.DiffRef, "staged", o.cfg.DiffStaged)
		} else {
			// The same rule as a failed git diff: if the changed files cannot
			// be placed under CodePath (for example a --code below the
			// repository root, whose paths git reports from the top), the
			// scope cannot be trusted. Widen to a full scan; never hand the
			// scanners a filter that matches nothing.
			scoped := gitdiff.NewAllowlist(codeRoot, changed)
			if serr := scoped.CheckScope(codeRoot); serr != nil {
				slog.Warn("diff-aware scan: file scope could not be represented safely — falling back to full scan",
					"error", serr, "ref", o.cfg.DiffRef, "staged", o.cfg.DiffStaged)
			} else {
				allow = scoped
				slog.Info("diff-aware scan: scoped to changed files",
					"files", allow.Len(), "ref", o.cfg.DiffRef, "staged", o.cfg.DiffStaged)
			}
		}
	}

	// Diff-aware short-circuit: an empty (non-nil) allowlist means the diff
	// matched zero scannable files, so the file-walking whitebox scanners
	// (secrets/semgrep/textscan) have nothing to look at. Skip them outright
	// instead of walking the whole tree to filter everything out — this turns
	// a no-code-change commit's scan into ~git-diff time.
	diffEmpty := o.cfg.CodePath != "" && allow != nil && allow.Empty()
	if diffEmpty {
		slog.Info("diff-aware scan: no changed files — skipping whitebox file scanners")
		scanStatus.skip(AnalyzerSecrets, reporters.ReasonDiffUnchanged, "diff: no changed files")
		scanStatus.skip(AnalyzerTextscan, reporters.ReasonDiffUnchanged, "diff: no changed files")
		if !o.cfg.Fast {
			scanStatus.skip(AnalyzerSemgrep, reporters.ReasonDiffUnchanged, "diff: no changed files")
		}
	}

	// 3.5. Native dep-CVE scanners (TASK-119). Run in-process before
	// the Python whitebox engine spawns, so the Python deps.py path
	// can be retired in Phase 17b (TASK-118) without losing coverage.
	// Findings flow through the same dedup pipeline so the Python
	// output collapses with native output during the transition window.
	//
	// Go:   golang.org/x/vuln gives call-graph reachability.
	// PyPI: OSV.dev /v1/query per pinned (==) dep, cached 24h.
	// npm:  OSV.dev /v1/query per resolved version in package-lock.json
	//       v2/v3 (full transitive tree), cached 24h.
	//
	// Each ecosystem has an ErrNo... sentinel for silent-skip; other
	// errors are RECORDED (per-scanner status) and the scan continues so
	// a network blip doesn't stop a scan from reporting other findings.
	//
	// Explicit else branches (spec §10): --no-code, an unreadable --code,
	// --fast and --no-native-deps must each record all three dep
	// scanners with a reason rather than leaving no entry at all — that
	// used to be four different ways for govulncheck/pip/npm to go
	// missing from scanner_status with no trace of why.
	switch {
	case !codeConfigured:
		for _, name := range []string{AnalyzerGovulncheck, AnalyzerPip, AnalyzerNpm} {
			scanStatus.skip(name, reporters.ReasonNotApplicable, "no --code")
		}
	case !codeUsable:
		// already recorded input_error above
	case o.cfg.Fast:
		for _, name := range []string{AnalyzerGovulncheck, AnalyzerPip, AnalyzerNpm} {
			scanStatus.skip(name, reporters.ReasonDisabledByFlag, "--fast")
		}
	case o.cfg.NoNativeDeps:
		for _, name := range []string{AnalyzerGovulncheck, AnalyzerPip, AnalyzerNpm} {
			scanStatus.skip(name, reporters.ReasonDisabledByFlag, "--no-native-deps")
		}
	default:
		// govulncheck needs the live vuln.go.dev DB and a build of the
		// target module; it has no snapshot-only mode. In --offline we do
		// NOT call it (that would be a silent outbound call) — record it
		// SKIPPED and move on.
		if o.cfg.Offline {
			slog.Info("offline mode: skipping native go deps scan (govulncheck requires vuln.go.dev)")
			scanStatus.skip(AnalyzerGovulncheck, reporters.ReasonDisabledOffline, "--offline: govulncheck requires vuln.go.dev")
		} else if !allow.ContainsBase("go.mod", "go.sum") {
			// Diff-aware: no Go manifest changed → nothing new to flag.
			slog.Debug("diff-aware scan: go.mod/go.sum unchanged, skipping govulncheck")
			scanStatus.skip(AnalyzerGovulncheck, reporters.ReasonDiffUnchanged, "diff: go.mod/go.sum unchanged")
		} else {
			started := time.Now()
			nativeFindings, attempts, err := retryTransient(ctx, AnalyzerGovulncheck, func() ([]evidence.Evidence, error) {
				return govulncheck.Scan(ctx, codeRoot)
			})
			o.recordAnalyzerTime(AnalyzerGovulncheck, started)
			switch {
			case err == nil:
				slog.Info("native go deps scan complete", "findings", len(nativeFindings))
				evid = append(evid, nativeFindings...)
				scanStatus.ok(AnalyzerGovulncheck)
			case errors.Is(err, govulncheck.ErrNoGoMod):
				slog.Debug("no go.mod at code path, skipping native go deps scan")
				scanStatus.skip(AnalyzerGovulncheck, reporters.ReasonNotApplicable, "no go.mod under --code")
			default:
				slog.Warn("native go deps scan failed", "error", err)
				evid = append(evid, nativeFindings...)
				scanStatus.fail(AnalyzerGovulncheck, classifyErr(err), err)
			}
			if attempts > 1 {
				scanStatus.markAttempts(AnalyzerGovulncheck, attempts)
			}
		}

		// pip-audit walks the scan root recursively up to
		// pip.DefaultRecurseDepth levels to catch multi-service repos
		// where requirements.txt lives in a subdir. Track 4 heavy-eval
		// surfaced this on TwiScope-backend: 8 dep-CVEs were invisible
		// to a root-only scan because requirements.txt was at
		// Twiscope_Main_App/, not the repo root. Vendored / cache dirs
		// (.venv, node_modules, .git, etc.) are skipped regardless of
		// depth — see recurseSkipDirs in the pip package.
		//
		// In --offline the pip pass routes through the snapshot instead of
		// osv.dev; without a loadable snapshot it's SKIPPED (never the
		// network). --use-pip-audit is ignored offline because pip-audit
		// itself reaches out to osv.dev.
		var (
			pipFindings []evidence.Evidence
			pipErr      error
		)
		switch {
		case !allow.ContainsBase("requirements.txt", "Pipfile.lock", "poetry.lock", "pyproject.toml"):
			// Diff-aware: no Python manifest/lockfile changed → skip.
			slog.Debug("diff-aware scan: no python manifest changed, skipping pip scan")
			scanStatus.skip(AnalyzerPip, reporters.ReasonDiffUnchanged, "diff: no python manifest changed")
		case o.cfg.Offline && offlineSnap == nil:
			slog.Warn("offline mode: skipping native pypi deps scan (no usable snapshot)")
			scanStatus.skip(AnalyzerPip, reporters.ReasonDependencyMissing, "--offline: no usable snapshot at "+dbPathForLog(o.cfg))
		case o.cfg.Offline:
			slog.Debug("native pypi dep-CVE scan starting", "mode", "offline snapshot")
			pipFindings, pipErr = pip.ScanOffline(codeRoot, pip.DefaultRecurseDepth, offlineSnap)
			o.recordDepScanResult(&scanStatus, "pip", "native pypi deps scan", &evid, pipFindings, pipErr)
		default:
			pipMode := "OSV.dev"
			if o.cfg.UsePipAudit {
				pipMode = "pip-audit subprocess"
			}
			slog.Debug("native pypi dep-CVE scan starting", "mode", pipMode)
			var attempts int
			started := time.Now()
			pipFindings, attempts, pipErr = retryTransient(ctx, AnalyzerPip, func() ([]evidence.Evidence, error) {
				return pip.ScanRecursiveWithOptions(ctx, codeRoot, pip.DefaultRecurseDepth, pip.Options{UsePipAudit: o.cfg.UsePipAudit})
			})
			o.recordAnalyzerTime(AnalyzerPip, started)
			o.recordDepScanResult(&scanStatus, AnalyzerPip, "native pypi deps scan", &evid, pipFindings, pipErr)
			if attempts > 1 {
				scanStatus.markAttempts(AnalyzerPip, attempts)
			}
		}

		// npm: same offline routing as pip.
		var (
			npmFindings []evidence.Evidence
			npmErr      error
		)
		switch {
		case !allow.ContainsBase("package-lock.json", "package.json"):
			// Diff-aware: no npm manifest/lockfile changed → skip.
			slog.Debug("diff-aware scan: no npm manifest changed, skipping npm scan")
			scanStatus.skip(AnalyzerNpm, reporters.ReasonDiffUnchanged, "diff: no npm manifest changed")
		case o.cfg.Offline && offlineSnap == nil:
			slog.Warn("offline mode: skipping native npm deps scan (no usable snapshot)")
			scanStatus.skip(AnalyzerNpm, reporters.ReasonDependencyMissing, "--offline: no usable snapshot at "+dbPathForLog(o.cfg))
		case o.cfg.Offline:
			npmFindings, npmErr = npm.ScanOffline(codeRoot, offlineSnap)
			evid = o.recordNpmScanResult(&scanStatus, &evid, npmFindings, npmErr)
		default:
			var attempts int
			started := time.Now()
			npmFindings, attempts, npmErr = retryTransient(ctx, AnalyzerNpm, func() ([]evidence.Evidence, error) {
				return npm.Scan(ctx, codeRoot)
			})
			o.recordAnalyzerTime(AnalyzerNpm, started)
			evid = o.recordNpmScanResult(&scanStatus, &evid, npmFindings, npmErr)
			if attempts > 1 {
				scanStatus.markAttempts(AnalyzerNpm, attempts)
			}
		}
	}

	// 3.6. Native secrets scan (TASK-115). Ported in-process from
	// python/analyzers/secrets.py; runs unconditionally when CodePath
	// is set, regardless of Python availability. Same SEC-* IDs as the
	// Python implementation so any overlap (e.g. user explicitly passes
	// --checks secrets) dedupes cleanly. No network access — runs in
	// offline mode unchanged.
	//
	// Explicit else branches (spec §10): no --code, an unreadable --code,
	// and an empty diff each record ONE reasoned entry instead of leaving
	// secrets absent from scanner_status.
	switch {
	case !codeConfigured:
		scanStatus.skip(AnalyzerSecrets, reporters.ReasonNotApplicable, "no --code")
	case !codeUsable:
		// already recorded input_error above
	case diffEmpty:
		// recorded diff_unchanged above
	default:
		started := time.Now()
		secretEvidence, secretCov, err := secrets.ScanCoverage(ctx, codeRoot, allow)
		o.recordAnalyzerTime(AnalyzerSecrets, started)
		switch {
		case err == nil:
			slog.Info("native secrets scan complete", "findings", len(secretEvidence))
			// v0.22: secrets emits Evidence natively; project to Finding at the
			// accumulator boundary (provenance threads through once the
			// accumulator itself is flipped to Evidence in a later batch).
			evid = append(evid, secretEvidence...)
			recordFileCoverage(&scanStatus, AnalyzerSecrets, secretCov)
			scopeNotes = append(scopeNotes, secretCov.Limitations(AnalyzerSecrets)...)
		case errors.Is(err, secrets.ErrCodePathMissing):
			slog.Debug("code path missing — skipping native secrets scan")
			scanStatus.fail(AnalyzerSecrets, reporters.ReasonInputError, err)
		default:
			slog.Warn("native secrets scan failed", "error", err)
			scanStatus.fail(AnalyzerSecrets, classifyErr(err), err)
		}
	}

	// 3.7. Native semgrep scan (TASK-116). Shells out to the host's
	// installed `semgrep` binary with the bundled rule pack; if
	// semgrep isn't on $PATH, we log an install hint and continue —
	// graceful absence matches the existing posture for missing
	// Python. Same SEC-* IDs as the Python wrapper so dedup absorbs
	// any overlap when a user opts the Python path back in.
	//
	// Explicit else branches (spec §10). The diff short-circuit above
	// (allow != nil && allow.Empty()) already guards itself with
	// `if !o.cfg.Fast` before recording semgrep diff_unchanged, so the
	// o.cfg.Fast case here MUST come before diffEmpty: a fast run against
	// an empty diff records semgrep once, as disabled_by_flag, never twice.
	switch {
	case !codeConfigured:
		scanStatus.skip(AnalyzerSemgrep, reporters.ReasonNotApplicable, "no --code")
	case !codeUsable:
		// already recorded input_error above
	case o.cfg.Fast:
		scanStatus.skip(AnalyzerSemgrep, reporters.ReasonDisabledByFlag, "--fast")
	case diffEmpty:
		// recorded diff_unchanged above
	default:
		started := time.Now()
		semgrepRun, err := semgrep.ScanRunWithOptions(ctx, codeRoot, allow, semgrep.Options{
			Jobs:         o.cfg.SemgrepJobs,
			MaxMemoryMiB: o.cfg.SemgrepMaxMemoryMiB,
			Wall:         o.cfg.SemgrepWallBudget,
		})
		o.recordAnalyzerTime(AnalyzerSemgrep, started)
		scopeNotes = append(scopeNotes, semgrepBudgetNotes(semgrepRun)...)
		switch {
		case err == nil:
			slog.Info("native semgrep scan complete", "findings", len(semgrepRun.Findings), "rule_timeouts", len(semgrepRun.Timeouts))
			recordSemgrepRun(&scanStatus, &evid, semgrepRun)
			scopeNotes = append(scopeNotes, semgrepLimitations(semgrepRun)...)
		case errors.Is(err, semgrep.ErrSemgrepUnavailable):
			slog.Info("semgrep not installed — skipping (install with: pip install semgrep)")
			scanStatus.skip(AnalyzerSemgrep, reporters.ReasonDependencyMissing, "semgrep binary not installed")
		case errors.Is(err, semgrep.ErrCodePathMissing):
			slog.Debug("code path missing — skipping native semgrep scan")
			scanStatus.fail(AnalyzerSemgrep, reporters.ReasonInputError, err)
		default:
			// A fatal run (semgrep.ErrFatal) still returns the findings
			// Semgrep printed before it failed. They are real, so they are
			// kept; the run is recorded failed, never ok.
			evid = append(evid, semgrepRun.Findings...)
			scopeNotes = append(scopeNotes, semgrepLimitations(semgrepRun)...)
			slog.Warn("native semgrep scan failed", "error", err, "partial_findings", len(semgrepRun.Findings))
			scanStatus.fail(AnalyzerSemgrep, classifyErr(err), err)
		}
	}

	// 3.8. Native textscan (Sprints 04 / 05 / 06). Regex-based SAST
	// for Go, JS/TS, Dockerfile, and Kubernetes YAML. Pure stdlib,
	// no external tooling required. Fast (<1s on typical repos)
	// because it's filename-extension-routed line scanning.
	//
	// Explicit else branches (spec §10): no --code, an unreadable --code,
	// and an empty diff each record ONE reasoned entry instead of leaving
	// textscan absent from scanner_status.
	switch {
	case !codeConfigured:
		scanStatus.skip(AnalyzerTextscan, reporters.ReasonNotApplicable, "no --code")
	case !codeUsable:
		// already recorded input_error above
	case diffEmpty:
		// recorded diff_unchanged above
	default:
		started := time.Now()
		// textscan honours the run's deadline to the entry, so a run whose
		// budget an earlier stage spent would give it nothing: it is given a
		// small floor, then stops (R5-19; see textscanFloor).
		textCtx, stopText := withStageFloor(ctx, textscanFloor)
		textFindings, textCov, err := textscan.ScanCoverage(textCtx, codeRoot, textscan.AllRules(), allow)
		stopText()
		o.recordAnalyzerTime(AnalyzerTextscan, started)
		switch {
		case err != nil:
			// R5-19: textscan now honours --max-duration, and a scan that stops
			// (the deadline, or any other error mid-walk) returns what it found
			// first. Those findings are real, so they are kept; the run is
			// recorded failed, never ok, and what it left unread so far is
			// still listed.
			slog.Warn("native textscan failed", "error", err, "partial_findings", len(textFindings))
			evid = append(evid, textFindings...)
			scopeNotes = append(scopeNotes, textCov.Limitations(AnalyzerTextscan)...)
			scanStatus.fail(AnalyzerTextscan, classifyErr(err), err)
		default:
			if len(textFindings) > 0 {
				slog.Info("native textscan complete", "findings", len(textFindings))
				evid = append(evid, textFindings...)
			}
			recordFileCoverage(&scanStatus, AnalyzerTextscan, textCov)
			scopeNotes = append(scopeNotes, textCov.Limitations(AnalyzerTextscan)...)
		}
	}

	// 4. Python whitebox engine — registry entry python-engine plus the
	// children the protocol reports (spec §4.4, §5.4). --code auto-enables
	// the Python auth / injection / deps checks unless --python-engine=false
	// is explicit. The distribution is no longer embedded, so the tree must
	// resolve through EnsureEngine (local python/, a pin, or FENDIX_ENGINE).
	switch {
	case !o.cfg.PythonEngine && !codeConfigured && o.cfg.SpecPath == "":
		scanStatus.skip(AnalyzerPythonEngine, reporters.ReasonNotApplicable, "no --code or --spec")
	case !o.cfg.PythonEngine:
		scanStatus.skip(AnalyzerPythonEngine, reporters.ReasonDisabledByFlag, "--python-engine=false")
	case !codeConfigured && o.cfg.SpecPath == "":
		scanStatus.skip(AnalyzerPythonEngine, reporters.ReasonNotApplicable, "no --code or --spec")
	case codeConfigured && !codeUsable && o.cfg.SpecPath == "":
		scanStatus.fail(AnalyzerPythonEngine, reporters.ReasonInputError, codeErr)
	case o.engineMissing != nil:
		scanStatus.skip(AnalyzerPythonEngine, reporters.ReasonDependencyMissing, "engine tree not found: "+o.engineMissing.Error())
	default:
		pyStatus := CheckPython(o.spawner.pythonBin)
		if !pyStatus.Available {
			slog.Warn("python not available — skipping whitebox analysis")
			fmt.Fprintln(os.Stderr, "fendix: "+PythonRequiredMessage())
			scanStatus.skip(AnalyzerPythonEngine, reporters.ReasonDependencyMissing, "python3 interpreter not found ("+pyStatus.Binary+")")
		} else {
			slog.Info("python available", "version", pyStatus.Version, "binary", pyStatus.Binary)
			bundle.SetPythonVersion(pyStatus.Version)
			started := time.Now()
			wbFindings, result := o.runWhiteboxScan(ctx)
			o.recordAnalyzerTime(AnalyzerPythonEngine, started)
			// The engine's JavaScript pattern checks only fall back for a scan
			// that has no Semgrep; a Semgrep run that succeeded already covered
			// JavaScript (D4).
			wbFindings = dropFallbackJSPatterns(wbFindings, scanStatus)
			evid = append(evid, wbFindings...)
			scopeNotes = append(scopeNotes, recordPythonEngine(&scanStatus, result)...)
		}
	}

	// 4.5. Run out-of-tree plugins (TASK-113). Plugin findings flow
	// through the same correlation/dedup/sort/ID pipeline as embedded
	// engine findings, so a custom-secret-pattern plugin can correlate
	// against a blackbox auth check exactly like the built-in secrets
	// analyzer does.
	var pluginsOut pluginOutcome
	if !o.cfg.NoPlugins {
		var pluginEvid []evidence.Evidence
		pluginEvid, pluginsOut = o.runPlugins(ctx)
		evid = append(evid, pluginEvid...)
	}
	recordPlugins(&scanStatus, o.cfg, pluginsOut)

	// 4.8. SARIF imports (`scan --import`): parse + normalize findings from
	// other scanners and append them to the evidence stream BEFORE any
	// correlation, so the cross-tool pass in finalize can weigh them.
	// Fail-closed on a malformed file (exit 2): silently importing half a
	// document would misrepresent coverage.
	var importedTools []reporters.ImportedTool
	if len(o.cfg.ImportPaths) > 0 {
		imp, tools, err := loadImports(o.cfg.ImportPaths)
		if err != nil {
			slog.Error("failed to load SARIF import — the file must be a SARIF 2.1.0 document", "error", err)
			fmt.Fprintln(os.Stderr, "fendix: "+err.Error())
			return 2
		}
		evid = append(evid, imp...)
		importedTools = tools
	}

	// 5. Correlate black-box and white-box evidence. v0.22: the whole scan
	// now accumulates []evidence.Evidence, so correlation runs natively on
	// Evidence (Correlation Service V2) — provenance + lineage thread through
	// end-to-end for the future confidence engine. Imported evidence is
	// fenced out of this correlator (see correlateWithMarks) and handled by
	// the cross-tool pass inside finalize. The finalize call projects to
	// models.Finding for the downstream pipeline (escalate → dedup →
	// consistency → sort → IDs → ignore/baseline → render); that projection
	// is byte-identical to the legacy output.
	findings := evidence.ToFindings(evid)
	if hasWhitebox(findings) && hasBlackbox(findings) {
		evid = CorrelateEvidence(evid)
	}

	duration := time.Since(startTime)

	// Determine scan mode for metadata
	scanMode := "blackbox"
	if (o.cfg.CodePath != "" || o.cfg.SpecPath != "") && o.cfg.URL != "" {
		scanMode = "hybrid"
	} else if o.cfg.CodePath != "" || o.cfg.SpecPath != "" {
		scanMode = "whitebox"
	}

	// Build list of check names that were run, derived from the same filtered
	// registry slice the worker pool executed — so metadata can't drift from
	// what actually ran. (The old hand-built list OMITTED "configleak" even
	// though it always ran; the derived list now correctly includes it.)
	checksRun := make([]string, 0, len(checks)+3)
	for _, c := range checks {
		checksRun = append(checksRun, c.Name())
	}
	// Derived from the recorded per-scanner status, NOT from the presence of
	// a code path: a configured scanner that never ran (missing binary,
	// absent manifest, crash) must not be published as a check that ran.
	checksRun = append(checksRun, codeScannerLabels(scanStatus)...)

	scanStatus = scanStatus.sorted()
	strict := o.cfg.FailOnCoverageGap || len(o.cfg.RequiredAnalyzers) > 0
	cov := reporters.BuildCoverage([]reporters.ScannerStatus(scanStatus), o.cfg.RequiredAnalyzers, strict)
	// The complete lists behind the scanner-status details (decisions D6', D1',
	// contracts C1 and C2): what each analyzer excluded, lost or suppressed, named
	// in full, in the existing limitations list.
	cov.Limitations = append(cov.Limitations, capLimitations(scopeNotes, maxLimitations)...)
	// Active-probe evaluation coverage rides beside the scan-wide verdict: a
	// complete scan is not proof that every probe was evaluated.
	if o.cfg.EnableActive {
		ap := probePhase.Probes
		ap.CutShort = cutShortOf(o.cfg, probePhase)
		cov.ActiveProbes = &ap
	}

	meta := reporters.ScanMetadata{
		Target:    o.cfg.URL,
		StartedAt: startTime,
		Duration:  duration.Round(time.Millisecond).String(),
		Version:   reportVersion(o.version),
		// The algorithm these findings' fingerprints were stamped with. Set
		// here rather than left to RenderJSON, because the SARIF renderer
		// keys partialFingerprints off it too — and an unset value means
		// "archived v1 report", which a live scan is not.
		FingerprintAlgorithm: models.FingerprintAlgorithm,
		Mode:                 scanMode,
		EndpointsCount:       len(endpoints),
		EndpointsDiscovered:  crawler.Discovered,
		EndpointsTruncated:   crawler.Discovered > len(endpoints),
		ActiveProbes:         o.cfg.EnableActive,
		ChecksRun:            checksRun,
		ScannerStatus:        []reporters.ScannerStatus(scanStatus),
		Coverage:             &cov,
		PolicyVersion:        decision.PolicyVersion,
		Imports:              importedTools,
	}
	// R5-09: a SARIF producer's failed or partial run is a gap of its own, so
	// `scan --import` never reads configured_complete over a run that did not finish.
	addImportGaps(meta.Coverage, importedTools)

	// Steps 5.2–12 (cross-tool correlation → escalate → collapse → dedup →
	// consistency → sort → IDs/fingerprints → ignore → baseline →
	// save-baseline → decisions → sanitize → render) are shared with
	// RunImport and live in finalize, so the two entry points cannot drift.
	findings, decisions, ec := o.finalize(evid, meta)
	if ec != 0 {
		return ec
	}

	// Opt-in product metric for this scan (FENDIX_METRICS). NoopCollector
	// when disabled — no I/O, negligible overhead.
	o.recordScanMetric(duration, len(findings))

	// Surface aggregated WARN suppression counts so operators can tell at a
	// glance how many transient errors were silenced (vs. the visible cap
	// emissions). One Info line per scan; empty when no events occurred.
	if attrs := logagg.Summary(); len(attrs) > 0 {
		slog.Info("warning summary", attrs...)
	}

	// Scan-end coverage table (spec §5.8): every registry entry, unconditionally.
	printCoverageSummary(os.Stderr, scanStatus, cov, len(o.cfg.RequiredAnalyzers) > 0)

	// Surface scan-budget telemetry whenever a cap was set, regardless of
	// whether it fired. This makes "did we run out of budget?" trivially
	// auditable in CI and gives operators a feedback loop for tuning
	// --max-requests / --max-duration to their target scan size.
	if o.cfg.MaxRequests > 0 || o.cfg.MaxDuration > 0 {
		sent, rejected := budget.Stats()
		slog.Info("budget summary",
			"requests_sent", sent,
			"requests_rejected", rejected,
			"max_requests", o.cfg.MaxRequests,
			"max_duration", o.cfg.MaxDuration,
		)
	}

	// Write the diagnostic tarball before the fail-on check so that even a
	// non-zero exit produces the bundle (a CI failure is exactly when an
	// operator wants to attach a bug-report bundle).
	if bundle.Enabled() {
		bundle.SetFindings(findings)
		bundle.SetMetadata(meta)
		bundle.SetProbes(scanner.GlobalAuditRecords())
		if err := bundle.Write(o.version); err != nil {
			slog.Error("failed to write debug bundle — check that the path is writable",
				"path", o.cfg.DebugBundlePath,
				"error", err,
			)
		} else {
			slog.Info("debug bundle written", "path", o.cfg.DebugBundlePath)
		}
	}

	// F-L7/F-L13/F-L14: --fail-on-scanner-error makes any recorded
	// scanner failure force a non-zero exit, independent of the --fail-on
	// severity threshold. A scanner crash is a coverage gap, not a clean
	// run, and CI should be able to treat it as a build failure. Skipped
	// scanners (missing manifest, offline govulncheck) do NOT trip this —
	// only scanners that ran and errored. Exit 2 (error) so it's
	// distinguishable from the exit-1 "findings at/above threshold" path.
	if o.cfg.FailOnScannerError && scanStatus.hasFailure() {
		slog.Error("scanner failure recorded and --fail-on-scanner-error set — exiting non-zero",
			"failed_scanners", strings.Join(scanStatus.failedNames(), ","))
		fmt.Fprintf(os.Stderr, "fendix: scanner(s) failed and --fail-on-scanner-error is set: %s\n", strings.Join(scanStatus.failedNames(), ", "))
		return 2
	}

	if o.cfg.FailOnCoverageGap && !meta.Coverage.ConfiguredComplete {
		slog.Error("coverage gap recorded and --fail-on-coverage-gap set — exiting non-zero", "gaps", strings.Join(meta.Coverage.Gaps, ","))
		fmt.Fprintf(os.Stderr, "fendix: coverage incomplete and --fail-on-coverage-gap is set: %s\n", describeAllGaps(scanStatus, meta.Coverage.Gaps, importedTools))
		return 2
	}
	if len(cov.RequiredGaps) > 0 {
		slog.Error("required analyzer(s) not delivered — exiting non-zero", "required_gaps", strings.Join(cov.RequiredGaps, ","))
		fmt.Fprintf(os.Stderr, "fendix: required analyzer(s) not delivered: %s\n", describeGaps(scanStatus, cov.RequiredGaps))
		return 2
	}

	// A hard discovery failure or a zero-endpoint result already rendered
	// the report above (finalize ran unconditionally); this returns the
	// unchanged exit-2 contract now that the evidence exists to explain it.
	if hardExit != 0 {
		return hardExit
	}

	// 8. Check fail-on threshold
	// v0.24: exit code derives from the decision layer. Byte-identical to the
	// legacy checkFailOn (locked by decision.TestExitCodeMatchesLegacyCheckFailOn)
	// because `decisions` were built from the same finalized findings + FailOn.
	return decision.ExitCode(decisions)
}

// finalize is the shared post-evidence pipeline for Run and RunImport:
// cross-tool correlation, reachable escalation, duplicate-location collapse,
// dedup, severity↔confidence consistency, deterministic sort, ID +
// fingerprint stamping, ignore rules, baseline diff, save-baseline,
// decisions, credential sanitization, and report rendering.
//
// Returns the finalized findings, their decisions, and a hard-error exit
// code: 0 on success, 2 when a fail-closed step failed (message already
// printed). The caller derives the process exit from the decisions.
func (o *Orchestrator) finalize(evid []evidence.Evidence, meta reporters.ScanMetadata) ([]models.Finding, []decision.Decision, int) {
	// 5.2. Cross-tool correlation (SARIF import): stamps strong
	// corroboration (independent tool + same normalized CWE + same
	// normalized location) and collapses imported duplicates into their
	// corroborated native representatives. Runs AFTER the blackbox↔whitebox
	// correlator (imported evidence is fenced out of that one) and BEFORE
	// the provenance index below, so the corroboration flags are captured
	// for scoring. No-op when no imported evidence is present.
	evid, collapsedByTool := CorrelateCrossTool(evid)
	// Fold the collapsed counts into the per-tool import accounting so a
	// report can explain why N uploaded findings produced fewer than N rows.
	// meta.Imports is a slice, so mutating its elements is visible to
	// renderReport below even though meta itself is passed by value.
	// sarifimport.Normalize + loadImports guarantee exactly one block per
	// tool, so each count has an unambiguous home.
	for i := range meta.Imports {
		if n, ok := collapsedByTool[meta.Imports[i].Tool]; ok {
			meta.Imports[i].Corroborated = n
		}
	}
	findings := evidence.ToFindings(evid)

	// The projection above is lossy BY DESIGN (models.Finding is the frozen
	// public shape), but several confidence rules — payload-validated (+10),
	// the B4 HTTP-response-context de-escalation (-15), the lineage
	// "evidence chain" reason, and the cross-tool corroboration signal —
	// read fields that live only on Evidence. Scoring the projected Finding
	// made them dead code. Capture the internal half here, keyed by the
	// render-stable finding identity, so the decision step can score the
	// FULL evidence. Nothing in this index is ever serialized, so the
	// public JSON/SARIF contract is untouched.
	prov := evidence.NewProvenanceIndex(evid)

	// 5.4. Escalate non-correlated reachable findings (TASK-125).
	// The correlator already bumps correlated-reachable findings via
	// mergeFindings's second escalateSeverity call. This step catches
	// the pure-whitebox case: an AST-proven taint chain on a finding
	// that didn't correlate to a blackbox match. Per docs/example_plan.md
	// §3.5 the multiplier is 1.5x; on the discrete severity scale that's
	// ~one level up. Saturates at CRITICAL. Imported findings never carry
	// Reachable, so this step cannot touch them.
	findings = escalateNonCorrelatedReachable(findings)

	// 5.45. Collapse cross-analyzer duplicates at a shared source location.
	// Several static engines cover the same constructs, and Deduplicate groups
	// on Title — so two engines describing one sink in different words never
	// merged and the user saw the same vulnerability two or three times. Runs
	// before Deduplicate, while each finding is still one (endpoint, title).
	findings = collapseDuplicateLocations(findings, func(rep, member models.Finding) {
		// Two findings that read a credential: the folded finding is graded on what
		// they earn together. A Semgrep finding judges nothing about the value.
		if isNativeSecret(rep) && isNativeSecret(member) {
			prov.FoldMember(rep, member)
		}
	})

	// 5.5. Occurrence identity, BEFORE any grouping.
	//
	// Every finding at this point is ONE security occurrence. Its fendix/v2
	// fingerprint is stamped now, from that occurrence alone, so identity can
	// never depend on which other occurrences later share its presentation
	// group or on how their paths sort. Everything identity-sensitive —
	// `.fendix-ignore` matching, baseline matching, the saved baseline — runs on
	// these occurrences. Grouping (Deduplicate) runs only afterwards, over the
	// survivors, and is presentation only.
	//
	// Before this ordering, grouping ran first and the group's primary
	// occurrence (the lexically smallest endpoint) supplied the fingerprint
	// that baseline and ignore matching tested. A new production credential
	// that grouped behind a baselined or ignored test fixture inherited its
	// suppression and passed the gate; whether it did depended on how the
	// directory names sorted.
	occurrences := findings
	for i := range occurrences {
		// Each finding here is exactly one occurrence. An occurrence list it
		// arrived with (a plugin's, say) is not evidence of anything and must
		// not stand in for the identity stamped below.
		occurrences[i].Occurrences = nil
		models.StampIdentity(&occurrences[i])
	}

	// 6. Positional IDs come from the presentation grouping of the FULL,
	// unsuppressed occurrence set, exactly as they always have, so an `id:`
	// ignore rule written from a report keeps naming the same group. Each
	// occurrence carries the ID of the group it would be presented in.
	//
	// Occurrences are grouped by their own evidence: the finding's fields and the
	// flags only the producer knows (prov.OccurrenceClass), so a fixture-shaped
	// or synthetic occurrence never shares a finding with a stronger one (C1-1).
	groupIDs := presentationGroupIDs(occurrences, prov.OccurrenceClass)
	for i := range occurrences {
		occurrences[i].ID = groupIDs[dedupKeyWith(occurrences[i], prov.OccurrenceClass)].id
	}

	// 7. Apply ignore rules from .fendix-ignore, per OCCURRENCE. A path-scoped
	// rule suppresses exactly the occurrences whose own path matches it; a
	// production occurrence that would have grouped with a suppressed test
	// fixture survives and is presented (and gated) on its own.
	//
	// F-L14: an explicit-but-unparseable --ignore file is a HARD error
	// (exit 2), consistent with --config policy parse failures in
	// main.go. Pre-fix this logged at ERROR and continued — which meant a
	// typo'd suppression file silently scanned with zero suppressions, the
	// opposite of fail-closed for a security control.
	if o.cfg.IgnorePath != "" {
		ignoreFile, err := ParseIgnoreFile(o.cfg.IgnorePath)
		if err != nil {
			slog.Error("failed to parse ignore file — check YAML syntax and file path", "path", o.cfg.IgnorePath, "error", err)
			fmt.Fprintf(os.Stderr, "fendix: cannot parse --ignore file %s: %v\n", o.cfg.IgnorePath, err)
			return nil, nil, 2
		}
		occurrences = ApplyIgnoreRules(occurrences, ignoreFile.Ignore)
	}

	// 8. Apply baseline diff if --baseline provided, per OCCURRENCE: an
	// occurrence is known only when the baseline proves THAT occurrence was
	// present, never because it groups with one that was.
	//
	// Fail-closed on a CORRUPT baseline (exit 2), consistent with the --ignore
	// handling above: an explicit-but-unparseable baseline is a
	// misconfiguration, and silently scanning without the diff would let every
	// already-known finding re-block the gate (or, with --fail-on, flip a
	// green run red for the wrong reason). A MISSING baseline is NOT an error —
	// it's the legitimate first run before --save-baseline has written one.
	if o.cfg.BaselinePath != "" {
		diffed, err := ApplyBaselineDiffStrict(occurrences, o.cfg.BaselinePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fendix: cannot parse --baseline file %s: %v\n", o.cfg.BaselinePath, err)
			return nil, nil, 2
		}
		occurrences = diffed
	}

	// 9. Group the SURVIVING occurrences for presentation (TASK-088): "Missing
	// CSP × 21 endpoints" → 1 finding with AffectedEndpoints[21]. Because only
	// survivors are grouped, the primary endpoint, evidence, secret metadata,
	// affected endpoints, occurrence list and scoring provenance all describe
	// actionable occurrences; none can point at a suppressed one.
	findings = regroupOccurrences(occurrences, groupIDs, prov.OccurrenceClass)

	// 9.5. Enforce severity↔confidence consistency (TASK-092). LOW confidence
	// caps severity at MEDIUM; MEDIUM confidence caps at HIGH. Mismatched
	// findings get their severity downgraded so the public JSON schema's
	// consistency rule holds for every emitted report.
	findings = enforceConsistency(findings)

	// 10. Save baseline if requested (before sanitization, so credentials
	// are available for future diff). The file records every surviving
	// occurrence identity (baseline format v2).
	//
	// F-L14: a requested-but-failed --save-baseline is a HARD error (exit
	// 2). Pre-fix this logged at ERROR and continued, so a CI job that
	// asked to capture a baseline could exit 0 having silently written
	// nothing — the next diff run would then report every finding as
	// "new". Consistent with the --ignore parse-failure handling above.
	if o.cfg.SaveBaselinePath != "" {
		// The file is committed, so it carries the text the report does: no
		// credential from a line of source, no value the scan authenticated
		// with. It is read by the occurrence identities, which stay.
		if err := SaveBaseline(o.publishedFindings(findings), o.cfg.SaveBaselinePath); err != nil {
			slog.Error("failed to save baseline — check that the directory exists and is writable", "error", err)
			fmt.Fprintf(os.Stderr, "fendix: cannot save --save-baseline to %s: %v\n", o.cfg.SaveBaselinePath, err)
			return nil, nil, 2
		}
	}

	// 10.5. v0.24 Decision Reports: derive a decision + deterministic
	// confidence score for every FINAL finding (post escalate/dedup/
	// consistency/sort/IDs/ignore/baseline), and stamp them onto the findings
	// so all reporters + the exit code read one source of truth.
	//
	// This runs BEFORE sanitization, not after: the provenance index is keyed
	// on the finding's (Category, Endpoint, Title) identity and sanitization
	// can redact a credential out of Title, which would silently break the
	// lookup. Scoring off the pre-redaction projection cannot leak anything —
	// the Evidence it scores is internal and never serialized, only the
	// status/score/band/reasons are stamped back, and SanitizeFindings copies
	// those four fields through unchanged.
	if o.cfg.FailOn != "" && models.SeverityRank(models.Severity(o.cfg.FailOn)) == 0 {
		// The CLI refuses an unrecognised threshold before scanning
		// (models.ParseFailOn). This is the backstop for any other caller: an
		// unrecognised threshold used to warn and decide with NO threshold,
		// silently disabling the gate. Fail the run instead.
		fmt.Fprintf(os.Stderr, "fendix: invalid --fail-on %q: use CRITICAL, HIGH, MEDIUM or LOW\n", o.cfg.FailOn)
		return nil, nil, 2
	}
	decisions := stampDecisions(findings, prov, o.cfg.FailOn, o.decisionOptions())

	// 10.5. Managed CI (ADR-010, contract managed-ci/v2): write the exact
	// submission document the runner POSTs. It is built HERE because this is
	// the only point where the final findings and the provenance-restored
	// Evidence behind each decision exist together. Nothing scored or decided
	// is exported — only observations. A failure fails the scan (exit 2): a
	// managed run that produced no evidence must never resemble one that
	// produced clean evidence.
	if o.cfg.ManagedEvidencePath != "" {
		if err := o.writeManagedEvidence(findings, decisions, meta); err != nil {
			// A contract ceiling gets its own terminal line, which the
			// Action surfaces verbatim: nothing is truncated or split, no
			// document is written, and the run has no managed decision.
			if refusal, ok := managedci.CeilingRefusal(err); ok {
				fmt.Fprintln(os.Stderr, refusal)
			} else {
				fmt.Fprintf(os.Stderr, "managed evidence: %v\n", err)
			}
			return nil, nil, 2
		}
	}

	// 11. Replace credentials in the findings before rendering: those on a
	// line of source another analyzer published, and the values the scan
	// authenticated with. Identity was stamped at 5.5 and is not recomputed.
	findings = o.publishedFindings(findings)

	// 12. Render report
	if err := o.renderReport(findings, meta); err != nil {
		slog.Error("report rendering failed — check --output path is writable and --format is json/html/sarif/pdf", "error", err)
		return nil, nil, 2
	}

	counts := reporters.CountSeverities(findings)
	slog.Info("scan complete",
		"duration", meta.Duration,
		"total", len(findings),
		"critical", counts.Critical,
		"high", counts.High,
		"medium", counts.Medium,
		"low", counts.Low,
		"info", counts.Info,
	)

	// v0.24: human-readable decision summary — engineers see decisions, not
	// just findings. STDERR only, so stdout stays a pure machine-readable
	// report (`fendix scan | jq` and SARIF-upload pipelines are unaffected).
	// Reads the same CountStatuses the JSON/SARIF reports use, so the blocking
	// count is consistent with the exit code.
	sc := reporters.CountStatuses(findings)
	if o.cfg.ManagedEvidencePath != "" {
		// Managed CI: the decision belongs to the backend's Decision Record,
		// returned by `fendix managed submit`. This local count is a
		// diagnostic only, and the managed step runs with no --fail-on, so
		// it can never show BLOCK. Say so on the line itself, so a CI log can
		// never be read as the managed outcome.
		fmt.Fprintf(os.Stderr,
			"\nLocal diagnostic summary (NOT the managed decision): %d findings — %d blocking, %d warning, %d informational (%d high-confidence)\n",
			sc.Total, sc.Blocking, sc.Warning, sc.Informational, sc.Confirmed)
		threshold := o.cfg.FailOn
		if threshold == "" {
			threshold = "none"
		}
		fmt.Fprintf(os.Stderr,
			"Local threshold: %s. The authoritative decision is the Fendix backend's, reported by `fendix managed submit`.\n",
			threshold)
	} else {
		fmt.Fprintf(os.Stderr,
			"\nDecision summary: %d findings — %d blocking, %d warning, %d informational (%d high-confidence)\n",
			sc.Total, sc.Blocking, sc.Warning, sc.Informational, sc.Confirmed)
	}

	return findings, decisions, 0
}

// RunImport is the standalone `fendix import` entry point: normalize the
// configured SARIF files into imported evidence and run the STANDARD
// finalization chain — cross-tool correlation, dedup, ignore/baseline,
// confidence-gated --fail-on decisions, reporters — with no scanning. The
// exit contract matches Run: 0 clean, 1 when a decision BLOCKs, 2 on error.
func (o *Orchestrator) RunImport(ctx context.Context) int {
	startTime := time.Now()

	if len(o.cfg.ImportPaths) == 0 {
		fmt.Fprintln(os.Stderr, "fendix: import requires at least one SARIF file (or '-' for stdin)")
		return 2
	}
	evid, importedTools, err := loadImports(o.cfg.ImportPaths)
	if err != nil {
		slog.Error("failed to load SARIF import — the file must be a SARIF 2.1.0 document", "error", err)
		fmt.Fprintln(os.Stderr, "fendix: "+err.Error())
		return 2
	}
	if ctx.Err() != nil {
		return 2
	}

	meta := reporters.ScanMetadata{
		// Target is the optional --target label — an import has no scanned
		// target of its own.
		Target:    o.cfg.URL,
		StartedAt: startTime,
		// Imported findings go through the same fingerprint pass as a scan's.
		FingerprintAlgorithm: models.FingerprintAlgorithm,
		Duration:             time.Since(startTime).Round(time.Millisecond).String(),
		Version:              reportVersion(o.version),
		Mode:                 "import",
		Imports:              importedTools,
		Coverage:             importCoverage(importedTools),
		PolicyVersion:        decision.PolicyVersion,
	}

	_, decisions, ec := o.finalize(evid, meta)
	if ec != 0 {
		return ec
	}
	// R5-09 (decision D6): a producer's failed or partial run is incomplete
	// coverage. Under a gate (--fail-on, --fail-on-coverage-gap) a run nobody
	// finished cannot pass, so the import exits 2, and that coverage exit takes
	// precedence over the findings exit 1, as it does in Run (OR-11).
	if why := describeImportGaps(importedTools); why != "" {
		fmt.Fprintf(os.Stderr, "fendix: the imported run is incomplete: %s\n", why)
		if o.cfg.FailOn != "" || o.cfg.FailOnCoverageGap {
			fmt.Fprintln(os.Stderr, "fendix: a gate was requested and the coverage is not complete — exiting 2")
			return 2
		}
	}
	return decision.ExitCode(decisions)
}

// importCoverage is the coverage block of an import-only report. The engine
// scanned nothing, so there is no analyzer to be incomplete; what it can say is
// what a producer reported about its own run, which a reader of the findings
// should not have to open the per-tool block to find: a run its producer marked
// failed, or one that raised error notifications (a partial run), is listed as a
// limitation (verification pass 1: R5DB5-01, redteam5-02).
func importCoverage(tools []reporters.ImportedTool) *reporters.Coverage {
	c := reporters.BuildCoverage(nil, nil, false)
	addImportGaps(&c, tools)
	return &c
}

// loadImports reads, parses and normalizes every configured SARIF file.
// "-" reads stdin. Any failure aborts the WHOLE import (the caller exits 2):
// silently importing half a document would misrepresent coverage.
func loadImports(paths []string) ([]evidence.Evidence, []reporters.ImportedTool, error) {
	var evid []evidence.Evidence
	// Consolidate ACROSS files by normalized tool identity. Normalize already
	// folds runs within one document; attaching the same tool twice must not
	// reintroduce the duplicate-block ambiguity a per-tool corroborated count
	// cannot resolve.
	byTool := map[string]*reporters.ImportedTool{}
	var order []string
	for _, p := range paths {
		var data []byte
		var err error
		if p == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(p)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("reading SARIF import %s: %w", p, err)
		}
		doc, err := sarifimport.Parse(data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		evs, stats, err := sarifimport.Normalize(doc)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		evid = append(evid, evs...)
		for _, t := range stats.Tools {
			cur, seen := byTool[t.Tool]
			if !seen {
				cur = &reporters.ImportedTool{Tool: t.Tool, Version: t.Version}
				byTool[t.Tool] = cur
				order = append(order, t.Tool)
			}
			// The producer's own account of each run folds fail-closed across
			// files: one failed run fails the tool, one that records nothing
			// leaves the tool's record empty.
			rec := sarifimport.FoldRecord(
				sarifimport.RunRecord{ExecutionSuccessful: cur.ExecutionSuccessful, ErrorNotifications: cur.ErrorNotifications, AnalyzedPaths: cur.AnalyzedPaths},
				t.Record(), !seen)
			cur.ExecutionSuccessful, cur.ErrorNotifications, cur.AnalyzedPaths = rec.ExecutionSuccessful, rec.ErrorNotifications, rec.AnalyzedPaths
			if seen && cur.Version != t.Version {
				// Same tool, different versions across files — the tool name
				// carries the provenance, so drop the ambiguous version.
				cur.Version = ""
			}
			cur.Results += t.Results
			cur.Suppressed += t.Suppressed
			cur.NoLocation += t.NoLocation
		}
	}
	tools := make([]reporters.ImportedTool, 0, len(order))
	for _, id := range order {
		tools = append(tools, *byTool[id])
	}
	return evid, tools, nil
}

// decisionOptions projects the scan config onto the decision layer's policy.
//
// It exists as a named seam rather than an inline struct literal at the call
// site so the config→decision wiring is a testable unit. A mutation audit
// showed an inline literal could be rewritten to a constant without any
// engine-package test noticing: every test built decision.Options itself, so
// nothing observed the two being connected.
// recordAnalyzerTime accumulates one analyzer's wall-clock time. Retries are
// included: the elapsed time an analyzer cost the run is what a duration is
// for.
func (o *Orchestrator) recordAnalyzerTime(name string, started time.Time) {
	if o.analyzerTimings == nil {
		o.analyzerTimings = map[string]time.Duration{}
	}
	o.analyzerTimings[name] += time.Since(started)
}

func (o *Orchestrator) decisionOptions() decision.Options {
	return decision.Options{
		DeescalateTests:     o.cfg.DeescalateTests,
		EnforceConfidence:   o.cfg.EnforceConfidence,
		BlockOnInapplicable: o.cfg.BlockOnInapplicable,
	}
}

// recordScanMetric emits one structural MetricEvent for the completed scan.
// It is a no-op when metrics are disabled (NoopCollector) or the collector
// is nil (direct test construction). PRIVACY: only counts and timings are
// recorded — never paths, hosts, or finding content. Recording failures are
// logged at DEBUG and never affect the scan result.
func (o *Orchestrator) recordScanMetric(dur time.Duration, findingCount int) {
	if o.metrics == nil {
		return
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	ev := metrics.MetricEvent{
		Version:      o.version,
		Phase:        "scan",
		DurationMs:   dur.Milliseconds(),
		FindingCount: findingCount,
		MemoryMB:     metrics.MemoryMB(ms.HeapAlloc),
		Timestamp:    time.Now().UTC(),
	}
	if err := o.metrics.Record(ev); err != nil {
		slog.Debug("metrics record failed", "error", err)
	}
	if err := o.metrics.Flush(); err != nil {
		slog.Debug("metrics flush failed", "error", err)
	}
}

// renderReport writes the scan report to the configured output.
func (o *Orchestrator) renderReport(findings []models.Finding, meta reporters.ScanMetadata) error {
	var w io.Writer = os.Stdout
	if o.cfg.OutputPath != "" {
		f, err := os.Create(o.cfg.OutputPath)
		if err != nil {
			return fmt.Errorf("creating output file %s: %w", o.cfg.OutputPath, err)
		}
		defer f.Close()
		w = f
	}

	switch o.cfg.Format {
	case "html":
		return reporters.RenderHTMLOpts(w, findings, meta, reporters.HTMLOptions{Lang: o.cfg.Lang})
	case "sarif":
		return reporters.RenderSARIF(w, findings, meta)
	case "pdf":
		return reporters.RenderPDF(w, findings, meta, reporters.PDFOptions{})
	case "json", "":
		return reporters.RenderJSON(w, findings, meta)
	default:
		return fmt.Errorf("unsupported format %q — use json, html, sarif, or pdf", o.cfg.Format)
	}
}

// pluginOutcome is what runPlugins observed, for the `plugins` entry.
type pluginOutcome struct {
	Discovered  int
	Failed      []string
	DiscoverErr error
}

// runPlugins discovers plugins under the configured roots and runs
// every plugin whose Mode is compatible with the current scan
// (blackbox plugins only run when a target URL is set; whitebox
// plugins only run when --code or --spec is set; hybrid plugins
// run whenever either condition holds). Plugin failures are logged
// at WARN and the scan continues — a broken plugin must not
// interrupt the embedded engines. The returned pluginOutcome feeds
// recordPlugins, which records the single aggregate `plugins` entry.
func (o *Orchestrator) runPlugins(ctx context.Context) ([]evidence.Evidence, pluginOutcome) {
	var outcome pluginOutcome
	cwd, _ := os.Getwd()
	// Repo-local plugins (<cwd>/.fendix/plugins) are opt-in (F-H2): the
	// scanned repo is attacker-controlled in CI, so a `.fendix/plugins/`
	// from a hostile PR must not auto-execute. The user-global root is
	// always searched.
	roots := plugin.DefaultRoots(cwd, o.cfg.AllowRepoLocalPlugins)
	plugins, err := plugin.Discover(roots)
	if err != nil {
		slog.Warn("plugin discovery failed", "error", err)
		outcome.DiscoverErr = err
		return nil, outcome
	}
	outcome.Discovered = len(plugins)
	if len(plugins) == 0 {
		return nil, outcome
	}

	hasBlackboxTarget := o.cfg.URL != ""
	hasWhiteboxTarget := o.cfg.CodePath != "" || o.cfg.SpecPath != ""

	var out []models.Finding
	for _, p := range plugins {
		switch p.Mode {
		case plugin.ModeBlackbox:
			if !hasBlackboxTarget {
				slog.Debug("plugin skipped (no blackbox target)", "plugin", p.Name)
				continue
			}
		case plugin.ModeWhitebox:
			if !hasWhiteboxTarget {
				slog.Debug("plugin skipped (no whitebox target)", "plugin", p.Name)
				continue
			}
		case plugin.ModeHybrid:
			if !hasBlackboxTarget && !hasWhiteboxTarget {
				slog.Debug("plugin skipped (no target)", "plugin", p.Name)
				continue
			}
		}

		// Resolve filesystem paths to absolutes before sending to the
		// plugin. The plugin runs with cwd=plugin-dir, so a relative
		// "./repo" from the scan caller's cwd would resolve under
		// the plugin directory and find nothing.
		req := plugin.ScanRequest{
			Mode:       p.Mode,
			URL:        o.cfg.URL,
			Spec:       absPathOrEmpty(o.cfg.SpecPath),
			CodePath:   absPathOrEmpty(o.cfg.CodePath),
			Categories: p.Categories,
			Verbose:    o.cfg.Verbose,
		}
		if o.cfg.Auth != nil {
			req.Auth = o.cfg.Auth.Value
			req.AuthType = string(o.cfg.Auth.Type)
		}

		slog.Info("running plugin", "plugin", p.Name, "version", p.Version, "mode", p.Mode)
		findings, err := p.Run(ctx, req)
		if err != nil {
			slog.Warn("plugin failed (continuing)", "plugin", p.Name, "error", err)
			// A plugin that exited non-zero may still have emitted findings
			// before the failure; preserve them.
			outcome.Failed = append(outcome.Failed, p.Name)
		}
		slog.Info("plugin complete", "plugin", p.Name, "findings", len(findings))
		out = append(out, findings...)
	}
	// External plugins emit Finding-shaped protocol JSON; adapt to Evidence
	// at this ingestion boundary (v0.22). No native provenance to add — the
	// wire format carries only Finding fields.
	return evidence.FromFindings(out), outcome
}

// recordPlugins records the aggregate plugins entry (spec §4.4): plugins
// are one entry regardless of how many individual plugins ran, so a
// consumer sees "plugins failed" rather than N scanner-shaped rows for one
// out-of-tree extension point.
func recordPlugins(status *scannerStatusList, cfg *models.ScanConfig, outcome pluginOutcome) {
	switch {
	case cfg.NoPlugins:
		status.skip(AnalyzerPlugins, reporters.ReasonDisabledByFlag, "--no-plugins")
	case outcome.DiscoverErr != nil:
		status.fail(AnalyzerPlugins, reporters.ReasonExecutionError, outcome.DiscoverErr)
	case outcome.Discovered == 0:
		status.skip(AnalyzerPlugins, reporters.ReasonNotApplicable, "no plugins configured")
	case len(outcome.Failed) > 0:
		status.failDetail(AnalyzerPlugins, reporters.ReasonExecutionError, "plugin(s) failed: "+strings.Join(outcome.Failed, ", "))
	default:
		status.ok(AnalyzerPlugins)
	}
}

// firstNonEmptyString is the first of values that is not "".
func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// resolveCodeRoot is root, or the directory it resolves to when root itself
// is a symbolic link (see the code phase of Run).
func resolveCodeRoot(root string) string {
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return root
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return root
	}
	return resolved
}

// recordFileCoverage records a file-walking analyzer (secrets, textscan) that
// ran to the end (decision D6): failed/execution_error naming the in-scope
// files it left unread, when there are any (its findings are already kept);
// otherwise ok, with the files and directories declared out of scope listed
// in the detail.
func recordFileCoverage(status *scannerStatusList, name string, cov scope.Coverage) {
	switch {
	case cov.Lost():
		slog.Warn(name+": in-scope files were not read; the analyzer is a coverage gap", "files", cov.LostFiles())
		// Loss first, then what was declared out of scope (contract C2): the
		// declared exclusions are listed beside the loss, never dropped for it.
		status.failDetail(name, reporters.ReasonExecutionError, scope.Compose(detailMax, cov.LostSeg(), cov.DeclaredSeg()))
	case cov.Declared():
		status.okDetail(name, cov.DeclaredDetail(detailMax))
	default:
		status.ok(name)
	}
}

// validateCodePath reports why --code cannot be scanned: missing, not a
// directory, or unreadable. nil means every code analyzer may walk it.
func (o *Orchestrator) validateCodePath() error {
	info, err := os.Stat(o.cfg.CodePath)
	if err != nil {
		return fmt.Errorf("code path: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("code path %q is not a directory", o.cfg.CodePath)
	}
	if _, err := os.ReadDir(o.cfg.CodePath); err != nil {
		return fmt.Errorf("code path: %w", err)
	}
	return nil
}

// checkPhaseOutcome is what the black-box check pass observably did: the
// account of every active probe sent (attempted, evaluated, inconclusive,
// unknown-origin, scanner-failed), how many requests the --max-requests budget
// refused, and whether the --max-duration deadline cut the pass short.
type checkPhaseOutcome struct {
	Attempted int
	Probes    models.ActiveProbeCoverage
	Rejected  int64
	Deadline  bool
}

// summarizeCheckPhase derives the outcome from the probe audit log (every
// active check records each probe it sends, with the evidence that says whether
// it was evaluated or who is at fault when it was not), the budget counters,
// and the context.
func summarizeCheckPhase(ctx context.Context, records []scanner.ProbeRecord, rejected int64) checkPhaseOutcome {
	// The scan-wide log keeps a bounded prefix of its records, each clipped to a
	// bounded size (OR-13); when the records given are the log's own, the account
	// comes from its exact streaming ledger, which saw every probe whole, never
	// from counting a truncated or clipped list.
	var probes models.ActiveProbeCoverage
	if log := scanner.GlobalProbeLog(); len(records) > 0 && log.Attempted() >= len(records) && log.Retained() == len(records) {
		probes = scanner.SummarizeGlobalProbes()
	} else {
		probes = scanner.SummarizeProbes(records, scanner.GlobalProbeLog())
	}
	return checkPhaseOutcome{
		Attempted: probes.Attempted,
		Probes:    probes,
		Rejected:  rejected,
		Deadline:  errors.Is(ctx.Err(), context.DeadlineExceeded),
	}
}

// recordBlackbox records dast, spec and active-probes (spec §4.4) once the
// check pass has finished. `ok` means the pass ran to completion: nothing
// cut it short and, for probes, at least one probe was evaluated (an HTTP
// response the check judged: not a 401/403/404/410 and not a target non-answer).
func recordBlackbox(status *scannerStatusList, cfg *models.ScanConfig, endpoints int, discoveryErr, specErr error, phase checkPhaseOutcome) {
	switch {
	case cfg.URL == "":
		status.skip(AnalyzerDAST, reporters.ReasonNotApplicable, "no --url")
	case discoveryErr != nil:
		status.fail(AnalyzerDAST, classifyErr(discoveryErr), discoveryErr)
	case endpoints == 0:
		status.failDetail(AnalyzerDAST, reporters.ReasonNoEndpoints, "URL configured, discovery found zero endpoints")
	case phase.Deadline:
		status.failDetail(AnalyzerDAST, reporters.ReasonTimeout, "--max-duration elapsed before the check pass completed")
	case phase.Rejected > 0:
		status.failDetail(AnalyzerDAST, reporters.ReasonExecutionError, fmt.Sprintf("--max-requests exhausted: %d requests refused before the check pass completed", phase.Rejected))
	default:
		status.ok(AnalyzerDAST)
	}
	switch {
	case cfg.SpecPath == "":
		status.skip(AnalyzerSpec, reporters.ReasonNotApplicable, "no --spec")
	case specErr != nil:
		status.fail(AnalyzerSpec, reporters.ReasonInputError, specErr)
	default:
		status.ok(AnalyzerSpec)
	}
	switch {
	case !cfg.EnableActive:
		status.skip(AnalyzerActiveProbes, reporters.ReasonDisabledByFlag, "--enable-active not set")
	case endpoints == 0:
		status.skip(AnalyzerActiveProbes, reporters.ReasonNotApplicable, "no endpoints to probe")
	case phase.Deadline:
		// A limit set for this scan ended the pass: said as one, with its value.
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonTimeout, probeDetail(phase.Probes, true, fmt.Sprintf("scan limit --max-duration=%s elapsed before the probe pass completed", cfg.MaxDuration)))
	case phase.Rejected > 0:
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonExecutionError, probeDetail(phase.Probes, true, fmt.Sprintf("scan limit --max-requests=%d exhausted: %d requests refused before the probe pass completed", cfg.MaxRequests, phase.Rejected)))
	case phase.Attempted == 0:
		status.skip(AnalyzerActiveProbes, reporters.ReasonNotApplicable, "no probe-eligible parameters on the discovered endpoints")
	case !phase.Probes.Consistent():
		// Counts that do not add up are unreadable: the pass cannot be read as
		// complete (A-D5, fail closed).
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonMalformedOutput, probeDetail(phase.Probes, true, probeInconsistentSegment))
	case phase.Probes.UnknownOrigin+phase.Probes.ScannerFailed > 0:
		// Fail closed: a probe the engine failed to send or whose failure no
		// evidence attributes to the target was not evaluated, and neither may
		// read as an evaluation or as the target's doing.
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonExecutionError, probeDetail(phase.Probes, true, ""))
	case phase.Probes.Evaluated == 0:
		// Probes were attempted and not one was evaluated: no evidence at all,
		// so the pass delivered nothing, whoever's doing that was (a target that
		// answered nothing, or only 401/403/404/410). The backend reads the same
		// counts the same way; here it makes the CLI, the Action and
		// --fail-on-coverage-gap / --require-analyzers active-probes agree with
		// it. no_endpoints is a target-owned reason: never a scanner failure.
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonNoEndpoints, probeDetail(phase.Probes, true, probeNoneEvaluatedSegment(phase.Probes)))
	case phase.Probes.NotEvaluated() > 0 || phase.Probes.ListingCeilingReached:
		// A-D5 (no threshold): required-probe coverage is complete only when
		// every planned probe was evaluated. What remains here is target-side
		// (gated 401/403/404/410, or not answered): not a scanner failure, so
		// the reason is the target-owned no_endpoints, and the account says
		// exactly what was not evaluated. Configure authentication for gated
		// endpoints, or make the target reachable, to evaluate them.
		status.failDetail(AnalyzerActiveProbes, reporters.ReasonNoEndpoints, probeTargetIncompleteDetail(phase.Probes))
	default:
		// ok: every probe was evaluated. The counts are always stated.
		status.okDetail(AnalyzerActiveProbes, probeDetail(phase.Probes, false, ""))
	}
}

// retryDelay is the pause before the single in-process retry of a
// transient dependency-scanner failure. Tests set it to zero.
var retryDelay = 2 * time.Second

// isTransient reports whether err is worth one retry: a network failure
// or a timeout. Everything else is deterministic and is never retried.
func isTransient(err error) bool {
	k := neterr.Classify(err)
	return k == neterr.KindNetwork || k == neterr.KindTimeout
}

// retryTransient runs fn and, when it fails transiently, runs it once more
// after retryDelay. The second attempt is authoritative for this analyzer:
// its findings and its error replace the first attempt's entirely, and no
// other analyzer's evidence is touched (spec §6.4). Returns the attempt
// count so the caller can stamp `attempts`.
func retryTransient(ctx context.Context, name string, fn func() ([]evidence.Evidence, error)) ([]evidence.Evidence, int, error) {
	findings, err := fn()
	if err == nil || !isTransient(err) || ctx.Err() != nil {
		return findings, 1, err
	}
	slog.Warn("transient dependency-scanner failure — retrying once", "scanner", name, "error", err)
	select {
	case <-ctx.Done():
		return findings, 1, err
	case <-time.After(retryDelay):
	}
	findings, err = fn()
	return findings, 2, err
}

// recordPythonEngine maps a spawn outcome onto the python-engine entry and
// records each protocol-v2 status line as a child entry. The spawner has
// already enforced completeness (one line per expected check, no unknown
// checks); this function validates the state/reason pairing and keeps the
// parent's process semantics separate from any child's final state.
func recordPythonEngine(status *scannerStatusList, res SpawnResult) (notes []string) {
	switch res.Outcome {
	case SpawnOK:
		status.ok(AnalyzerPythonEngine)
	case SpawnMalformed:
		status.fail(AnalyzerPythonEngine, reporters.ReasonMalformedOutput, res.Err)
	case SpawnTruncated:
		status.fail(AnalyzerPythonEngine, reporters.ReasonTruncatedOutput, res.Err)
	default: // SpawnStartError, SpawnExitError, SpawnCancelled
		status.fail(AnalyzerPythonEngine, reporters.ReasonExecutionError, res.Err)
	}
	for _, c := range res.Checks {
		name := AnalyzerPythonEngine + "/" + c.Check
		if !IsRegisteredAnalyzer(name) || status.has(name) {
			// A duplicate or unknown check DOES reach this loop: the
			// spawner's childProtocolError already marks the PARENT entry
			// malformed_output for it, but res.Checks still carries every
			// line it saw, unknown/duplicate included. Skip re-recording
			// (or double-recording) the child here — the parent's failure
			// already reports the violation.
			continue
		}
		entry := reporters.ScannerStatus{Name: name, State: reporters.ScannerStatusState(c.State), Reason: reporters.ScannerReason(c.Reason), Detail: c.Detail}
		valid := (entry.State == reporters.ScannerOK && entry.Reason == "") ||
			(entry.State == reporters.ScannerSkipped && entry.Reason.IsSkip()) ||
			(entry.State == reporters.ScannerFailed && entry.Reason.IsFail())
		if !valid {
			entry = reporters.ScannerStatus{Name: name, State: reporters.ScannerFailed, Reason: reporters.ReasonMalformedOutput,
				Detail: fmt.Sprintf("invalid status line: state=%q reason=%q", c.State, c.Reason)}
		}
		status.set(entry)
		notes = append(notes, pythonScopeNotes(name, c.Scope)...)
	}
	return notes
}

// pythonScopeNotes writes a Python check's complete lost and declared lists as
// metadata.coverage.limitations entries (contract C2), each at most 240 bytes
// and starting with the check's name, every name sanitised (contract C1): the
// detail the check reports names a few files and counts the rest, and this is
// the rest.
func pythonScopeNotes(name string, sc *CheckScope) []string {
	if sc == nil {
		return nil
	}
	rows := func(entries [][]string) []string {
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			if len(e) == 0 {
				continue
			}
			item := scope.Sanitize(e[0])
			if len(e) > 1 && e[1] != "" {
				item += " (" + scope.Sanitize(e[1]) + ")"
			}
			out = append(out, item)
		}
		return out
	}
	var notes []string
	if lost := rows(sc.Lost); len(lost) > 0 {
		notes = append(notes, scope.ChunkEntries(name+": lost evaluation, not fully analysed: ", lost)...)
	}
	if declared := rows(sc.Declared); len(declared) > 0 {
		notes = append(notes, scope.ChunkEntries(name+": "+scope.DeclaredMarker+" ", declared)...)
	}
	if sc.Truncated {
		notes = append(notes, name+": the lists above stop at the check's own cap; more were not listed")
	}
	return notes
}

// absPathOrEmpty resolves p to an absolute path. Returns "" for an
// empty input (so unset flags don't become spurious paths). Failures
// fall back to the original value rather than dropping the field —
// the plugin can still run, even if relative-path resolution is
// imperfect.
func absPathOrEmpty(p string) string {
	if p == "" {
		return ""
	}
	// URLs must not be passed through filepath.Abs — it collapses the
	// double-slash in "https://" to a single slash and prepends cwd.
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// dbPathForLog names the offline snapshot path a skip detail refers to.
func dbPathForLog(cfg *models.ScanConfig) string {
	if cfg.OfflineDBPath != "" {
		return cfg.OfflineDBPath
	}
	return offline.DefaultDBPath()
}

// runWhiteboxScan spawns the Python engine and collects whitebox findings.
//
// "secrets" and "semgrep" are no longer in the default check set as of
// TASK-115 / TASK-116 — the native Go scanners at internal/scanner/secrets/
// and internal/scanner/semgrep/ run in-process before this call. Users can
// still pass --checks secrets,semgrep to opt the Python paths back in
// (matching SEC-* IDs mean dedup collapses any overlap), but they aren't
// on by default. The Python files stay in-tree for one release window in
// case of rollback; TASK-118 deletes them.
func (o *Orchestrator) runWhiteboxScan(ctx context.Context) ([]evidence.Evidence, SpawnResult) {
	checks := []string{"auth", "injection", "deps"}
	if len(o.cfg.Checks) > 0 {
		checks = o.cfg.Checks
	}

	// Resolve code_path + spec to absolute paths before handing to the
	// Python subprocess. The spawner sets cmd.Dir = engineDir (the
	// python/ tree), so a relative path from the caller's cwd would
	// resolve under engineDir instead — the same family of bug as
	// the spawner's enginePath fix (TASK-134). Surfaces as the
	// Python engine reporting 0 findings on a real codebase because
	// it never finds the source files.
	req := ScanRequest{
		Mode:     "whitebox",
		Spec:     absPathOrEmpty(o.cfg.SpecPath),
		CodePath: absPathOrEmpty(firstNonEmptyString(o.codeRoot, o.cfg.CodePath)),
		Checks:   checks,
		Verbose:  o.cfg.Verbose,
	}

	result := o.spawner.Run(ctx, req)
	if result.Err != nil {
		slog.Error("python engine did not complete cleanly — findings received so far are kept", "outcome", result.Outcome, "error", result.Err)
	} else {
		slog.Info("whitebox scan complete", "findings", len(result.Findings))
	}
	return evidence.FromFindings(result.Findings), result
}

// stampDecisions scores every FINAL finding and stamps the verdict (status,
// confidence score, band, reason breakdown) onto it in place, returning the
// decisions so the caller can derive the exit code from the same objects.
//
// The scored Evidence is the finding projection with its internal provenance
// re-attached from prov. That is the whole point of the index: confidence.Score
// reads Payload/Response/ResponseContext/Lineage, none of which survive
// Evidence→Finding, so scoring the bare projection left the payload-validated
// bonus, the B4 HTTP-response-context penalty and the lineage reason line
// permanently dead. Restoring them here fires the rules without adding a
// single field to the frozen public Finding shape.
//
// The same Restore call is what makes the B3 test-fixture de-escalation
// reachable: decision.DecideWithOptions reads Evidence.InTest, which the index
// carries (and merges conservatively across a dedup group) because
// models.Finding has no field for it either.
//
// A finding whose identity is not in the index simply scores off the projected
// fields (the pre-fix behaviour) — a miss degrades, it never invents evidence.
func stampDecisions(findings []models.Finding, prov evidence.ProvenanceIndex, failOn string, opts decision.Options) []decision.Decision {
	if len(findings) == 0 {
		return nil
	}
	decisions := decision.DecideAllWithOptions(prov.Restore(evidence.FromFindings(findings)), failOn, opts)
	for i := range decisions {
		d := decisions[i]
		findings[i].Status = string(d.Status)
		findings[i].ConfidenceScore = d.Score.Value
		findings[i].ConfidenceBand = string(d.Score.Band)
		findings[i].ConfidenceReasons = d.Score.Reasons
		// The same breakdown in machine-readable form. Stamped from the SAME
		// Result, never re-derived by parsing the strings — parsing the
		// presentation form is exactly the fragility the structured one exists
		// to remove.
		findings[i].ConfidenceBreakdown = d.Score.Details
		// The decision justification. Stamped from the Decision the gate
		// actually produced — never re-derived — so the exported explanation
		// cannot disagree with the verdict it explains.
		findings[i].DecisionReason = d.Reason
		findings[i].DecisionPolicy = string(d.Policy)
		findings[i].PolicyOverride = d.PolicyOverride
		findings[i].IndependentSignals = d.Corroboration.Independent
		findings[i].SelfEvidentSignals = d.Corroboration.SelfEvident
		// d.Evidence is post-Restore, so this is the merged group's declared
		// expectation, not whichever duplicate became the primary.
		findings[i].AuthExpectation = d.Evidence.AuthExpectation
		findings[i].Applicability = evidence.ApplicabilityOf(d.Evidence)
		// d.Evidence is post-Restore, so these carry the PROOF-UNION value
		// over the dedup group — not whichever duplicate became the primary.
		// See the field docs on models.Finding for why this must be stamped
		// here rather than projected by evidence.ToFinding.
		findings[i].CrossToolCorroborated = d.Evidence.CrossToolCorroborated
		findings[i].CorroboratingTools = d.Evidence.CorroboratingTools
	}
	return decisions
}

// escalateNonCorrelatedReachable bumps severity by one level on findings
// where the engine proved a reachable taint chain (Finding.Reachable=true)
// but no blackbox match was correlated. The correlator already bumps the
// correlated-reachable case in mergeFindings; this catches the pure-
// whitebox slice that misses correlation (no live HTTP target, or no
// matching blackbox endpoint).
//
// TASK-125 / docs/example_plan.md §3.5: reachable adds a 1.5× multiplier
// which on the discrete severity scale lands as ~one level up. Saturates
// at CRITICAL. Findings with Reachable=false are unchanged.
//
// Confidence cap (enforceConsistency, step 5.6) runs after this, so a
// MEDIUM-confidence finding escalated to CRITICAL gets capped back to
// HIGH — the reachable bump amplifies what the confidence allows; it
// can't override the cap.
func escalateNonCorrelatedReachable(findings []models.Finding) []models.Finding {
	if len(findings) == 0 {
		return findings
	}
	escalated := 0
	for i, f := range findings {
		if !f.Reachable {
			continue
		}
		if f.Source == models.SourceCorrelated {
			// Correlator already applied this bump in mergeFindings.
			// Re-applying here would double-bump and exceed the cap.
			continue
		}
		bumped := escalateSeverity(f.Severity)
		if bumped != f.Severity {
			slog.Debug("reachable severity escalation (non-correlated)",
				"id", f.ID, "title", f.Title,
				"original_severity", f.Severity, "new_severity", bumped)
			findings[i].Severity = bumped
			escalated++
		}
	}
	if escalated > 0 {
		slog.Info("reachable findings escalated", "count", escalated)
	}
	return findings
}

// enforceConsistency walks every finding through models.EnforceSeverityConsistency
// and logs a single aggregated WARN summarising any downgrades. Cap rules are
// owned by the models package; the orchestrator only orchestrates.
func enforceConsistency(findings []models.Finding) []models.Finding {
	if len(findings) == 0 {
		return findings
	}
	downgraded := 0
	for i, f := range findings {
		out, changed := models.EnforceSeverityConsistency(f)
		if changed {
			downgraded++
			slog.Debug("severity downgraded for confidence consistency",
				"id", f.ID,
				"title", f.Title,
				"confidence", f.Confidence,
				"original_severity", f.Severity,
				"new_severity", out.Severity,
			)
		}
		findings[i] = out
	}
	if downgraded > 0 {
		slog.Warn("severity↔confidence consistency: downgraded findings", "count", downgraded)
	}
	return findings
}

// hasWhitebox returns true if any finding has source=whitebox.
func hasWhitebox(findings []models.Finding) bool {
	for _, f := range findings {
		if f.Source == models.SourceWhitebox {
			return true
		}
	}
	return false
}

// hasBlackbox returns true if any finding has source=blackbox.
func hasBlackbox(findings []models.Finding) bool {
	for _, f := range findings {
		if f.Source == models.SourceBlackbox {
			return true
		}
	}
	return false
}

// semgrepBudgetNotes lists, for the report's metadata.coverage.limitations,
// every file the Semgrep stage re-ran alone after it lost evaluation to time
// in pass 1 (round 4, R-008), and how each ended. A file that finished on the
// re-run is no longer in the lost-evaluation detail, so this is where its
// timeout stays on the record; one that did not is still lost and says why.
func semgrepBudgetNotes(run semgrep.Run) []string {
	if len(run.Retries) == 0 {
		return nil
	}
	items := make([]string, len(run.Retries))
	for i, r := range run.Retries {
		state := "resolved, evaluated in full when run alone"
		if !r.Resolved {
			state = "still lost: " + scope.Sanitize(r.Why)
		}
		items[i] = scope.Sanitize(r.Path) + " (" + state + ")"
	}
	return scope.ChunkEntries(AnalyzerSemgrep+": retried alone after losing evaluation to time in the first pass: ", items)
}
