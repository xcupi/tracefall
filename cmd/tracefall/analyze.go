package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/api"
	"tracefall/internal/casefiles"
	"tracefall/internal/egress"
	"tracefall/internal/model"
	"tracefall/internal/parsestaging"
	"tracefall/internal/report"
	"tracefall/internal/store"
)

const analyzeUsage = `Usage:
  tracefall analyze --evidence <path> [--evidence <path>...] [flags]

Runs Tracefall's full autonomous forensic pipeline (discover -> import ->
correlate -> detect -> optional AI -> verified report generation) headlessly
without starting a web server or browser. All --evidence inputs are correlated
together inside a single isolated case.

Required:
  --evidence <path>       Evidence file or directory (repeatable). Accepts KAPE
                          ZIPs, AD1, E01/VHD/VHDX/VMDK/raw disk images, memory
                          dumps (.dmp/.vmem/.mem/.raw/.bin), or artifact directories.

Optional flags:
  --case <name>           Case name (default: derived from timestamp/evidence)
  --description <text>    Case description
  --out <path>            Output path for the verified forensic report ZIP bundle
                          (default: ./tracefall-report-<timestamp>.zip when none
                          of --out, --html, or --pdf is set)
  --html <path>           Also write standalone report.html to this path
  --pdf <path>            Also render PDF report to this path (requires headless
                          Chrome/Chromium or TRACEFALL_CHROME)
  --db <path>             Persistent SQLite database path (default: temporary
                          workspace cleaned up automatically on exit)
  --data-dir <path>       Data directory for extracted evidence and reports
                          (default: sibling "data" dir when --db is set, or
                          temporary directory cleaned up on exit)
  --allow-ai              Allow optional StageEnrich pseudonymized AI narrative
                          and additional case review when an LLM is configured
                          (default: false, fail-closed)
  --no-verify             Skip SHA-256 manifest verification of the report ZIP
  --json                  Emit machine-readable JSON summary to stdout (logs go
                          to stderr)
  --timeout <duration>    Maximum analysis runtime before clean cancellation
                          (default: 30m)
`

type evidenceList []string

func (e *evidenceList) String() string { return strings.Join(*e, ",") }

func (e *evidenceList) Set(v string) error {
	*e = append(*e, v)
	return nil
}

type analyzeOptions struct {
	enableIsolation bool
}

type analyzeSummary struct {
	CaseID         string `json:"case_id"`
	CaseName       string `json:"case_name"`
	Collections    int    `json:"collections"`
	FilesImported  int    `json:"files_imported"`
	Events         int    `json:"events"`
	Findings       int    `json:"findings"`
	Correlations   int    `json:"correlations"`
	Investigations int    `json:"investigations"`
	AIStatus       string `json:"ai_status"`
	AIReviewStatus string `json:"ai_review_status"`
	ReportZip      string `json:"report_zip,omitempty"`
	ReportSHA256   string `json:"report_sha256,omitempty"`
	ReportHTML     string `json:"report_html,omitempty"`
	ReportPDF      string `json:"report_pdf,omitempty"`
	Verified       bool   `json:"verified"`
	ElapsedMS      int64  `json:"elapsed_ms"`
}

func analyzeCmd(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	return runAnalyze(sigCtx, args, stdout, stderr, getenv, analyzeOptions{enableIsolation: true})
}

func runAnalyze(parentCtx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string, opts analyzeOptions) int {
	start := time.Now()
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var evidence evidenceList
	fs.Var(&evidence, "evidence", "evidence file or directory (repeatable)")
	caseNameFlag := fs.String("case", "", "case name")
	description := fs.String("description", "", "case description")
	outFlag := fs.String("out", "", "output path for the verified forensic report ZIP bundle")
	htmlFlag := fs.String("html", "", "optional standalone report.html output path")
	pdfFlag := fs.String("pdf", "", "optional PDF report output path")
	dbFlag := fs.String("db", "", "optional persistent SQLite database path")
	dataDirFlag := fs.String("data-dir", "", "optional data directory")
	allowAI := fs.Bool("allow-ai", false, "allow optional StageEnrich pseudonymized AI narrative and case review when LLM is configured")
	noVerify := fs.Bool("no-verify", false, "skip SHA-256 manifest verification of the report ZIP bundle")
	jsonOut := fs.Bool("json", false, "emit structured JSON summary to stdout")
	timeoutFlag := fs.Duration("timeout", 30*time.Minute, "maximum analysis duration before clean cancellation")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, analyzeUsage)
			return 0
		}
		fmt.Fprintf(stderr, "tracefall analyze: %v\n\n%s", err, analyzeUsage)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "tracefall analyze: unexpected positional arguments: %s\n\n%s", strings.Join(fs.Args(), " "), analyzeUsage)
		return 2
	}
	if len(evidence) == 0 {
		fmt.Fprintf(stderr, "tracefall analyze: at least one --evidence path is required\n\n%s", analyzeUsage)
		return 2
	}
	if *timeoutFlag <= 0 {
		fmt.Fprintf(stderr, "tracefall analyze: --timeout must be positive, got %s\n\n%s", *timeoutFlag, analyzeUsage)
		return 2
	}

	resolvedPaths, allowedRoots, code, err := resolveAnalyzeEvidencePaths(evidence)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: %v\n", err)
		return code
	}

	outZipPath := strings.TrimSpace(*outFlag)
	htmlPath := strings.TrimSpace(*htmlFlag)
	pdfPath := strings.TrimSpace(*pdfFlag)
	nowUTC := time.Now().UTC()
	if outZipPath == "" && htmlPath == "" && pdfPath == "" {
		outZipPath = fmt.Sprintf("./tracefall-report-%s.zip", nowUTC.Format("20060102T150405Z"))
	}

	ctx, cancel := context.WithTimeout(parentCtx, *timeoutFlag)
	defer cancel()

	// Progress logs always go to stderr so stdout stays pure JSON when --json
	// is requested and remains clean for final output in human mode.
	logger := slog.New(slog.NewTextHandler(stderr, nil))

	dbPath, dataDir, tmpWorkspace, err := prepareAnalyzeWorkspace(strings.TrimSpace(*dbFlag), strings.TrimSpace(*dataDirFlag))
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: %v\n", err)
		return 1
	}
	if tmpWorkspace != "" {
		// Registered first so LIFO defers close pipeline, staging, and SQLite
		// handles before removing the temporary workspace.
		defer os.RemoveAll(tmpWorkspace)
	}

	if err := lockDownStorage(dataDir, dbPath); err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: preparing storage: %v\n", err)
		return 1
	}

	db, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: opening database: %v\n", err)
		return 1
	}
	defer db.Close()

	capacity := serverCapacityFromLookup(getenv)
	if opts.enableIsolation && getenv("TRACEFALL_PARSER_ISOLATION") != "off" {
		enableParserIsolation(logger, capacity)
	}

	stagingDir := filepath.Join(dataDir, ".parser-staging")
	staging, err := parsestaging.Open(stagingDir)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: preparing parser staging: %v\n", err)
		return 1
	}
	defer staging.Close()

	files := casefiles.NewStore(dataDir)
	svc := newServerService(db, files, getenv)
	if err := applySegmentedImportEnv(svc, getenv); err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: %v\n", err)
		return 2
	}
	svc.SetParserStagingDir(stagingDir)
	capacity.apply(svc, logger)

	if err := svc.SetEvidencePathPolicy(allowedRoots, false); err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: configuring evidence path policy: %v\n", err)
		return 1
	}

	if err := configureVolatilityFromEnv(svc, getenv, logger); err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: %v\n", err)
		return 1
	}

	if *allowAI {
		if err := svc.ConfigureLLMStorage(
			dataDir,
			getenv("TRACEFALL_LLM_PROVIDER"),
			getenv("TRACEFALL_LLM_BASE_URL"),
			getenv("TRACEFALL_LLM_API_KEY"),
			getenv("TRACEFALL_LLM_MODEL"),
			getenv("TRACEFALL_LLM_REASONING_EFFORT"),
		); err != nil {
			logger.Warn("LLM integration could not be loaded; deterministic analysis remains available", "error", err)
		}
	}

	c, err := createAnalyzeCase(svc, strings.TrimSpace(*caseNameFlag), *description, resolvedPaths[0], nowUTC)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: creating case: %v\n", err)
		return 1
	}
	logger.Info("case created", "case_id", c.ID, "case_name", c.Name, "evidence_inputs", len(resolvedPaths))

	// Fail-closed AI gate: only raise case egress to pseudonymized when the
	// operator explicitly passed --allow-ai AND an LLM integration is configured.
	if *allowAI {
		if ns, nerr := svc.NarrativeStatus(c.ID); nerr == nil && ns.Configured {
			if _, eerr := svc.SetEgressLevel(c.ID, string(egress.Pseudonymized)); eerr != nil {
				fmt.Fprintf(stderr, "tracefall analyze: enabling pseudonymized egress for AI: %v\n", eerr)
				return 1
			}
			logger.Info("AI enrichment enabled for case", "egress", string(egress.Pseudonymized), "model", ns.Model)
		}
	}

	pipeCtx, pipeCancel := context.WithCancel(context.Background())
	stopPipeline := svc.StartPipeline(pipeCtx)
	defer func() {
		pipeCancel()
		stopPipeline()
	}()

	analyzeTrue := true
	includeAI := *allowAI
	job, err := svc.EnqueueIngest(c.ID, api.IngestJobParams{
		LocalPaths: resolvedPaths,
		Analyze:    &analyzeTrue,
		IncludeAI:  &includeAI,
	})
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: queueing ingest pipeline: %v\n", err)
		return 1
	}

	pipeRes, err := waitForAnalyzeJob(ctx, svc, c.ID, job.ID, logger)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: %v\n", err)
		return 1
	}

	caseSummary, err := svc.CaseSummary(c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: reading case summary: %v\n", err)
		return 1
	}

	_, storedFile, _, err := svc.OpenLatestStoredReport(c.ID)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall analyze: opening generated report bundle: %v\n", err)
		return 1
	}
	storedZipPath := storedFile.Name()

	reportSHA256 := pipeRes.ReportSHA256
	if outZipPath != "" {
		copiedSHA, _, copyErr := copyFileAtomic(outZipPath, storedFile, 0o600)
		closeErr := storedFile.Close()
		if copyErr != nil {
			fmt.Fprintf(stderr, "tracefall analyze: writing report ZIP to %s: %v\n", outZipPath, copyErr)
			return 1
		}
		if closeErr != nil {
			fmt.Fprintf(stderr, "tracefall analyze: closing stored report bundle: %v\n", closeErr)
			return 1
		}
		if reportSHA256 != "" && copiedSHA != reportSHA256 {
			fmt.Fprintf(stderr, "tracefall analyze: report ZIP SHA-256 mismatch after copy (got %s, want %s)\n", copiedSHA, reportSHA256)
			return 1
		}
		reportSHA256 = copiedSHA
		logger.Info("report bundle written", "path", outZipPath, "sha256", reportSHA256)
	} else {
		_ = storedFile.Close()
	}

	verifyTarget := storedZipPath
	if outZipPath != "" {
		verifyTarget = outZipPath
	}

	verified := false
	if !*noVerify {
		if err := verifyReportBundleStrict(verifyTarget); err != nil {
			fmt.Fprintf(stderr, "tracefall analyze: report bundle verification failed: %v\n", err)
			return 1
		}
		verified = true
		logger.Info("report bundle verified", "path", verifyTarget)
	}

	if htmlPath != "" {
		htmlBytes, err := extractZipMember(verifyTarget, "report.html")
		if err != nil {
			fmt.Fprintf(stderr, "tracefall analyze: reading report.html from bundle: %v\n", err)
			return 1
		}
		if err := writeFileAtomic(htmlPath, htmlBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "tracefall analyze: writing HTML report to %s: %v\n", htmlPath, err)
			return 1
		}
		logger.Info("HTML report written", "path", htmlPath)
	}

	if pdfPath != "" {
		pdfBytes, err := svc.WithRequest(ctx).ReportPDF(ctx, c.ID)
		if err != nil {
			if errors.Is(err, report.ErrNoRenderer) {
				fmt.Fprintf(stderr, "tracefall analyze: PDF output requires headless Chrome or Chromium (install it or set %s to its path)\n", report.EnvChrome)
				return 1
			}
			fmt.Fprintf(stderr, "tracefall analyze: rendering PDF report: %v\n", err)
			return 1
		}
		if err := writeFileAtomic(pdfPath, pdfBytes, 0o600); err != nil {
			fmt.Fprintf(stderr, "tracefall analyze: writing PDF report to %s: %v\n", pdfPath, err)
			return 1
		}
		logger.Info("PDF report written", "path", pdfPath)
	}

	summary := analyzeSummary{
		CaseID:         c.ID,
		CaseName:       c.Name,
		Collections:    caseSummary.Collections,
		FilesImported:  pipeRes.FilesImported,
		Events:         caseSummary.Events,
		Findings:       caseSummary.Findings,
		Correlations:   caseSummary.Correlations,
		Investigations: caseSummary.Investigations,
		AIStatus:       pipeRes.AIStatus,
		AIReviewStatus: pipeRes.AIReviewStatus,
		ReportZip:      outZipPath,
		ReportSHA256:   reportSHA256,
		ReportHTML:     htmlPath,
		ReportPDF:      pdfPath,
		Verified:       verified,
		ElapsedMS:      time.Since(start).Milliseconds(),
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			fmt.Fprintf(stderr, "tracefall analyze: encoding JSON output: %v\n", err)
			return 1
		}
		return 0
	}

	printAnalyzeSummary(stdout, summary)
	return 0
}

// resolveAnalyzeEvidencePaths resolves each CLI --evidence path, verifies it
// exists, rejects duplicates, and builds the minimal allowed root directories
// for api.Service's evidence path policy.
func resolveAnalyzeEvidencePaths(inputs []string) (resolvedPaths, allowedRoots []string, exitCode int, err error) {
	seenPaths := make(map[string]struct{}, len(inputs))
	seenRoots := make(map[string]struct{}, len(inputs))

	for _, raw := range inputs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, nil, 2, errors.New("--evidence path cannot be empty")
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return nil, nil, 1, fmt.Errorf("resolving evidence path %q: %w", raw, err)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, nil, 1, fmt.Errorf("evidence path %q does not exist or is not readable: %w", raw, err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return nil, nil, 1, fmt.Errorf("evidence path %q is not readable: %w", raw, err)
		}
		if _, dup := seenPaths[resolved]; dup {
			return nil, nil, 2, fmt.Errorf("duplicate --evidence path: %q", raw)
		}
		seenPaths[resolved] = struct{}{}
		resolvedPaths = append(resolvedPaths, resolved)

		root := resolved
		if !info.IsDir() {
			root = filepath.Dir(resolved)
		}
		if _, exists := seenRoots[root]; !exists {
			seenRoots[root] = struct{}{}
			allowedRoots = append(allowedRoots, root)
		}
	}
	return resolvedPaths, allowedRoots, 0, nil
}

// prepareAnalyzeWorkspace resolves the SQLite database path and data directory.
// When --db is omitted, a temporary directory is created and returned in
// tmpWorkspace so the caller removes it after closing all handles.
func prepareAnalyzeWorkspace(dbFlag, dataDirFlag string) (dbPath, dataDir, tmpWorkspace string, err error) {
	if dbFlag == "" && dataDirFlag == "" {
		tmp, err := os.MkdirTemp("", "tracefall-analyze-*")
		if err != nil {
			return "", "", "", fmt.Errorf("creating temporary workspace: %w", err)
		}
		return filepath.Join(tmp, "tracefall.db"), filepath.Join(tmp, "data"), tmp, nil
	}
	if dbFlag == "" {
		tmp, err := os.MkdirTemp("", "tracefall-analyze-db-*")
		if err != nil {
			return "", "", "", fmt.Errorf("creating temporary database workspace: %w", err)
		}
		absData, err := filepath.Abs(dataDirFlag)
		if err != nil {
			_ = os.RemoveAll(tmp)
			return "", "", "", fmt.Errorf("resolving --data-dir: %w", err)
		}
		return filepath.Join(tmp, "tracefall.db"), absData, tmp, nil
	}
	absDB, err := filepath.Abs(dbFlag)
	if err != nil {
		return "", "", "", fmt.Errorf("resolving --db: %w", err)
	}
	if dataDirFlag == "" {
		dataDir = filepath.Join(filepath.Dir(absDB), "data")
	} else {
		dataDir, err = filepath.Abs(dataDirFlag)
		if err != nil {
			return "", "", "", fmt.Errorf("resolving --data-dir: %w", err)
		}
	}
	return absDB, dataDir, "", nil
}

func createAnalyzeCase(svc *api.Service, explicitName, description, firstEvidencePath string, nowUTC time.Time) (model.Case, error) {
	if explicitName != "" {
		return svc.CreateCase(explicitName, description)
	}
	base := defaultAnalyzeCaseBase(firstEvidencePath)
	name := fmt.Sprintf("CLI Analysis %s (%s)", base, nowUTC.Format("2006-01-02T15:04:05Z"))
	c, err := svc.CreateCase(name, description)
	if err == nil || !errors.Is(err, api.ErrDuplicateCase) {
		return c, err
	}
	// Back-to-back runs within the same second against a shared --db get a
	// short unique suffix so automatic case names never collide.
	uniqueName := fmt.Sprintf("CLI Analysis %s (%s-%s)", base, nowUTC.Format("2006-01-02T15:04:05Z"), uuid.NewString()[:8])
	return svc.CreateCase(uniqueName, description)
}

func defaultAnalyzeCaseBase(path string) string {
	base := filepath.Base(path)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "Evidence"
	}
	return base
}

func waitForAnalyzeJob(ctx context.Context, svc *api.Service, caseID, jobID string, logger *slog.Logger) (api.PipelineResult, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	lastStage := ""
	for {
		j, err := svc.GetPipelineJob(caseID, jobID)
		if err != nil {
			return api.PipelineResult{}, fmt.Errorf("polling pipeline job: %w", err)
		}
		if j.Stage != lastStage {
			lastStage = j.Stage
			logger.Info("pipeline stage", "stage", j.Stage, "status", j.Status)
		}
		if model.IsTerminalJobStatus(j.Status) {
			switch j.Status {
			case model.JobSucceeded:
				var res api.PipelineResult
				if j.Result != "" {
					if err := json.Unmarshal([]byte(j.Result), &res); err != nil {
						return api.PipelineResult{}, fmt.Errorf("decoding pipeline result: %w", err)
					}
				}
				return res, nil
			case model.JobCancelled:
				if j.Error != "" {
					return api.PipelineResult{}, fmt.Errorf("analysis cancelled: %s", j.Error)
				}
				return api.PipelineResult{}, errors.New("analysis cancelled")
			default:
				if j.Error != "" {
					return api.PipelineResult{}, fmt.Errorf("analysis failed: %s", j.Error)
				}
				return api.PipelineResult{}, fmt.Errorf("analysis ended with status %q", j.Status)
			}
		}

		select {
		case <-ctx.Done():
			_ = svc.CancelPipelineJob(caseID, jobID)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return api.PipelineResult{}, errors.New("analysis timed out; cancellation requested")
			}
			return api.PipelineResult{}, errors.New("analysis interrupted; cancellation requested")
		case <-ticker.C:
		}
	}
}

func verifyReportBundleStrict(zipPath string) error {
	manifest, digests, err := scanBundleDigests(zipPath)
	if err != nil {
		return err
	}
	if manifest == nil {
		return fmt.Errorf("bundle has no %s", report.ManifestName)
	}
	mismatches, err := report.VerifyDigests(manifest, digests)
	if err != nil {
		return err
	}
	if len(mismatches) > 0 {
		parts := make([]string, 0, len(mismatches))
		for _, m := range mismatches {
			parts = append(parts, fmt.Sprintf("%s (%s)", m.Name, m.Reason))
		}
		return fmt.Errorf("%d manifest mismatch(es): %s", len(mismatches), strings.Join(parts, "; "))
	}
	return nil
}

func extractZipMember(zipPath, member string) ([]byte, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != member {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		closeErr := rc.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return data, nil
	}
	return nil, fmt.Errorf("%s not found in %s", member, zipPath)
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	_, _, err := copyFileAtomic(dst, bytes.NewReader(data), perm)
	return err
}

func copyFileAtomic(dst string, r io.Reader, perm os.FileMode) (string, int64, error) {
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", 0, fmt.Errorf("creating output directory %s: %w", parent, err)
	}
	tmp, err := os.CreateTemp(parent, ".tracefall-out-*.tmp")
	if err != nil {
		return "", 0, fmt.Errorf("creating temporary output file: %w", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), r)
	if copyErr != nil {
		_ = tmp.Close()
		return "", 0, copyErr
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", 0, err
	}
	committed = true
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func printAnalyzeSummary(w io.Writer, s analyzeSummary) {
	fmt.Fprintf(w, "Case:           %s (%s)\n", s.CaseName, s.CaseID)
	fmt.Fprintf(w, "Collections:    %d\n", s.Collections)
	fmt.Fprintf(w, "Files Imported: %d\n", s.FilesImported)
	fmt.Fprintf(w, "Events:         %d\n", s.Events)
	fmt.Fprintf(w, "Findings:       %d\n", s.Findings)
	fmt.Fprintf(w, "Correlations:   %d\n", s.Correlations)
	fmt.Fprintf(w, "Investigations: %d\n", s.Investigations)
	fmt.Fprintf(w, "AI Status:      narrative=%s review=%s\n", s.AIStatus, s.AIReviewStatus)
	if s.ReportZip != "" {
		fmt.Fprintf(w, "Report ZIP:     %s\n", s.ReportZip)
	}
	if s.ReportSHA256 != "" {
		fmt.Fprintf(w, "Report SHA-256: %s\n", s.ReportSHA256)
	}
	if s.ReportHTML != "" {
		fmt.Fprintf(w, "Report HTML:    %s\n", s.ReportHTML)
	}
	if s.ReportPDF != "" {
		fmt.Fprintf(w, "Report PDF:     %s\n", s.ReportPDF)
	}
	fmt.Fprintf(w, "Verified:       %t\n", s.Verified)
	fmt.Fprintf(w, "Elapsed:        %dms\n", s.ElapsedMS)
}
