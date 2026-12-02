// Tracefall is an automated forensic triage and investigation platform.
// This binary runs the full API and web dashboard, backed by a local
// SQLite database, with evidence uploaded through the browser or ingested
// from a local KAPE-output directory.
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	// tzdata is embedded so timezone conversion works identically on
	// every host, including a container or a Windows machine with no
	// system timezone database. Without it, time.LoadLocation would fail
	// on such hosts and every analyst-facing timestamp would silently
	// fall back to UTC -- the exact class of quiet wrongness the display
	// timezone feature exists to prevent. Stdlib; no new dependency.
	_ "time/tzdata"

	"tracefall/internal/api"
	"tracefall/internal/casefiles"
	"tracefall/internal/config"
	"tracefall/internal/detect"
	"tracefall/internal/memory"
	"tracefall/internal/memscan"
	"tracefall/internal/parsestaging"
	"tracefall/internal/store"
	"tracefall/internal/web"
)

// newServerService builds the Service the server runs.
//
// It is a function rather than three lines in main() so the wiring can be
// tested: what the server actually does to a Service is the thing that
// matters, and a test that assembles its own Service proves nothing about
// production. Callers add the staging directory, capacity limits and the
// rest on top.
//
// The native memory scanner is registered by DEFAULT. A memory image that
// Volatility cannot identify is still evidence, and the native scanner is the
// only analysis that can run on it (see internal/api/memoryimage.go); leaving
// it unregistered made analysis_mode=native_only name a pass nothing could
// run. TRACEFALL_MEMORY_NATIVE=0 is the operator's off switch, so a
// Volatility-only deployment keeps that behaviour.
func newServerService(db *store.Store, files *casefiles.Store, getenv func(string) string) *api.Service {
	svc := api.NewService(db, files)
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if strings.TrimSpace(getenv("TRACEFALL_MEMORY_NATIVE")) != "0" {
		svc.SetNativeScanner(memscan.New(memscan.Options{}))
	}
	return svc
}

// segmentedImportPolicyFromEnv reads TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES,
// the switch for admitting a very large streaming source in bounded segments.
//
// Unset means "set=false": the Service keeps the policy it was constructed
// with (DefaultSegmentedMinBytes, MSSQL only), so an existing deployment
// behaves exactly as before. An explicit 0 disables the segmented path
// outright; a positive value is the byte threshold. There is no default here
// on purpose -- a default would be a second copy of the policy, free to drift
// from DefaultSegmentedMinBytes.
func segmentedImportPolicyFromEnv(getenv func(string) string) (minBytes int64, events int, set bool, err error) {
	raw := strings.TrimSpace(getenv("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES"))
	if raw == "" {
		return 0, 0, false, nil
	}
	n, perr := strconv.ParseInt(raw, 10, 64)
	if perr != nil {
		return 0, 0, false, fmt.Errorf("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES=%q: want a byte count (0 disables the segmented import): %v", raw, perr)
	}
	if n < 0 {
		return 0, 0, false, fmt.Errorf("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES=%q: a byte count cannot be negative", raw)
	}
	return n, api.DefaultSegmentEvents, true, nil
}

// applySegmentedImportEnv connects the environment to the segmented import
// path. Without this call SetSegmentedImport is dead code in production: the
// path exists, is tested, and nothing ever selects it.
func applySegmentedImportEnv(svc *api.Service, getenv func(string) string) error {
	minBytes, events, set, err := segmentedImportPolicyFromEnv(getenv)
	if err != nil {
		return err
	}
	if !set {
		return nil
	}
	svc.SetSegmentedImport(minBytes, events)
	return nil
}

// volatilityWorkersFromEnv reads TRACEFALL_VOLATILITY_WORKERS (optional
// integer 1..4). Unset returns 0 so memory.NewRunner applies its default (2).
func volatilityWorkersFromEnv(getenv func(string) string) (int, error) {
	if getenv == nil {
		return 0, nil
	}
	raw := strings.TrimSpace(getenv("TRACEFALL_VOLATILITY_WORKERS"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 4 {
		return 0, fmt.Errorf("TRACEFALL_VOLATILITY_WORKERS=%q: want an integer between 1 and 4", raw)
	}
	return n, nil
}

// configureVolatilityFromEnv registers Volatility 3 on svc when
// TRACEFALL_VOLATILITY is set. Shared by server mode and `tracefall analyze`
// so both honour the exact same memory-analysis environment variables.
func configureVolatilityFromEnv(svc *api.Service, getenv func(string) string, logger *slog.Logger) error {
	if getenv == nil {
		return nil
	}
	vol := getenv("TRACEFALL_VOLATILITY")
	if vol == "" {
		return nil
	}
	mcfg := memory.Config{
		Vol:              vol,
		SymbolDirs:       splitList(getenv("TRACEFALL_VOLATILITY_SYMBOLS")),
		CacheDir:         getenv("TRACEFALL_VOLATILITY_CACHE"),
		AllowUnsandboxed: getenv("TRACEFALL_VOLATILITY_ALLOW_UNSANDBOXED") == "1",
	}
	if v := getenv("TRACEFALL_VOLATILITY_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("TRACEFALL_VOLATILITY_TIMEOUT: %w", err)
		}
		mcfg.Timeout = d
	}
	workers, err := volatilityWorkersFromEnv(getenv)
	if err != nil {
		return err
	}
	mcfg.Workers = workers
	runner, err := memory.NewRunner(mcfg)
	if err != nil {
		return fmt.Errorf("memory analysis: %w", err)
	}
	svc.SetMemoryRunner(runner)
	if logger != nil {
		logger.Info("memory analysis enabled", "isolation", string(runner.Isolation()), "workers", runner.Workers())
	}
	return nil
}

// applyCustomRules loads and validates custom declarative detection rules from
// rulesDir (when configured) and attaches them to svc. Any invalid rule file
// returns an error so startup fails fast instead of silently dropping rules.
func applyCustomRules(svc *api.Service, rulesDir string) (int, error) {
	rulesDir = strings.TrimSpace(rulesDir)
	if rulesDir == "" {
		return 0, nil
	}
	rules, err := detect.LoadCustomRulesDir(rulesDir)
	if err != nil {
		return 0, err
	}
	svc.SetCustomRules(rules)
	return len(rules), nil
}

func main() {
	// Offline subcommand: checking a report bundle needs no database,
	// no server and no configuration, so it runs before any of them.
	if len(os.Args) > 1 && os.Args[1] == "parse-worker" {
		os.Exit(parseWorkerCmd())
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-report" {
		os.Exit(verifyReportCmd(os.Args[2:], os.Stdout))
	}
	// Headless batch CLI mode: full ingest -> correlate -> detect -> optional AI
	// -> report generation end-to-end without starting an HTTP server.
	if len(os.Args) > 1 && os.Args[1] == "analyze" {
		os.Exit(analyzeCmd(os.Args[2:], os.Stdout, os.Stderr, os.Getenv))
	}
	// Offline subcommand: reading a kernel PDB identity out of an image (or
	// running Volatility's own PDB converter) needs no database, no server and
	// no configuration, so it runs before any of them too.
	if len(os.Args) > 1 && os.Args[1] == "memory-symbols" {
		os.Exit(memorySymbolsCmd(os.Args[2:]))
	}
	// Client for the durable memory-image watch (POST /api/cases/{id}/memory-watch).
	// It talks to a running server over HTTP, so it needs none of the local
	// database or configuration either.
	if len(os.Args) > 1 && os.Args[1] == "memory-watch" {
		os.Exit(memoryWatchCmd(os.Args[2:], os.Stdout))
	}

	cfg, err := config.Load(os.Args[1:], os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tracefall:", err)
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	// Evidence, reports and the case database are sensitive. The data
	// directory is owner-only, which also covers every file under it whatever
	// its own mode; the database files are owner-only too.
	db, err := prepareConfiguredStore(cfg)
	if err != nil {
		logger.Error("failed to prepare database storage", "error", err, "path", cfg.DBPath)
		os.Exit(1)
	}
	defer db.Close()
	capacity := serverCapacityFromEnv()
	enableParserIsolation(logger, capacity)

	stagingDir := filepath.Join(cfg.DataDir, ".parser-staging")
	staging, err := parsestaging.Open(stagingDir)
	if err != nil {
		logger.Error("failed to recover parser staging", "error", err)
		os.Exit(1)
	}
	defer staging.Close()
	files := casefiles.NewStore(cfg.DataDir)
	svc := newServerService(db, files, os.Getenv)
	if n, err := applyCustomRules(svc, cfg.RulesDir); err != nil {
		fmt.Fprintf(os.Stderr, "tracefall: failed to load custom rules: %v\n", err)
		os.Exit(2)
	} else if cfg.RulesDir != "" {
		logger.Info("custom detection rules loaded", "rules_dir", cfg.RulesDir, "count", n)
	}
	if name := svc.NativeScannerName(); name != "" {
		logger.Info("native memory scanner registered", "scanner", name)
	} else {
		logger.Info("native memory scanner disabled (TRACEFALL_MEMORY_NATIVE=0)")
	}
	// Segmented import is opt-in through the environment; unset leaves the
	// built-in policy alone (see segmentedImportPolicyFromEnv).
	if err := applySegmentedImportEnv(svc, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "tracefall:", err)
		os.Exit(2)
	}
	if v := strings.TrimSpace(os.Getenv("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES")); v != "" {
		logger.Info("segmented import threshold set from the environment", "TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES", v)
	}
	svc.SetParserStagingDir(stagingDir)
	capacity.apply(svc, logger)

	// Resume durable memory-image watches before serving. A watch whose
	// image was still being written when the host rebooted must continue
	// waiting/verifying/analysing without the analyst re-issuing it; the
	// state is in the database, the work is in background goroutines.
	if resumed, err := svc.ResumeMemoryWatches(context.Background()); err != nil {
		logger.Error("resuming memory-image watches", "error", err)
	} else if resumed > 0 {
		logger.Info("resumed unfinished memory-image watches", "watches", resumed)
	}

	// A segmented import left importing by a stopped process holds hidden,
	// unfinished rows. They are removed in the background: removing millions of
	// them takes many minutes and must not keep the server from listening. Until
	// then those sources stay hidden and their cases refuse imports and deletes.
	orphans, _, err := svc.StartSegmentedRecovery(context.Background(), func(recovered []store.RecoveredImport, rerr error) {
		for _, rc := range recovered {
			logger.Warn("removed an interrupted segmented import; the source can be imported again", "source_file_id", rc.SourceFileID, "segments_removed", rc.Segments)
		}
		if rerr != nil {
			logger.Error("recovering interrupted segmented imports", "error", rerr)
		}
	})
	if err != nil {
		logger.Error("could not start recovery of interrupted segmented imports", "error", err)
	} else if orphans > 0 {
		logger.Warn("cleaning up interrupted segmented imports in the background; their cases refuse imports until done", "sources", orphans)
	}

	// Server-path ingest reads folders that already sit on this machine. The
	// policy decides which ones; see internal/api/evidence_policy.go.
	roots := splitList(os.Getenv("TRACEFALL_EVIDENCE_ROOTS"))
	allowUnrooted := !cfg.AuthEnabled && cfg.IsLoopbackHost()
	if err := svc.SetEvidencePathPolicy(roots, allowUnrooted); err != nil {
		logger.Error("invalid TRACEFALL_EVIDENCE_ROOTS", "error", err)
		os.Exit(1)
	}
	switch {
	case len(roots) > 0:
		logger.Info("server-path ingest is limited to the evidence roots", "roots", roots)
	case allowUnrooted:
		logger.Warn("server-path ingest accepts ANY path on this host (local no-auth, loopback). Set TRACEFALL_EVIDENCE_ROOTS to restrict it")
	default:
		logger.Info("server-path ingest is disabled (authentication on, or a non-loopback host); set TRACEFALL_EVIDENCE_ROOTS to allow listed folders")
	}

	// Bootstrap the first administrator when authentication is on and no
	// account exists yet. Without this an authenticated deployment would
	// have no way in at all.
	//
	// The generated password is printed ONCE, to stdout, and never
	// stored in plaintext or written to the log. It is generated rather
	// than defaulted because a well-known default password on a forensic
	// tool is worse than no authentication -- it looks secure.
	if cfg.AuthEnabled {
		if err := bootstrapAdmin(svc, os.Getenv("TRACEFALL_ADMIN_PASSWORD"), os.Stdout); err != nil {
			logger.Error("failed to create the initial administrator", "error", err)
			os.Exit(1)
		}
	}

	// Memory analysis is optional: it needs Volatility 3, which Tracefall
	// does not ship. Without it, memory images are refused with a message
	// that says how to enable it; everything else works as before.
	if err := configureVolatilityFromEnv(svc, os.Getenv, logger); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	// Integration credentials are server-owned, not case records. The UI can
	// save a key in an owner-only file outside every case directory. An
	// environment key takes precedence and is never persisted by Tracefall.
	if err := svc.ConfigureVirusTotalStorage(filepath.Join(cfg.DataDir, ".integrations", "virustotal.key"), os.Getenv("TRACEFALL_VT_API_KEY")); err != nil {
		logger.Warn("VirusTotal credential storage could not be loaded; analysis remains available", "error", err)
	}

	// An optional OpenAI-compatible language model (API key only; no OAuth or
	// CLI login) drafts report narratives and supplementary forensic analysis
	// when it adds insight beyond deterministic findings. Every case request is
	// pseudonymized before leaving the server and gated per case: an external
	// endpoint requires egress level "pseudonymized" and explicit analyst
	// acknowledgement. Environment variables take precedence over saved UI
	// settings and make the UI read-only.
	//
	//	TRACEFALL_LLM_PROVIDER          "" | "openai-compatible" | "none"
	//	TRACEFALL_LLM_BASE_URL          OpenAI-compatible endpoint (default https://api.openai.com/v1)
	//	TRACEFALL_LLM_API_KEY           API key (never stored, logged, or echoed)
	//	TRACEFALL_LLM_MODEL             Model identifier
	//	TRACEFALL_LLM_REASONING_EFFORT  "" | "auto" | "none" | "low" | "medium" | "high" | "max"
	if err := svc.ConfigureLLMStorage(
		cfg.DataDir,
		os.Getenv("TRACEFALL_LLM_PROVIDER"),
		os.Getenv("TRACEFALL_LLM_BASE_URL"),
		os.Getenv("TRACEFALL_LLM_API_KEY"),
		os.Getenv("TRACEFALL_LLM_MODEL"),
		os.Getenv("TRACEFALL_LLM_REASONING_EFFORT"),
	); err != nil {
		logger.Warn("LLM integration could not be loaded; deterministic analysis remains available", "error", err)
	}

	// Server-side pipeline: work a previous process left running is put
	// back in the queue (or failed if it keeps killing the server), then
	// the single worker starts. Nothing here is graceful-shutdown
	// dependent: a job cut off mid-stage resumes from its checkpoint on
	// the next start.
	if requeued, failed, err := svc.RecoverPipeline(); err != nil {
		logger.Error("failed to recover pipeline jobs", "error", err)
	} else if requeued+failed > 0 {
		logger.Warn("recovered interrupted pipeline jobs", "requeued", requeued, "failed", failed)
	}
	stopPipeline := svc.StartPipeline(context.Background())
	defer stopPipeline()

	authCfg := api.AuthConfig{
		Enabled:        cfg.AuthEnabled,
		SessionTTL:     cfg.SessionTTL(),
		SecureCookies:  cfg.SecureCookies,
		TrustedProxies: cfg.TrustedProxies,
		BehindProxy:    cfg.InsecureHTTP,
	}
	if cfg.InsecureHTTP && len(cfg.TrustedProxies) == 0 {
		logger.Warn("behind a proxy with no --trusted-proxies: failed logins cannot be counted per client address, " +
			"so only the per-username limit applies")
	}

	mux := http.NewServeMux()
	apiMux := api.NewRouterWithAuth(svc, logger, cfg.MaxUploadBytes(), !cfg.IsLoopbackHost(), authCfg)
	mux.Handle("/api/", apiMux)
	// The dashboard shell and its assets get the baseline security
	// headers plus a Content-Security-Policy; the API mux applies its own
	// inside withSecurity.
	mux.Handle("/static/", api.SecurityHeaders(web.StaticHandler(), cfg.SecureCookies))
	mux.Handle("/", api.SecurityHeaders(web.Index(), cfg.SecureCookies))

	logger.Info("tracefall starting", "addr", cfg.Addr(), "db", cfg.DBPath, "data_dir", cfg.DataDir, "max_upload_mb", cfg.MaxUploadMB)
	printStartupBanner(os.Stdout, cfg)

	// config.Validate has already REFUSED an unauthenticated non-loopback
	// bind, so reaching here on a LAN address means authentication is on.
	// The remaining risk is transport, not access control.
	switch {
	case cfg.TLSEnabled():
		logger.Info("serving HTTPS", "min_tls", "1.2")
	case !cfg.IsLoopbackHost():
		logger.Warn("serving plain HTTP on a non-loopback host (--insecure-http): " +
			"TLS must be terminated by a reverse proxy in front of Tracefall.")
	}

	// Timeouts on the connection phases a client controls before the handler
	// runs. No overall read or write timeout: an evidence upload or a report
	// download legitimately takes minutes. A client that stalls mid-header, or
	// holds an idle connection open, is dropped.
	srv := &http.Server{
		Addr:              cfg.Addr(),
		Handler:           requestLogger(logger, mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	var serveErr error
	if cfg.TLSEnabled() {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		serveErr = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		serveErr = srv.ListenAndServe()
	}
	if err := serveErr; err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// browserURL renders a URL host a browser can actually open. "0.0.0.0"
// (bind-to-all-interfaces) isn't itself a valid address to browse to, so
// the startup banner shows "localhost" for that case -- the server is
// still bound to every interface, this only affects what's printed.
func browserURL(host, port string) string {
	if host == "0.0.0.0" || host == "" {
		host = "localhost"
	}
	return net.JoinHostPort(host, port)
}

// printStartupBanner prints a short, human-readable summary of where
// Tracefall is listening and where its data lives -- deliberately plain
// text (not the structured slog line above it, which is for log
// aggregation) so it's easy to read at a glance when starting the server
// interactively. Takes an io.Writer (main passes os.Stdout) so this is
// testable without redirecting real stdout.
func printStartupBanner(w io.Writer, cfg config.Config) {
	fmt.Fprintln(w, "Tracefall")
	fmt.Fprintf(w, "Listening: %s\n", cfg.Addr())
	if cfg.IsLoopbackHost() {
		fmt.Fprintf(w, "URL: http://%s\n", browserURL(cfg.Host, cfg.Port))
	} else {
		// Actually detecting this machine's LAN IP would need to guess
		// which network interface is the right one, which isn't reliable
		// across platforms/configurations -- printing the bind address
		// and telling the user which piece to substitute is simpler and
		// never wrong.
		fmt.Fprintf(w, "LAN access: http://<host-ip>:%s\n", cfg.Port)
		fmt.Fprintln(w, "  (replace <host-ip> with this machine's LAN IP address -- Tracefall is listening on all interfaces)")
	}
	fmt.Fprintf(w, "Data: %s\n", cfg.DataDir)
	fmt.Fprintf(w, "Database: %s\n", cfg.DBPath)
}

func requestLogger(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Debug("request", "method", r.Method, "path", r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

func splitList(v string) []string {
	var out []string
	for _, p := range filepath.SplitList(v) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
