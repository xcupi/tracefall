package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"tracefall/internal/api"
	"tracefall/internal/egress"
	"tracefall/internal/report"
	"tracefall/internal/store"
)

const synthCaseDir = "../../testdata/synthetic_case"

// buildSyntheticZip packages one or more subdirectories from testdata/synthetic_case
// into a ZIP file at dst so multi-evidence CLI tests exercise real KAPE ZIP ingestion
// and cross-collection correlation.
func buildSyntheticZip(t *testing.T, dst string, subdirs ...string) string {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatalf("creating %s: %v", dst, err)
	}
	zw := zip.NewWriter(f)
	for _, sub := range subdirs {
		root := filepath.Join(synthCaseDir, sub)
		err := filepath.Walk(root, func(p string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if info.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(synthCaseDir, p)
			if err != nil {
				return err
			}
			w, err := zw.Create(filepath.ToSlash(rel))
			if err != nil {
				return err
			}
			src, err := os.Open(p)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(w, src)
			closeErr := src.Close()
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		})
		if err != nil {
			zw.Close()
			f.Close()
			t.Fatalf("packaging %s into %s: %v", sub, dst, err)
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		t.Fatalf("closing zip writer %s: %v", dst, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing zip file %s: %v", dst, err)
	}
	return dst
}

func envLookup(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hashing %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestAnalyze_MultiEvidenceZIPsEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	zipA := buildSyntheticZip(t, filepath.Join(tmp, "evidence-a.zip"), "EvtxECmd", "Tasks")
	zipB := buildSyntheticZip(t, filepath.Join(tmp, "evidence-b.zip"), "PECmd", "RECmd")

	shaABefore := fileSHA256(t, zipA)
	shaBBefore := fileSHA256(t, zipB)

	outZip := filepath.Join(tmp, "reports", "case-report.zip")
	outHTML := filepath.Join(tmp, "reports", "case-report.html")

	var stdout, stderr bytes.Buffer
	code := runAnalyze(
		context.Background(),
		[]string{
			"--evidence", zipA,
			"--evidence", zipB,
			"--case", "Multi-Evidence CLI Case",
			"--description", "Headless batch test",
			"--out", outZip,
			"--html", outHTML,
			"--json",
		},
		&stdout,
		&stderr,
		envLookup(map[string]string{"TRACEFALL_PARSER_ISOLATION": "off"}),
		analyzeOptions{enableIsolation: false},
	)
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}

	// stdout must be pure JSON; logs go to stderr.
	var summary analyzeSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if summary.CaseID == "" {
		t.Errorf("case_id is empty")
	}
	if summary.CaseName != "Multi-Evidence CLI Case" {
		t.Errorf("case_name = %q, want %q", summary.CaseName, "Multi-Evidence CLI Case")
	}
	if summary.Collections != 2 {
		t.Errorf("collections = %d, want 2", summary.Collections)
	}
	if summary.FilesImported < 4 {
		t.Errorf("files_imported = %d, want >= 4", summary.FilesImported)
	}
	if summary.Events <= 0 {
		t.Errorf("events = %d, want > 0", summary.Events)
	}
	if summary.Findings < 1 {
		t.Errorf("findings = %d, want >= 1", summary.Findings)
	}
	if summary.Correlations < 1 {
		t.Errorf("correlations = %d, want >= 1", summary.Correlations)
	}
	if summary.Investigations < 1 {
		t.Errorf("investigations = %d, want >= 1", summary.Investigations)
	}
	if summary.AIStatus != api.PipelineAISkippedDisabled {
		t.Errorf("ai_status = %q, want %q", summary.AIStatus, api.PipelineAISkippedDisabled)
	}
	if summary.AIReviewStatus != api.PipelineAISkippedDisabled {
		t.Errorf("ai_review_status = %q, want %q", summary.AIReviewStatus, api.PipelineAISkippedDisabled)
	}
	if summary.ReportZip != outZip {
		t.Errorf("report_zip = %q, want %q", summary.ReportZip, outZip)
	}
	if summary.ReportHTML != outHTML {
		t.Errorf("report_html = %q, want %q", summary.ReportHTML, outHTML)
	}
	if !summary.Verified {
		t.Errorf("verified = false, want true")
	}
	if gotSHA := fileSHA256(t, outZip); gotSHA != summary.ReportSHA256 {
		t.Errorf("report_sha256 = %q, actual ZIP SHA-256 = %q", summary.ReportSHA256, gotSHA)
	}

	// Independent offline verifier must pass on the generated ZIP bundle.
	var verifyOut bytes.Buffer
	if vcode := verifyReportCmd([]string{outZip}, &verifyOut); vcode != 0 {
		t.Fatalf("verify-report exited %d, want 0:\n%s", vcode, verifyOut.String())
	}
	if !strings.Contains(verifyOut.String(), "OK") {
		t.Errorf("verify-report output missing OK: %s", verifyOut.String())
	}

	// Standalone HTML must match the report.html inside the verified ZIP.
	standaloneHTML, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatalf("reading standalone HTML: %v", err)
	}
	bundledHTML, err := extractZipMember(outZip, "report.html")
	if err != nil {
		t.Fatalf("reading report.html from ZIP: %v", err)
	}
	if !bytes.Equal(standaloneHTML, bundledHTML) {
		t.Errorf("standalone report.html differs from report.html inside ZIP bundle")
	}
	if !strings.Contains(string(standaloneHTML), "Multi-Evidence CLI Case") {
		t.Errorf("report.html does not contain the case name")
	}

	// Original evidence ZIPs must remain untouched.
	if got := fileSHA256(t, zipA); got != shaABefore {
		t.Errorf("evidence-a.zip was modified")
	}
	if got := fileSHA256(t, zipB); got != shaBBefore {
		t.Errorf("evidence-b.zip was modified")
	}
}

func TestAnalyze_MissingEvidenceAndUsageErrors(t *testing.T) {
	t.Run("missing --evidence", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runAnalyze(context.Background(), nil, &stdout, &stderr, nil, analyzeOptions{})
		if code != 2 {
			t.Fatalf("exit %d, want 2; stderr: %s", code, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("expected empty stdout on usage error, got: %s", stdout.String())
		}
		if !strings.Contains(stderr.String(), "--evidence") || !strings.Contains(stderr.String(), "Usage:") {
			t.Errorf("stderr missing clear usage message:\n%s", stderr.String())
		}
	})

	t.Run("help flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runAnalyze(context.Background(), []string{"--help"}, &stdout, &stderr, nil, analyzeOptions{})
		if code != 0 {
			t.Fatalf("exit %d, want 0; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage:") || !strings.Contains(stdout.String(), "--evidence") {
			t.Errorf("help output incomplete:\n%s", stdout.String())
		}
	})

	t.Run("unexpected positional arg", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runAnalyze(context.Background(), []string{"--evidence", synthCaseDir, "extra"}, &stdout, &stderr, nil, analyzeOptions{})
		if code != 2 {
			t.Fatalf("exit %d, want 2; stderr: %s", code, stderr.String())
		}
	})

	t.Run("non-positive timeout", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runAnalyze(context.Background(), []string{"--evidence", synthCaseDir, "--timeout", "0s"}, &stdout, &stderr, nil, analyzeOptions{})
		if code != 2 {
			t.Fatalf("exit %d, want 2; stderr: %s", code, stderr.String())
		}
	})

	t.Run("duplicate evidence path", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runAnalyze(context.Background(), []string{"--evidence", synthCaseDir, "--evidence", synthCaseDir}, &stdout, &stderr, nil, analyzeOptions{})
		if code != 2 {
			t.Fatalf("exit %d, want 2; stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "duplicate") {
			t.Errorf("expected duplicate error message, got:\n%s", stderr.String())
		}
	})
}

func TestAnalyze_NonExistentEvidenceReturnsNonZero(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.zip")
	var stdout, stderr bytes.Buffer
	code := runAnalyze(context.Background(), []string{"--evidence", missing}, &stdout, &stderr, nil, analyzeOptions{})
	if code == 0 {
		t.Fatalf("expected non-zero exit for nonexistent evidence, got 0")
	}
	if stdout.Len() != 0 {
		t.Errorf("expected empty stdout, got: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "does not exist") {
		t.Errorf("stderr should explain missing evidence path:\n%s", stderr.String())
	}
}

func TestAnalyze_AllowAIFalseSendsZeroRequests(t *testing.T) {
	var hits atomic.Int64
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"stub-model","choices":[{"message":{"content":"NO_ADDITIONAL_INSIGHT"}}]}`))
	}))
	defer stub.Close()

	tmp := t.TempDir()
	zipA := buildSyntheticZip(t, filepath.Join(tmp, "a.zip"), "EvtxECmd", "Tasks")
	outZip := filepath.Join(tmp, "report.zip")

	env := envLookup(map[string]string{
		"TRACEFALL_LLM_PROVIDER":     "openai-compatible",
		"TRACEFALL_LLM_BASE_URL":     stub.URL,
		"TRACEFALL_LLM_API_KEY":      "test-stub-key",
		"TRACEFALL_LLM_MODEL":        "stub-model",
		"TRACEFALL_PARSER_ISOLATION": "off",
	})

	var stdout, stderr bytes.Buffer
	code := runAnalyze(
		context.Background(),
		[]string{
			"--evidence", zipA,
			"--out", outZip,
			"--allow-ai=false",
			"--json",
		},
		&stdout,
		&stderr,
		env,
		analyzeOptions{enableIsolation: false},
	)
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr.String())
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("--allow-ai=false sent %d LLM request(s), want 0", got)
	}
	var summary analyzeSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if summary.AIStatus != api.PipelineAISkippedDisabled || summary.AIReviewStatus != api.PipelineAISkippedDisabled {
		t.Errorf("ai_status=%q ai_review_status=%q, want both %q", summary.AIStatus, summary.AIReviewStatus, api.PipelineAISkippedDisabled)
	}
}

func TestAnalyze_AllowAITrueEnablesPseudonymizedEgress(t *testing.T) {
	var hits atomic.Int64
	var lastEffort atomic.Value
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var req map[string]any
		if json.NewDecoder(r.Body).Decode(&req) == nil {
			if v, ok := req["reasoning_effort"].(string); ok {
				lastEffort.Store(v)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"stub-model","choices":[{"message":{"content":"NO_ADDITIONAL_INSIGHT"}}]}`))
	}))
	defer stub.Close()

	tmp := t.TempDir()
	zipA := buildSyntheticZip(t, filepath.Join(tmp, "a.zip"), "EvtxECmd", "Tasks")
	dbPath := filepath.Join(tmp, "ai.db")
	outZip := filepath.Join(tmp, "report.zip")

	env := envLookup(map[string]string{
		"TRACEFALL_LLM_PROVIDER":         "openai-compatible",
		"TRACEFALL_LLM_BASE_URL":         stub.URL,
		"TRACEFALL_LLM_API_KEY":          "test-stub-key",
		"TRACEFALL_LLM_MODEL":            "stub-model",
		"TRACEFALL_LLM_REASONING_EFFORT": "high",
		"TRACEFALL_PARSER_ISOLATION":     "off",
	})

	var stdout, stderr bytes.Buffer
	code := runAnalyze(
		context.Background(),
		[]string{
			"--evidence", zipA,
			"--db", dbPath,
			"--out", outZip,
			"--allow-ai",
			"--json",
		},
		&stdout,
		&stderr,
		env,
		analyzeOptions{enableIsolation: false},
	)
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr.String())
	}
	if got := hits.Load(); got < 1 {
		t.Fatalf("--allow-ai=true sent %d LLM request(s), want >= 1", got)
	}
	if got, _ := lastEffort.Load().(string); got != "high" {
		t.Fatalf("TRACEFALL_LLM_REASONING_EFFORT sent %q, want high", got)
	}
	var summary analyzeSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if summary.AIStatus == api.PipelineAISkippedDisabled || summary.AIStatus == api.PipelineAISkippedEgress {
		t.Errorf("unexpected ai_status=%q when --allow-ai=true with configured stub", summary.AIStatus)
	}

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopening db: %v", err)
	}
	defer db.Close()
	val, ok, err := db.GetSetting("egress:" + summary.CaseID)
	if err != nil || !ok || val != string(egress.Pseudonymized) {
		t.Errorf("stored egress = (%q, ok=%t, err=%v), want %q", val, ok, err, egress.Pseudonymized)
	}
}

func TestAnalyze_StrictIsolationOnSharedDB(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "shared.db")
	dataDir := filepath.Join(tmp, "shared-data")
	zipA := buildSyntheticZip(t, filepath.Join(tmp, "case-a.zip"), "EvtxECmd", "Tasks")
	zipB := buildSyntheticZip(t, filepath.Join(tmp, "case-b.zip"), "PECmd", "RECmd")

	runOnce := func(evPath, outPath string) analyzeSummary {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := runAnalyze(
			context.Background(),
			[]string{
				"--evidence", evPath,
				"--db", dbPath,
				"--data-dir", dataDir,
				"--out", outPath,
				"--json",
			},
			&stdout,
			&stderr,
			envLookup(map[string]string{"TRACEFALL_PARSER_ISOLATION": "off"}),
			analyzeOptions{enableIsolation: false},
		)
		if code != 0 {
			t.Fatalf("runAnalyze(%s) exited %d\nstderr:\n%s", evPath, code, stderr.String())
		}
		var s analyzeSummary
		if err := json.Unmarshal(stdout.Bytes(), &s); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
		}
		return s
	}

	res1 := runOnce(zipA, filepath.Join(tmp, "r1.zip"))
	res2 := runOnce(zipB, filepath.Join(tmp, "r2.zip"))

	if res1.CaseID == res2.CaseID {
		t.Fatalf("two runs on shared --db reused case_id %q", res1.CaseID)
	}
	if res1.CaseName == res2.CaseName {
		t.Fatalf("two runs on shared --db collided on case_name %q", res1.CaseName)
	}
	if res1.Collections != 1 || res2.Collections != 1 {
		t.Fatalf("collections = (%d, %d), want (1, 1)", res1.Collections, res2.Collections)
	}

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("opening shared db: %v", err)
	}
	defer db.Close()

	cases, err := db.ListCases()
	if err != nil {
		t.Fatalf("ListCases: %v", err)
	}
	if len(cases) != 2 {
		t.Fatalf("ListCases returned %d cases, want 2", len(cases))
	}

	// Verify zero cross-case event, finding, or correlation leakage.
	for _, cid := range []string{res1.CaseID, res2.CaseID} {
		evs, err := db.ListEvents(cid)
		if err != nil {
			t.Fatalf("ListEvents(%s): %v", cid, err)
		}
		evSet := make(map[string]bool, len(evs))
		for _, e := range evs {
			if e.CaseID != cid {
				t.Errorf("event %s has case_id %q, want %q", e.ID, e.CaseID, cid)
			}
			evSet[e.ID] = true
		}

		findings, err := db.ListFindings(cid)
		if err != nil {
			t.Fatalf("ListFindings(%s): %v", cid, err)
		}
		for _, f := range findings {
			if f.CaseID != cid {
				t.Errorf("finding %s has case_id %q, want %q", f.ID, f.CaseID, cid)
			}
			for _, eid := range f.SupportingEvents {
				if !evSet[eid] {
					t.Errorf("finding %s in case %s cites event %s outside case", f.ID, cid, eid)
				}
			}
		}

		corrs, err := db.ListCorrelations(cid)
		if err != nil {
			t.Fatalf("ListCorrelations(%s): %v", cid, err)
		}
		for _, cr := range corrs {
			if cr.CaseID != cid {
				t.Errorf("correlation %s has case_id %q, want %q", cr.ID, cr.CaseID, cid)
			}
			for _, eid := range cr.EventIDs {
				if !evSet[eid] {
					t.Errorf("correlation %s in case %s cites event %s outside case (cross-case leakage)", cr.ID, cid, eid)
				}
			}
		}
	}
}

func TestAnalyze_PDFWithoutChromiumFailsClearly(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv(report.EnvChrome, filepath.Join(tmp, "missing-chromium"))

	zipA := buildSyntheticZip(t, filepath.Join(tmp, "a.zip"), "EvtxECmd")
	pdfPath := filepath.Join(tmp, "out.pdf")

	var stdout, stderr bytes.Buffer
	code := runAnalyze(
		context.Background(),
		[]string{"--evidence", zipA, "--pdf", pdfPath},
		&stdout,
		&stderr,
		envLookup(map[string]string{"TRACEFALL_PARSER_ISOLATION": "off"}),
		analyzeOptions{enableIsolation: false},
	)
	if code == 0 {
		t.Fatalf("expected non-zero exit when headless Chromium is unavailable")
	}
	if !strings.Contains(stderr.String(), report.EnvChrome) {
		t.Errorf("expected stderr to mention %s, got:\n%s", report.EnvChrome, stderr.String())
	}
	if _, err := os.Stat(pdfPath); !os.IsNotExist(err) {
		t.Errorf("partial PDF file should not exist at %s", pdfPath)
	}
}

func TestAnalyze_HTMLOnlyAndNoVerify(t *testing.T) {
	tmp := t.TempDir()
	zipA := buildSyntheticZip(t, filepath.Join(tmp, "a.zip"), "EvtxECmd")
	htmlPath := filepath.Join(tmp, "only.html")

	var stdout, stderr bytes.Buffer
	code := runAnalyze(
		context.Background(),
		[]string{"--evidence", zipA, "--html", htmlPath, "--no-verify", "--json"},
		&stdout,
		&stderr,
		envLookup(map[string]string{"TRACEFALL_PARSER_ISOLATION": "off"}),
		analyzeOptions{enableIsolation: false},
	)
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstderr:\n%s", code, stderr.String())
	}
	var summary analyzeSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if summary.ReportZip != "" {
		t.Errorf("report_zip = %q, want empty when only --html was specified", summary.ReportZip)
	}
	if summary.ReportHTML != htmlPath {
		t.Errorf("report_html = %q, want %q", summary.ReportHTML, htmlPath)
	}
	if summary.Verified {
		t.Errorf("verified = true, want false when --no-verify is set")
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Errorf("expected HTML output at %s: %v", htmlPath, err)
	}
}
