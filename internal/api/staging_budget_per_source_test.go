package api

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssql"
)

// The staging ceiling is configured through the environment. These tests spell
// the variable out rather than importing a constant, so the RED run exercises
// the behaviour the operator sees.
const stagingLimitEnvName = "TRACEFALL_STAGING_LIMIT_BYTES"

// writeGeneratedErrorLog writes a syntactically valid SQL Server ERRORLOG of
// the requested size. Every line is one event, so the staged JSON is a little
// larger than the text itself (roughly one event envelope per line). tag makes
// the content unique, because two byte-identical files are catalogued as
// duplicates and only one of them is importable.
func writeGeneratedErrorLog(t *testing.T, dir, name, tag string, lines, width int) string {
	t.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < lines; i++ {
		if _, err := fmt.Fprintf(f, "2025-01-02 03:04:05.00 Server Microsoft SQL Server %s %d %s\n", tag, i, strings.Repeat("x", width)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func discoverCollection(t *testing.T, svc *Service, caseID, root string) (string, []model.SourceFile) {
	t.Helper()
	disc, err := svc.DiscoverEvidenceFromPath(caseID, root)
	if err != nil {
		t.Fatal(err)
	}
	files, err := svc.store.ListSourceFilesByCollection(disc.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	return disc.Collection.ID, files
}

func sourceIDByPath(t *testing.T, files []model.SourceFile, path string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == path {
			if !f.Supported {
				t.Fatalf("%s was discovered as unsupported (%s); the test premise is wrong", path, f.Parser)
			}
			return f.ID
		}
	}
	t.Fatalf("%s was not discovered; files=%+v", path, files)
	return ""
}

func countStoredRows(t *testing.T, svc *Service, table string) int {
	t.Helper()
	var n int
	if err := svc.store.DB().QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func assertStagingEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("parser staging was not released: %v", names)
	}
}

// TestStagingLimitExceededNamesTheSourceAndHowToRaiseIt covers criterion 2 for
// a single source: the configured limit is the one enforced, the reported
// failure names the file, the bytes staged, the limit and the environment
// variable that raises it, and nothing from the rejected source is persisted.
func TestStagingLimitExceededNamesTheSourceAndHowToRaiseIt(t *testing.T) {
	svc := newTestService(t)
	// Segmented imports are off for this test, so the staging ceiling is the
	// last word for the source. An ERRORLOG over the ceiling with segments
	// available is read in segments instead of rejected -- nothing is staged
	// then -- which is TestSegmentedImportFallsBackWhenTheStagingBudgetIsReached.
	svc.SetSegmentedImport(0, 0)
	c, err := svc.CreateCase("staging limit diagnosis", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeGeneratedErrorLog(t, root, "ERRORLOG", "single", 40, 8000)
	spools := t.TempDir()
	t.Setenv("TMPDIR", spools)
	const limit = 64 << 10
	t.Setenv(stagingLimitEnvName, strconv.Itoa(limit))

	collectionID, files := discoverCollection(t, svc, c.ID, root)
	id := sourceIDByPath(t, files, "ERRORLOG")

	result, err := svc.ImportEvidence(c.ID, collectionID, []string{id})
	if err != nil {
		t.Fatalf("import returned an error instead of a per-file failure: %v", err)
	}
	if len(result.Imported) != 0 {
		t.Fatalf("a source larger than the configured per-source staging limit was imported: %+v", result.Imported)
	}
	if len(result.ParseFailures) != 1 {
		t.Fatalf("parse failures = %+v, want exactly the over-limit source", result.ParseFailures)
	}
	failure := result.ParseFailures[0]
	if failure.Category != ParseFailureLimit {
		t.Fatalf("category = %q, want %q (message: %s)", failure.Category, ParseFailureLimit, failure.Message)
	}
	for _, want := range []string{"ERRORLOG", strconv.Itoa(limit), stagingLimitEnvName} {
		if !strings.Contains(failure.Message, want) {
			t.Errorf("failure message does not mention %q: %s", want, failure.Message)
		}
	}
	if failure.PartialEvents {
		t.Errorf("a rejected source reported partial events: %+v", failure)
	}
	t.Logf("user-facing limit failure: %s", failure.Message)
	if n := countStoredRows(t, svc, "events"); n != 0 {
		t.Errorf("events persisted from a source that was rejected by the staging limit: %d", n)
	}
	sf, err := svc.store.GetSourceFile(id)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileFailed {
		t.Errorf("source status = %q, want failed", sf.ImportStatus)
	}
	assertStagingEmpty(t, spools)
}

// TestStagingBudgetIsPerSourceWithinOneJob is the defect itself: two sources
// that each fit the configured ceiling must both be admitted in one job even
// though their staged bytes together exceed it, while a third source that is
// individually too large fails on its own without touching the other two.
func TestStagingBudgetIsPerSourceWithinOneJob(t *testing.T) {
	svc := newTestService(t)
	// Segmented imports are off so that the ceiling itself decides the
	// oversized source's outcome: with segments available it would be read in
	// segments, not staged, and this test would prove nothing about the budget.
	svc.SetSegmentedImport(0, 0)
	c, err := svc.CreateCase("per-source staging budget", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeGeneratedErrorLog(t, root, "ERRORLOG.1", "first", 4, 8000)
	writeGeneratedErrorLog(t, root, "ERRORLOG.2", "second", 4, 8000)
	writeGeneratedErrorLog(t, root, "ERRORLOG.3", "oversized", 40, 8000)
	spools := t.TempDir()
	t.Setenv("TMPDIR", spools)
	// Each small source stages about 67 KiB here, so 96 KiB admits them one by
	// one and rejects them only if their bytes are summed (the old defect).
	const limit = 96 << 10
	t.Setenv(stagingLimitEnvName, strconv.Itoa(limit))

	collectionID, files := discoverCollection(t, svc, c.ID, root)
	first := sourceIDByPath(t, files, "ERRORLOG.1")
	second := sourceIDByPath(t, files, "ERRORLOG.2")
	tooBig := sourceIDByPath(t, files, "ERRORLOG.3")

	// Premise, measured with the shipping stageStream rather than assumed:
	// each of the two small sources stages less than the limit, and the two
	// together stage more than it. This is what made a shared budget reject
	// the second source.
	for _, id := range []string{first, second} {
		sf, err := svc.store.GetSourceFile(id)
		if err != nil {
			t.Fatal(err)
		}
		p := findParserFor(ingest.Registry(), sf.Parser)
		if p == nil {
			t.Fatalf("%s: no parser %q", sf.Path, sf.Parser)
		}
		probe := &stagingBudget{limit: 1 << 30}
		pf, err := svc.stageStream(c.ID, collectionID, sf, root, p, parsers.ParseContext{}, nil, probe)
		if err != nil {
			t.Fatalf("%s: staging probe failed: %v", sf.Path, err)
		}
		stagedBytes := pf.spool.bytes
		pf.spool.close()
		if probe.used != 0 {
			t.Fatalf("%s: staging probe leaked %d bytes after close", sf.Path, probe.used)
		}
		if stagedBytes >= limit {
			t.Fatalf("%s stages %d bytes, which is not below the %d byte limit; the test premise is wrong", sf.Path, stagedBytes, limit)
		}
		if 2*stagedBytes <= limit {
			t.Fatalf("%s stages only %d bytes; two such sources (%d) do not exceed the %d byte limit, so the test proves nothing", sf.Path, stagedBytes, 2*stagedBytes, limit)
		}
	}
	assertStagingEmpty(t, spools)

	result, err := svc.ImportEvidence(c.ID, collectionID, []string{first, second, tooBig})
	if err != nil {
		t.Fatalf("import returned an error instead of per-file outcomes: %v", err)
	}
	if len(result.Imported) != 2 {
		t.Fatalf("imported %d sources, want the two that each fit the per-source limit: imported=%+v failures=%+v errors=%v",
			len(result.Imported), result.Imported, result.ParseFailures, result.Errors)
	}
	if result.EventCount != 8 || result.NewEventCount != 8 {
		t.Errorf("events = %d new = %d, want the 8 events of the two admitted sources", result.EventCount, result.NewEventCount)
	}
	if len(result.ParseFailures) != 1 || result.ParseFailures[0].SourceFileID != tooBig || result.ParseFailures[0].Category != ParseFailureLimit {
		t.Fatalf("the individually oversized source must be the only failure: %+v", result.ParseFailures)
	}
	sf, err := svc.store.GetSourceFile(tooBig)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileFailed {
		t.Errorf("oversized source status = %q, want failed", sf.ImportStatus)
	}
	assertStagingEmpty(t, spools)
}

// TestStagingLimitConfigurationIsRefusedWhenInvalid keeps a bad configuration
// from silently becoming a guess: the import is refused and the variable is
// named.
func TestStagingLimitConfigurationIsRefusedWhenInvalid(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("invalid staging limit", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeGeneratedErrorLog(t, root, "ERRORLOG", "small", 1, 100)
	collectionID, files := discoverCollection(t, svc, c.ID, root)
	id := sourceIDByPath(t, files, "ERRORLOG")

	t.Setenv(stagingLimitEnvName, "8GiB")
	_, err = svc.ImportEvidence(c.ID, collectionID, []string{id})
	if err == nil {
		t.Fatal("an unparseable staging limit was accepted; the import must be refused rather than defaulted")
	}
	if !strings.Contains(err.Error(), stagingLimitEnvName) {
		t.Fatalf("error does not name %s: %v", stagingLimitEnvName, err)
	}
	if n := countStoredRows(t, svc, "events"); n != 0 {
		t.Errorf("events persisted despite a refused configuration: %d", n)
	}
}

// TestStagingBudgetReleasedBySuccessFailureAndCancellation covers criterion 1
// at the staging boundary: bytes are accounted while a source is staged and
// return to zero when the source is persisted (spool closed), fails, or is
// cancelled, with no temporary file left behind.
func TestStagingBudgetReleasedBySuccessFailureAndCancellation(t *testing.T) {
	root := t.TempDir()
	writeGeneratedErrorLog(t, root, "ERRORLOG", "released", 4, 4000)
	spools := t.TempDir()
	t.Setenv("TMPDIR", spools)
	svc := &Service{}
	sf := model.SourceFile{ID: "source01", Path: "ERRORLOG"}

	failed := &stagingBudget{limit: 1}
	_, err := svc.stageStream("case01", "collection01", sf, root, mssql.New(), parsers.ParseContext{}, nil, failed)
	if err == nil {
		t.Fatal("a one-byte staging limit accepted a source")
	}
	if !strings.Contains(err.Error(), sf.Path) || !strings.Contains(err.Error(), stagingLimitEnvName) {
		t.Errorf("staging limit failure does not name the source and the variable: %v", err)
	}
	if failed.used != 0 {
		t.Errorf("failed source left %d staged bytes accounted", failed.used)
	}

	staged := &stagingBudget{limit: 1 << 20}
	pf, err := svc.stageStream("case01", "collection01", sf, root, mssql.New(), parsers.ParseContext{}, nil, staged)
	if err != nil {
		t.Fatalf("staging a small source under a one MiB limit failed: %v", err)
	}
	if pf.spool == nil || staged.used == 0 {
		t.Fatalf("staged bytes were not accounted: spool=%v used=%d", pf.spool, staged.used)
	}
	if pf.spool.bytes != staged.used {
		t.Errorf("spool bytes = %d, budget used = %d; one per-source budget must account exactly this source", pf.spool.bytes, staged.used)
	}
	pf.spool.close()
	if staged.used != 0 {
		t.Errorf("closing a persisted source's spool left %d bytes accounted", staged.used)
	}
	assertStagingEmpty(t, spools)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	job := &importJob{ctx: ctx, cancel: cancel}
	stopped := &stagingBudget{limit: 1 << 20}
	_, err = svc.stageStream("case01", "collection01", sf, root, harmlessSlowStream{}, parsers.ParseContext{}, &progressSink{job: job}, stopped)
	if err == nil {
		t.Fatal("a cancelled import reported a successfully staged source")
	}
	if stopped.used != 0 {
		t.Errorf("cancelled source left %d staged bytes accounted", stopped.used)
	}
	assertStagingEmpty(t, spools)
}

// harmlessSlowStream stalls between batches so the cancellation watchdog is
// guaranteed to reach it; it appends no events to keep the test cheap.
type harmlessSlowStream struct{}

func (harmlessSlowStream) Name() string         { return "test-harmless-slow-stream" }
func (harmlessSlowStream) ArtifactType() string { return model.ArtifactLogFile }
func (harmlessSlowStream) Detect(string) bool   { return false }
func (harmlessSlowStream) Parse(string) (parsers.ParseResult, error) {
	return parsers.ParseResult{}, errors.New("only streaming is supported")
}
func (harmlessSlowStream) ParseStream(ctx context.Context, _ string, _ parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	for i := 0; i < 1000; i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
		if err := sink(parsers.ParseResult{Events: []model.Event{{SourceReference: fmt.Sprintf("line:%d", i)}}}); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("the cancellation watchdog never fired")
}
