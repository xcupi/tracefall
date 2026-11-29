package api

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/casefiles"
	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssql"
	"tracefall/internal/store"
)

// newRealService opens the service against a database path the caller keeps, so
// the evidence of one real run can be inspected after the test.
func newRealService(t *testing.T, dbPath string) *Service {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dbPath); err == nil {
		t.Fatalf("%s already exists; give this run a new database path", dbPath)
	}
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("opening %s: %v", dbPath, err)
	}
	t.Cleanup(func() { db.Close() })
	return newPermissiveService(db, casefiles.NewStore(t.TempDir()))
}

// The production shape, at production size. The active ERRORLOG of the BK
// instance is 428,837,600 bytes of UTF-16LE -- below the 512 MiB size
// threshold, so it took the whole-file stream, and its parsed result is larger
// than the 1 GiB one parser run may return: the import completed with zero
// events and one parse error.
//
// Read-only and needs no database: it proves both halves of the fix on the real
// file. (1) The whole-file stream over the default bound fails with the
// runner's result bound, which is the reported failure. (2) The same source
// read through the segmented stream finishes with every record.
//
// Set TRACEFALL_REAL_ERRORLOG to the extracted file to run it; nothing is
// written beside it.
func TestReal_ErrorLogResultBoundIsReAdmittedInSegments(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_ERRORLOG")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_ERRORLOG to the extracted ERRORLOG to run this")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ingest.SetParserRunner(ingest.Subprocess{Exe: exe})
	defer ingest.SetParserRunner(nil)
	root, rel := filepath.Dir(path), filepath.Base(path)

	// (1) The whole-file stream, at the bound the server runs with.
	whole := 0
	_, err = ingest.ParseFileStream(context.Background(), "case", "collection", "source", root, rel, mssql.New(), parsers.ParseContext{},
		func(b ingest.ParsedFile) error { whole += len(b.Events); return nil })
	var failed *ingest.ProcessFailure
	if err == nil {
		t.Fatalf("%d bytes produced %d events within the default result bound: the fixture no longer reproduces the failure", st.Size(), whole)
	}
	if !errors.As(err, &failed) || !failed.ResultBound {
		t.Fatalf("whole-file failure is not the runner's result bound: %v", err)
	}
	t.Logf("whole-file: %d bytes of source stopped after %d events: %v", st.Size(), whole, err)

	// (2) The same source through the segmented stream, same runner, same
	// bound: every record must arrive.
	segmented := 0
	ctx := ingest.WithSegmentedStream(context.Background())
	cov, err := ingest.ParseFileStream(ctx, "case", "collection", "source", root, rel, mssql.New(), parsers.ParseContext{},
		func(b ingest.ParsedFile) error { segmented += len(b.Events); return nil })
	if err != nil {
		t.Fatalf("segmented stream of %d bytes failed: %v", st.Size(), err)
	}
	if cov == nil || cov.RecordsRead <= 0 || cov.Mapped <= 0 || cov.Unmapped != 0 || cov.RecordsFailed != 0 {
		t.Fatalf("segmented coverage = %+v, want a complete read", cov)
	}
	if segmented != cov.Mapped {
		t.Errorf("segmented stream emitted %d events but the coverage maps %d", segmented, cov.Mapped)
	}
	if segmented <= whole {
		t.Errorf("segmented stream emitted %d events, no more than the %d the bound let through", segmented, whole)
	}
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
	if emitted != segmented {
		t.Errorf("coverage emitted %d, received %d", emitted, segmented)
	}
	t.Logf("segmented: %d records read, %d mapped, %d undated, %d events streamed, notes=%v",
		cov.RecordsRead, cov.Mapped, cov.Undated, segmented, cov.Notes)
	// What the whole-file run could not deliver, as a share of the source.
	t.Logf("events per source byte = %.6f; result bound reached after %.1f%% of the source",
		float64(segmented)/float64(st.Size()), 100*float64(whole)/float64(segmented))
}

// The same real source through the import path the analyst uses: a case, one
// collection holding that file, the source selected, and the server's own
// runner. The size rule must NOT admit it (minBytes is 1 GiB here, exactly as
// on the server) -- the result-bound fallback is what has to rescue it. What
// this proves is the outcome the QA report could not get: the events of the
// active ERRORLOG are in the case afterwards.
//
// Set TRACEFALL_REAL_ERRORLOG and TRACEFALL_REAL_ERRORLOG_DB (a NEW database
// path inside a scratch directory) to run it.
func TestReal_ErrorLogBelowTheSizeThresholdIsImported(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_ERRORLOG")
	dbPath := os.Getenv("TRACEFALL_REAL_ERRORLOG_DB")
	if path == "" || dbPath == "" {
		t.Skip("set TRACEFALL_REAL_ERRORLOG and TRACEFALL_REAL_ERRORLOG_DB to run this")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ingest.SetParserRunner(ingest.Subprocess{Exe: exe})
	defer ingest.SetParserRunner(nil)
	svc := newRealService(t, dbPath)
	svc.SetSegmentedImport(DefaultSegmentedMinBytes, DefaultSegmentEvents)
	c, err := svc.CreateCase("real ERRORLOG result bound", "")
	if err != nil {
		t.Fatal(err)
	}
	// The catalog decides what a file is by its NAME, and the extractor names
	// its output after the MFT record. A link (never a move) puts the same
	// bytes under the name the instance's own log directory uses; the original
	// is untouched.
	root := t.TempDir()
	named := filepath.Join(root, "ERRORLOG")
	if err := os.Link(path, named); err != nil {
		t.Fatalf("linking %s into the fixture directory: %v", path, err)
	}
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	files, err := svc.store.ListSourceFilesByCollection(disc.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for _, f := range files {
		if f.OriginalFilename == "ERRORLOG" {
			id = f.ID
		}
	}
	if id == "" {
		t.Fatalf("the real ERRORLOG was not cataloged (minBytes=%d, file=%d bytes)", DefaultSegmentedMinBytes, st.Size())
	}
	res, err := svc.ImportEvidence(c.ID, disc.Collection.ID, []string{id})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if len(res.ParseFailures) != 0 {
		t.Fatalf("the real ERRORLOG was not imported: %+v", res.ParseFailures)
	}
	if res.EventCount == 0 {
		t.Fatal("the real ERRORLOG imported zero events")
	}
	sf, err := svc.store.GetSourceFile(id)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileImported {
		t.Errorf("source status = %q, want imported", sf.ImportStatus)
	}
	out, ok, err := svc.store.SegmentedImportOutcome(id)
	if err != nil || !ok || out.Outcome != "imported" || out.Segments < 1 || out.Events != res.EventCount {
		t.Fatalf("segmented outcome = %+v ok=%v err=%v, want imported in >=1 segment with %d events", out, ok, err, res.EventCount)
	}
	visible, err := svc.store.CountEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if visible != res.EventCount {
		t.Errorf("visible events = %d, want %d", visible, res.EventCount)
	}
	t.Logf("imported %d bytes as %d events in %d segments; parsed records = %d", st.Size(), res.EventCount, out.Segments, out.Records)
}
