package msdb_test

// Real import test: the msdb file goes through the server's worker-subprocess
// parser path and ImportEvidence into a temporary SQLite store, twice. The
// second import must add no events. It is skipped unless MSDB_IMPORT_MDF names
// an extracted MSDBData.mdf. The test binary doubles as the parser worker.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/api"
	"tracefall/internal/casefiles"
	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "parse-worker" {
		out := os.Stdout
		os.Stdout = os.Stderr
		if err := ingest.WorkerMain(os.Stdin, out, api.ClassifyParseError); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRealMSDBImportIsIdempotent(t *testing.T) {
	mdf := os.Getenv("MSDB_IMPORT_MDF")
	if mdf == "" {
		t.Skip("set MSDB_IMPORT_MDF to an extracted MSDBData.mdf")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ingest.SetParserRunner(ingest.Subprocess{Exe: exe, Sandbox: ingest.FindSandbox()})
	defer ingest.SetParserRunner(nil)

	db, err := store.Open(filepath.Join(t.TempDir(), "case.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc := api.NewService(db, casefiles.NewStore(t.TempDir()))
	if err := svc.SetEvidencePathPolicy(nil, true); err != nil {
		t.Fatal(err)
	}
	c, err := svc.CreateCase("msdb import", "")
	if err != nil {
		t.Fatal(err)
	}
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, filepath.Dir(mdf))
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	files, err := db.ListSourceFilesByCollection(disc.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	var mdfID string
	for _, sf := range files {
		if strings.EqualFold(filepath.Base(sf.Path), "MSDBData.mdf") {
			mdfID = sf.ID
		}
	}
	if mdfID == "" {
		t.Fatal("the MDF was not catalogued")
	}
	first, err := svc.ImportEvidence(c.ID, disc.Collection.ID, []string{mdfID})
	if err != nil {
		t.Fatalf("first import: %v", err)
	}
	if first.EventCount == 0 || first.NewEventCount != first.EventCount {
		t.Fatalf("first import: events=%d new=%d duplicates=%d failures=%+v",
			first.EventCount, first.NewEventCount, first.DuplicateEventCount, first.ParseFailures)
	}
	// Import the same bytes a second time through a new collection: the
	// source is new to the case, the events are not. The service refuses a
	// second collection with an identical package hash, so the second
	// collection is the same MDF (hard link, same bytes) plus a note file
	// that changes only the package hash.
	dir2 := t.TempDir()
	if err := os.Link(mdf, filepath.Join(dir2, "MSDBData.mdf")); err != nil {
		t.Fatalf("hard link: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "acquisition.txt"), []byte("second acquisition of the same bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	disc2, err := svc.DiscoverEvidenceFromPath(c.ID, dir2)
	if err != nil {
		t.Fatalf("discover second collection: %v", err)
	}
	files2, err := db.ListSourceFilesByCollection(disc2.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	var mdf2 string
	for _, sf := range files2 {
		if strings.EqualFold(filepath.Base(sf.Path), "MSDBData.mdf") {
			mdf2 = sf.ID
		}
	}
	if mdf2 == "" {
		t.Fatal("the MDF was not catalogued in the second collection")
	}
	second, err := svc.ImportEvidence(c.ID, disc2.Collection.ID, []string{mdf2})
	if err != nil {
		t.Fatalf("second import: %v", err)
	}
	if second.EventCount != first.EventCount || second.NewEventCount != 0 ||
		second.DuplicateEventCount != second.EventCount || len(second.ParseFailures) != 0 {
		t.Fatalf("second import: events=%d new=%d duplicates=%d failures=%+v",
			second.EventCount, second.NewEventCount, second.DuplicateEventCount, second.ParseFailures)
	}
	sf, err := db.GetSourceFile(mdfID)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ParseCoverage == nil || sf.ParseCoverage.RecordsRead == 0 {
		t.Fatalf("stored coverage = %+v", sf.ParseCoverage)
	}
	if !strings.Contains(strings.Join(sf.ParseCoverage.Notes, " "), "MSDBLog.ldf") {
		t.Errorf("stored coverage does not carry the log caveat: %v", sf.ParseCoverage.Notes)
	}
	if sf.ParseCoverage.Failure != nil {
		t.Fatalf("source failure: %+v", sf.ParseCoverage.Failure)
	}
	// Every event of this artifact type must be attributable to the source.
	events, err := db.ListEventsByCollection(disc.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.ArtifactType != model.ArtifactMSDB || e.Parser != "msdb@1" {
			t.Fatalf("event %s provenance %s/%s", e.ID, e.ArtifactType, e.Parser)
		}
		if e.DedupHash == "" {
			t.Fatalf("event %s has no dedup hash", e.ID)
		}
	}
	t.Logf("first=%d events, second=%d all duplicates, coverage read=%d failed=%d tables=%d",
		first.EventCount, second.EventCount, sf.ParseCoverage.RecordsRead,
		sf.ParseCoverage.RecordsFailed, len(sf.ParseCoverage.Tables))
}
