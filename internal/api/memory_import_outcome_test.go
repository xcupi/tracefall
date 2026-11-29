package api

import (
	"testing"
	"time"

	"tracefall/internal/memscan"
	"tracefall/internal/model"
)

// B1: an import of a memory image reports the events it actually wrote.
//
// On the real case the job reported events_parsed=0 for the native-only image
// (and 281 for the Volatility one) while the database held 93,275 native
// events, and the collection's parsed_event_count said 0. Both numbers are
// read by an analyst as "the import found nothing", which was false.
func TestMemoryImport_NativeEventsReachTheJobAndTheCollection(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t) // no Volatility runner: the native-only path
	svc.SetNativeScanner(memscan.New(memscan.Options{}))
	t.Cleanup(func() { svc.SetNativeScanner(nil) })

	c, err := svc.CreateCase("memory counts", "")
	if err != nil {
		t.Fatal(err)
	}
	const size = int64(64) << 20
	img := nativeMemoryImage(t, size)
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	col := res.Collection
	ids, err := svc.EvidenceFileIDs(c.ID, col.ID, EvidenceFilter{})
	if err != nil || len(ids) != 1 {
		t.Fatalf("catalog holds %d files (%v), want 1", len(ids), err)
	}

	jobID, err := svc.StartImport(c.ID, col.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	prog := waitImport(t, svc, c.ID, jobID, func(p ImportProgress) bool { return p.Done })
	if prog.Error != "" {
		t.Fatalf("import failed: %s", prog.Error)
	}

	events, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("the import stored no event; the fixture proves nothing")
	}
	if prog.EventsParsed != len(events) {
		t.Errorf("job events_parsed = %d, but the import wrote %d events: the job must report the events it produced",
			prog.EventsParsed, len(events))
	}
	if prog.EventsParsed == 0 {
		t.Error("the job reported 0 events parsed although the native pass wrote events")
	}

	stored, err := svc.store.GetCollection(col.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.ParsedEventCount != len(events) {
		t.Errorf("collection parsed_event_count = %d, want the %d events the import wrote", stored.ParsedEventCount, len(events))
	}
	if stored.ImportedFileCount != 1 {
		t.Errorf("collection imported_file_count = %d, want 1", stored.ImportedFileCount)
	}

	// The source file's own count is what the collection rollup sums, so it
	// must agree too rather than leave a second number saying 0.
	sources, err := svc.store.ListSourceFilesByCollection(col.ID)
	if err != nil {
		t.Fatal(err)
	}
	var counted int
	for _, sf := range sources {
		if sf.ImportStatus == model.SourceFileImported {
			counted += sf.EventCount
		}
	}
	if counted != len(events) {
		t.Errorf("imported source files account for %d events, want %d", counted, len(events))
	}
}

// B2: a memory import leaves an analysed case behind, the way an analyst
// expects after "import" -- without a second, separate POST /analyze.
//
// A disk import is not analysed automatically by the server (the pipeline job
// and the dashboard's upload flow call analysis explicitly), and this test
// pins the deliberate difference: for a memory collection the import itself
// runs the analysis, because the image is the whole collection and there is
// nothing else to wait for.
func TestMemoryImport_AnalysesTheCaseWithoutASeparateRequest(t *testing.T) {
	svc, c, img := memFixture(t, memDoc(), "host.vmem")
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	ids, err := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if err != nil || len(ids) != 1 {
		t.Fatalf("catalog holds %d files (%v), want 1", len(ids), err)
	}
	// Deliberately NOT calling svc.AnalyzeCase here.
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatalf("import: %v", err)
	}

	runs, err := svc.store.ListAnalysisRuns(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("analysis runs after a memory import = %d, want 1", len(runs))
	}
	if runs[0].Status != model.AnalysisRunCompleted {
		t.Errorf("analysis run status = %q, want %q", runs[0].Status, model.AnalysisRunCompleted)
	}
	findings, err := svc.store.ListFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Error("the import analysed the case but produced no finding from evidence that has review leads")
	}
	got, err := svc.store.GetCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.CaseStatusAnalyzed {
		t.Errorf("case status = %q, want %q", got.Status, model.CaseStatusAnalyzed)
	}
}
