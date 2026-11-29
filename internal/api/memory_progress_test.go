package api

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"tracefall/internal/model"
)

// gatedImage is an io.ReaderAt over a real evidence file whose every ReadAt
// waits for one permit from the test. The coverage pass reads in
// memory.DefaultGranularity (1 MiB) blocks, so one permit is exactly one
// progress update: the test controls, block by block, what the endpoint is
// allowed to report. Nothing is copied and the file is only ever read.
type gatedImage struct {
	f         *os.File
	permits   chan struct{}
	first     chan struct{}
	firstOnce sync.Once
	closeOnce sync.Once
	release   sync.Once
}

func (g *gatedImage) ReadAt(p []byte, off int64) (int, error) {
	g.firstOnce.Do(func() { close(g.first) })
	<-g.permits
	return g.f.ReadAt(p, off)
}

func (g *gatedImage) closeFile() error {
	var err error
	g.closeOnce.Do(func() { err = g.f.Close() })
	return err
}

// releaseAll lets every pending and future read proceed. It is idempotent so
// a test can finish a pass early and cleanup can still call it.
func (g *gatedImage) releaseAll() {
	g.release.Do(func() { close(g.permits) })
}

// useGatedMemoryImage installs gatedImage as the memory pipeline's opener for
// the duration of the test. It returns the gate so the test can pace reads.
func useGatedMemoryImage(t *testing.T, path string) *gatedImage {
	t.Helper()
	f, err := os.Open(path) // read-only
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	g := &gatedImage{f: f, permits: make(chan struct{}, 1<<10), first: make(chan struct{})}
	prev := openMemoryImage
	openMemoryImage = func(string) (memoryImageView, error) {
		return memoryImageView{r: g, size: st.Size(), close: g.closeFile}, nil
	}
	t.Cleanup(func() {
		openMemoryImage = prev
		g.releaseAll()
		_ = g.closeFile()
	})
	return g
}

// gatedFailingReader fails the first ReadAt only after the test releases it,
// so discovery has already answered "pending" before the I/O error surfaces.
type gatedFailingReader struct {
	permits chan struct{}
	err     error
}

func (g *gatedFailingReader) ReadAt([]byte, int64) (int, error) {
	<-g.permits
	return 0, g.err
}

func useFailingMemoryImage(t *testing.T, size int64, readErr error) *gatedFailingReader {
	t.Helper()
	r := &gatedFailingReader{permits: make(chan struct{}, 4), err: readErr}
	prev := openMemoryImage
	openMemoryImage = func(string) (memoryImageView, error) {
		return memoryImageView{r: r, size: size, close: func() error { return nil }}, nil
	}
	t.Cleanup(func() {
		openMemoryImage = prev
		close(r.permits)
	})
	return r
}

func waitForCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func memoryScanList(t *testing.T, mux http.Handler, caseID string) []map[string]any {
	t.Helper()
	return getJSON[[]map[string]any](t, mux, "/api/cases/"+caseID+"/memory-scans")
}

func scanEntryFor(t *testing.T, scans []map[string]any, collectionID string) map[string]any {
	t.Helper()
	for _, s := range scans {
		if s["collection_id"] == collectionID {
			return s
		}
	}
	t.Fatalf("no memory-scan entry for collection %s in %v", collectionID, scans)
	return nil
}

func stringField(t *testing.T, m map[string]any, key string) string {
	t.Helper()
	s, _ := m[key].(string)
	return s
}

func numberField(t *testing.T, m map[string]any, key string) float64 {
	t.Helper()
	n, ok := m[key].(float64)
	if !ok {
		t.Fatalf("field %q is not a number in %v", key, m)
	}
	return n
}

// The defect QA found: a 4.4 TB memory image is being hashed for hours, the
// collection row deliberately does not exist until the hash does, and the
// evidence list therefore answered [] while the work was visible nowhere.
//
// This test holds the coverage pass at one block at a time and asks the two
// read-only surfaces while it is held:
//
//	GET /cases/{id}/memory-scans  reports the plan's path and live bytes
//	GET /cases/{id}/evidence      renders the pass as a card, with NO row
//
// Releasing the pass must make the same evidence list answer with the real
// collection -- and at no point may a collection row exist without its hash.
func TestMemoryProgress_PendingScanIsVisibleWhileTheImageIsHashed(t *testing.T) {
	waitForMemoryScanGrace(t, 0) // discovery answers at once; the pass continues as a job
	svc := newTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("pending progress", "")
	if err != nil {
		t.Fatal(err)
	}

	// A case with no scans must serialize as [] rather than null, like every
	// other list the dashboard maps over.
	if scans := memoryScanList(t, mux, c.ID); len(scans) != 0 {
		t.Fatalf("a fresh case reports %d memory scans", len(scans))
	}

	const size = int64(4) << 20
	img := sparseMemoryImage(t, size, [2]int64{0, 1 << 20})
	g := useGatedMemoryImage(t, img)

	type outcome struct {
		res DiscoverResult
		err error
	}
	discovered := make(chan outcome, 1)
	go func() {
		res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
		discovered <- outcome{res, err}
	}()
	var out outcome
	select {
	case out = <-discovered:
	case <-time.After(30 * time.Second):
		t.Fatal("discovery did not return while the coverage pass was held")
	}
	if out.err != nil {
		t.Fatalf("discovery: %v", out.err)
	}
	plan := out.res.Collection
	if plan.ID == "" {
		t.Fatal("pending discovery returned no collection id")
	}
	if plan.ArchiveHash != "" {
		t.Fatalf("a pending plan carries a hash (%q) that was not computed", plan.ArchiveHash)
	}
	if cols, err := svc.store.ListCollections(c.ID); err != nil || len(cols) != 0 {
		t.Fatalf("a collection row exists before the hash is known: %v (err %v)", cols, err)
	}

	select {
	case <-g.first:
	case <-time.After(10 * time.Second):
		t.Fatal("the coverage pass never attempted a read")
	}

	// ---- while held: the scan endpoint is the live view
	scan := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
	if got := stringField(t, scan, "path"); got != img {
		t.Errorf("scan path = %q, want %q", got, img)
	}
	if got := stringField(t, scan, "phase"); got != "scanning" {
		t.Errorf("phase = %q, want scanning", got)
	}
	if got := numberField(t, scan, "bytes_total"); got != float64(size) {
		t.Errorf("bytes_total = %v, want %d", got, size)
	}
	if got := numberField(t, scan, "bytes_read"); got != 0 {
		t.Errorf("bytes_read = %v before any block was released, want 0", got)
	}
	if got := numberField(t, scan, "eta_seconds"); got != -1 {
		t.Errorf("eta_seconds = %v with no measured rate, want -1 (unknown)", got)
	}
	if started := stringField(t, scan, "started_at"); started == "" {
		t.Error("started_at is empty")
	}

	// ---- while held: the evidence list carries a pending card, not a row
	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence list = %v, want one pending memory-scan card", cards)
	}
	card := cards[0]
	if got := stringField(t, card, "collection_id"); got != plan.ID {
		t.Errorf("card collection_id = %q, want the plan %q", got, plan.ID)
	}
	if got := stringField(t, card, "source_type"); got != model.SourceTypeMemoryImage {
		t.Errorf("card source_type = %q", got)
	}
	if got := stringField(t, card, "ingestion_status"); got != model.CollectionStatusPending {
		t.Errorf("card ingestion_status = %q, want pending", got)
	}
	pending, ok := card["pending_scan"].(map[string]any)
	if !ok {
		t.Fatalf("the evidence card does not carry pending_scan: %v", card)
	}
	if got := stringField(t, pending, "phase"); got != "scanning" {
		t.Errorf("pending_scan.phase = %q", got)
	}
	if got := numberField(t, pending, "bytes_total"); got != float64(size) {
		t.Errorf("pending_scan.bytes_total = %v", got)
	}

	// ---- release two blocks: the numbers must advance, not restart
	g.permits <- struct{}{}
	g.permits <- struct{}{}
	var advanced map[string]any
	waitForCondition(t, 15*time.Second, "the scan endpoint to report two read blocks", func() bool {
		entry := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
		if numberField(t, entry, "bytes_read") == float64(2<<20) {
			advanced = entry
			return true
		}
		return false
	})
	if got := numberField(t, advanced, "percent"); got <= 0 || got >= 100 {
		t.Errorf("percent = %v while the pass is mid-way, want between 1 and 99", got)
	}
	if got := numberField(t, advanced, "bytes_per_second"); got <= 0 {
		t.Errorf("bytes_per_second = %v after measured reads, want > 0", got)
	}
	if got := numberField(t, advanced, "eta_seconds"); got < 0 {
		t.Errorf("eta_seconds = %v with a measured rate, want a remaining-time estimate", got)
	}

	cards = getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence list = %v while the pass runs", cards)
	}
	if got := numberField(t, cards[0]["pending_scan"].(map[string]any), "bytes_read"); got != float64(2<<20) {
		t.Errorf("the card's progress did not follow the scan: bytes_read = %v", got)
	}

	// ---- finish: the real collection appears, with its hash, and the
	// pending entry disappears on its own.
	g.releaseAll()
	var col model.Collection
	waitForCondition(t, 60*time.Second, "the collection row with its hash", func() bool {
		cur, err := svc.store.GetCollection(plan.ID)
		if err == nil && cur.ArchiveHash != "" {
			col = cur
			return true
		}
		return false
	})
	if want := ordinaryFileHash(t, img); col.ArchiveHash != want {
		t.Errorf("archive hash = %s, want %s", col.ArchiveHash, want)
	}

	cards = getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence list after completion = %v", cards)
	}
	if _, stillPending := cards[0]["pending_scan"]; stillPending {
		t.Error("the completed collection is still rendered as a pending scan")
	}
	if got := stringField(t, cards[0], "archive_hash"); got == "" {
		t.Error("the completed collection has no archive_hash")
	}
	mem, ok := cards[0]["memory"].(map[string]any)
	if !ok || stringField(t, mem, "scan_status") != "complete" {
		t.Errorf("memory summary after completion = %v", cards[0]["memory"])
	}

	final := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
	if got := stringField(t, final, "phase"); got != PhaseComplete {
		t.Errorf("final phase = %q, want %q", got, PhaseComplete)
	}
	if got := numberField(t, final, "bytes_read"); got != float64(size) {
		t.Errorf("final bytes_read = %v, want %d", got, size)
	}
	if got := numberField(t, final, "percent"); got != 100 {
		t.Errorf("final percent = %v, want 100", got)
	}
	if done, _ := final["done"].(bool); !done {
		t.Error("final scan is not done")
	}
}

// An I/O failure must be visible on the same endpoint, and must still leave
// no collection row (a collection with an empty hash is the defect this
// design exists to prevent).
func TestMemoryProgress_ScanFailureIsVisibleAndRecordsNoCollection(t *testing.T) {
	waitForMemoryScanGrace(t, 0)
	svc := newTestService(t)
	mux := routerFor(svc)
	c, _ := svc.CreateCase("failed progress", "")

	const size = int64(2) << 20
	img := sparseMemoryImage(t, size, [2]int64{0, 1 << 20})
	reader := useFailingMemoryImage(t, size, errors.New("input/output error at block 1"))

	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatalf("discovery answers while the pass runs, so it must not fail here: %v", err)
	}
	plan := res.Collection
	if plan.ArchiveHash != "" {
		t.Fatalf("a pending plan carries a hash: %q", plan.ArchiveHash)
	}
	reader.permits <- struct{}{} // let the read fail

	waitForCondition(t, 15*time.Second, "the scan to report failure", func() bool {
		entry := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
		return stringField(t, entry, "phase") == PhaseFailed
	})
	entry := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
	if got := stringField(t, entry, "error"); !strings.Contains(got, "input/output error") {
		t.Errorf("scan error = %q, want the I/O failure", got)
	}
	if done, _ := entry["done"].(bool); !done {
		t.Error("a failed scan is not marked done")
	}

	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence list = %v, want one failed scan card", cards)
	}
	pending, ok := cards[0]["pending_scan"].(map[string]any)
	if !ok {
		t.Fatalf("the failed scan has no pending_scan card: %v", cards[0])
	}
	if got := stringField(t, pending, "phase"); got != PhaseFailed {
		t.Errorf("card phase = %q", got)
	}
	if got := stringField(t, pending, "error"); !strings.Contains(got, "input/output error") {
		t.Errorf("card error = %q", got)
	}
	if got := stringField(t, cards[0], "ingestion_status"); got != model.CollectionStatusFailed {
		t.Errorf("card ingestion_status = %q, want failed", got)
	}
	if cols, err := svc.store.ListCollections(c.ID); err != nil || len(cols) != 0 {
		t.Errorf("a failed scan produced %d collection row(s) (err %v), want none", len(cols), err)
	}
}

// Discovery can cancel a pass it started (here: the image is already
// evidence). That cancellation is a terminal fact about the plan and must be
// visible -- and it must not create a second collection.
func TestMemoryProgress_DiscoveryCancellationIsVisible(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	mux := routerFor(svc)
	c, _ := svc.CreateCase("cancelled progress", "")
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})

	first, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, img); err == nil {
		t.Fatal("the duplicate image was accepted")
	}

	scans := memoryScanList(t, mux, c.ID)
	if len(scans) != 2 {
		t.Fatalf("memory scans = %v, want the completed pass and the cancelled plan", scans)
	}
	var cancelled map[string]any
	for _, s := range scans {
		if s["collection_id"] != first.Collection.ID {
			cancelled = s
		}
	}
	if cancelled == nil {
		t.Fatalf("no cancelled plan in %v", scans)
	}
	if got := stringField(t, cancelled, "phase"); got != PhaseCancelled {
		t.Errorf("cancelled plan phase = %q, want %q", got, PhaseCancelled)
	}
	if got := stringField(t, cancelled, "error"); !strings.Contains(got, "already exists in this case") {
		t.Errorf("cancelled plan error = %q, want the duplicate reason", got)
	}
	if cols, err := svc.store.ListCollections(c.ID); err != nil || len(cols) != 1 {
		t.Errorf("collections = %d (err %v), want the one original", len(cols), err)
	}

	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 2 {
		t.Fatalf("evidence cards = %v, want the collection and the cancelled plan", cards)
	}
	found := false
	for _, card := range cards {
		p, ok := card["pending_scan"].(map[string]any)
		if ok && stringField(t, p, "phase") == PhaseCancelled {
			found = true
		}
	}
	if !found {
		t.Error("the cancelled plan is not rendered in the evidence list")
	}
}
