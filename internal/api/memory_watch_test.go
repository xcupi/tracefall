package api

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"tracefall/internal/casefiles"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// ---------------------------------------------------------------------------
// Injectable clock and file stamps. The watcher must be testable without
// waiting thirty real minutes or writing a growing multi-terabyte file.
// ---------------------------------------------------------------------------

type watchTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newWatchTestClock() *watchTestClock {
	return &watchTestClock{now: time.Date(2026, 11, 27, 7, 0, 0, 0, time.UTC)}
}

func (c *watchTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *watchTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// watchTestStamp is one scripted observation of the watched file.
type watchTestStamp struct {
	size   int64
	mtime  time.Time
	blocks int64
}

type scriptedWatchStat struct {
	mu  sync.Mutex
	seq []watchTestStamp
	i   int
}

func (s *scriptedWatchStat) stat(string) (watchFileStamp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.seq[s.i]
	if s.i < len(s.seq)-1 {
		s.i++
	}
	return watchFileStamp{size: st.size, mtime: st.mtime, blocks: st.blocks}, nil
}

func newWatchTestService(t *testing.T) (*Service, *watchTestClock) {
	t.Helper()
	svc := newTestService(t)
	clock := newWatchTestClock()
	svc.memoryWatch.manual = true
	svc.memoryWatch.now = clock.Now
	svc.memoryWatch.jobPoll = time.Millisecond
	return svc, clock
}

func boolPointer(v bool) *bool { return &v }

func stepMemoryWatch(t *testing.T, svc *Service, watchID string) {
	t.Helper()
	if err := svc.memoryWatchStep(context.Background(), watchID); err != nil {
		t.Fatalf("memory watch step: %v", err)
	}
}

func readMemoryWatch(t *testing.T, svc *Service, watchID string) store.MemoryWatch {
	t.Helper()
	w, found, err := svc.store.GetMemoryWatch(watchID)
	if err != nil {
		t.Fatalf("reading watch: %v", err)
	}
	if !found {
		t.Fatalf("watch %s not found", watchID)
	}
	return w
}

func watchFileDigest(t *testing.T, path string, h io.Writer) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
}

func watchFileMD5(t *testing.T, path string) string {
	t.Helper()
	h := md5.New()
	watchFileDigest(t, path, h)
	return hex.EncodeToString(h.Sum(nil))
}

func watchFileSHA1(t *testing.T, path string) string {
	t.Helper()
	h := sha1.New()
	watchFileDigest(t, path, h)
	return hex.EncodeToString(h.Sum(nil))
}

func watchFileSHA256(t *testing.T, path string) string {
	t.Helper()
	h := sha256.New()
	watchFileDigest(t, path, h)
	return hex.EncodeToString(h.Sum(nil))
}

func assertNoCollection(t *testing.T, svc *Service, caseID string) {
	t.Helper()
	cols, err := svc.store.ListCollections(caseID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cols) != 0 {
		t.Fatalf("a collection was created while the image was not stable: %+v", cols)
	}
}

// ---------------------------------------------------------------------------
// (a) A file that is still growing is never processed.
// ---------------------------------------------------------------------------

func TestMemoryWatch_GrowingFileIsNotProcessed(t *testing.T) {
	svc, clock := newWatchTestService(t)
	c, err := svc.CreateCase("watch growing", "")
	if err != nil {
		t.Fatal(err)
	}
	start := clock.Now()
	stat := &scriptedWatchStat{seq: []watchTestStamp{
		{size: 1 << 20, mtime: start, blocks: 300},
		{size: 2 << 20, mtime: start.Add(time.Minute), blocks: 600},
	}}
	svc.memoryWatch.stat = stat.stat

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: "/evidence/still-writing.raw", StableMinutes: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)

	clock.Advance(31 * time.Minute)
	stepMemoryWatch(t, svc, w.ID)

	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseWaiting {
		t.Fatalf("phase = %q, want %q while the file grows", got.Phase, memoryWatchPhaseWaiting)
	}
	if got.ObservedSHA256 != "" {
		t.Fatalf("the growing file was hashed: %q", got.ObservedSHA256)
	}
	assertNoCollection(t, svc, c.ID)
}

// ---------------------------------------------------------------------------
// (b) Same logical size, but changed allocated blocks or mtime => not stable.
// ---------------------------------------------------------------------------

func TestMemoryWatch_AppearsInEvidenceAndMemoryScansWhileActive(t *testing.T) {
	svc, clock := newWatchTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("watch visibility", "")
	if err != nil {
		t.Fatal(err)
	}
	start := clock.Now()
	svc.memoryWatch.stat = (&scriptedWatchStat{seq: []watchTestStamp{
		{size: 8 << 20, mtime: start, blocks: 4096},
	}}).stat
	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: "/evidence/visible.raw", StableMinutes: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)

	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	foundCard := false
	for _, card := range cards {
		watch, ok := card["memory_watch"].(map[string]any)
		if !ok {
			continue
		}
		if watch["id"] == w.ID {
			foundCard = true
			if watch["phase"] != memoryWatchPhaseStableCheck {
				t.Fatalf("evidence watch phase = %v, want stable_check", watch["phase"])
			}
			if watch["path"] != "/evidence/visible.raw" {
				t.Fatalf("evidence watch path = %v", watch["path"])
			}
		}
	}
	if !foundCard {
		t.Fatalf("the active watch is absent from GET /evidence: %v", cards)
	}

	scans := memoryScanList(t, mux, c.ID)
	foundScan := false
	for _, scan := range scans {
		if scan["watch_id"] == w.ID && scan["kind"] == "memory_watch" {
			foundScan = true
		}
	}
	if !foundScan {
		t.Fatalf("the active watch is absent from GET /memory-scans: %v", scans)
	}
}

// A watch must not make a case undeletable. The watch table has no foreign
// key on purpose (DeleteCase's statement list is outside this change); a
// watch left behind by deletion is marked failed instead of being resumed.
func TestMemoryWatch_CaseDeletionIsNotBlockedByAnActiveWatch(t *testing.T) {
	svc, clock := newWatchTestService(t)
	c, err := svc.CreateCase("watch case deletion", "")
	if err != nil {
		t.Fatal(err)
	}
	start := clock.Now()
	svc.memoryWatch.stat = (&scriptedWatchStat{seq: []watchTestStamp{
		{size: 4 << 20, mtime: start, blocks: 1024},
	}}).stat
	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{Path: "/evidence/deleted-case.raw", StableMinutes: 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteCase(c.ID); err != nil {
		t.Fatalf("deleting a case with an active watch: %v", err)
	}
	stepMemoryWatch(t, svc, w.ID)
	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseFailed {
		t.Fatalf("watch of a deleted case = %q, want failed", got.Phase)
	}
}

func TestMemoryWatch_AllocationOrMtimeChangeResetsStability(t *testing.T) {
	svc, clock := newWatchTestService(t)
	c, err := svc.CreateCase("watch allocation", "")
	if err != nil {
		t.Fatal(err)
	}
	start := clock.Now()
	stat := &scriptedWatchStat{seq: []watchTestStamp{
		{size: 4 << 20, mtime: start, blocks: 1024},
		{size: 4 << 20, mtime: start, blocks: 2048},                      // logical size unchanged, allocation grew
		{size: 4 << 20, mtime: start, blocks: 2048},                      // now unchanged
		{size: 4 << 20, mtime: start.Add(2 * time.Minute), blocks: 2048}, // mtime moved
	}}
	svc.memoryWatch.stat = stat.stat

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: "/evidence/allocation.raw", StableMinutes: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID) // first observation

	clock.Advance(31 * time.Minute)
	stepMemoryWatch(t, svc, w.ID) // allocation changed: reset
	if got := readMemoryWatch(t, svc, w.ID); got.Phase != memoryWatchPhaseWaiting {
		t.Fatalf("phase = %q after allocation change, want %q", got.Phase, memoryWatchPhaseWaiting)
	}

	clock.Advance(1 * time.Minute)
	stepMemoryWatch(t, svc, w.ID) // unchanged: starts the window
	if got := readMemoryWatch(t, svc, w.ID); got.Phase != memoryWatchPhaseStableCheck {
		t.Fatalf("phase = %q after one unchanged observation, want %q", got.Phase, memoryWatchPhaseStableCheck)
	}

	clock.Advance(2 * time.Minute)
	stepMemoryWatch(t, svc, w.ID) // mtime changed: reset again
	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseWaiting {
		t.Fatalf("phase = %q after mtime change, want %q", got.Phase, memoryWatchPhaseWaiting)
	}
	if got.ObservedSHA256 != "" {
		t.Fatalf("the unstable file was hashed: %q", got.ObservedSHA256)
	}
	assertNoCollection(t, svc, c.ID)
}

// ---------------------------------------------------------------------------
// (c) Stable + matching hash => hashed once, catalogued, imported, analysed.
// ---------------------------------------------------------------------------

func TestMemoryWatch_StableAndMatchingHashIsIngestedAndAnalysed(t *testing.T) {
	svc, _ := newWatchTestService(t)
	c, err := svc.CreateCase("watch match", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 4<<20, [2]int64{0, 1 << 20})
	before, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(img)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := watchFileSHA256(t, img)
	wantMD5 := watchFileMD5(t, img)
	wantSHA1 := watchFileSHA1(t, img)

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 0, AutoAnalyze: boolPointer(true),
		// Deliberately padded and upper-cased: comparison must trim and
		// be case-insensitive.
		ExpectedSHA256: "  " + strings.ToUpper(wantSHA) + " ",
		ExpectedMD5:    wantMD5,
		ExpectedSHA1:   wantSHA1,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID) // first observation
	stepMemoryWatch(t, svc, w.ID) // stable window (0) met => hash + import + analyse

	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseDone {
		t.Fatalf("phase = %q (%s), want done", got.Phase, got.Message)
	}
	if got.HashStatus != memoryWatchHashVerified {
		t.Fatalf("hash_status = %q, want verified", got.HashStatus)
	}
	if got.ObservedSHA256 != wantSHA {
		t.Fatalf("observed SHA-256 = %q, want %q", got.ObservedSHA256, wantSHA)
	}
	if got.ObservedMD5 != wantMD5 || got.ObservedSHA1 != wantSHA1 {
		t.Fatalf("MD5/SHA-1 = %q/%q, want %q/%q (same single pass)", got.ObservedMD5, got.ObservedSHA1, wantMD5, wantSHA1)
	}
	if got.CollectionID == "" || got.SourceFileID == "" {
		t.Fatalf("watch did not record its collection/source: %+v", got)
	}

	col, err := svc.store.GetCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if col.ArchiveHash != wantSHA {
		t.Fatalf("collection archive_hash = %q, want %q", col.ArchiveHash, wantSHA)
	}
	sf, err := svc.store.GetSourceFile(got.SourceFileID)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileImported {
		t.Fatalf("source status = %q, want imported", sf.ImportStatus)
	}
	caze, err := svc.store.GetCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if caze.Status != model.CaseStatusAnalyzed {
		t.Fatalf("case status = %q, want analysed", caze.Status)
	}
	events, err := svc.store.ListEventsByCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("the imported memory collection produced no events")
	}

	// The source is evidence: it must be byte-identical and its mtime
	// unchanged. Reading may update atime only.
	after, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(img)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("the watched source file changed while it was analysed")
	}
	if !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
		t.Fatalf("the watched source mtime changed: %v -> %v", beforeInfo.ModTime(), afterInfo.ModTime())
	}
}

// ---------------------------------------------------------------------------
// (d) Mismatch => hash_mismatch with both values, no analysis.
// ---------------------------------------------------------------------------

func TestMemoryWatch_HashMismatchIsNotAnalysed(t *testing.T) {
	svc, _ := newWatchTestService(t)
	c, err := svc.CreateCase("watch mismatch", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})
	wrong := strings.Repeat("0", 64)

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 0, AutoAnalyze: boolPointer(true),
		ExpectedSHA256: wrong,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)
	stepMemoryWatch(t, svc, w.ID)

	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseHashMismatch {
		t.Fatalf("phase = %q (%s), want hash_mismatch", got.Phase, got.Message)
	}
	if got.HashStatus != memoryWatchHashMismatch {
		t.Fatalf("hash_status = %q, want mismatch", got.HashStatus)
	}
	if got.ExpectedSHA256 != wrong || got.ObservedSHA256 == "" || got.ObservedSHA256 == wrong {
		t.Fatalf("both hash values must be reported: expected %q, observed %q", got.ExpectedSHA256, got.ObservedSHA256)
	}
	if got.CollectionID != "" || got.SourceFileID != "" {
		t.Fatalf("a mismatched image was catalogued: %+v", got)
	}
	cols, err := svc.store.ListCollections(c.ID)
	if err != nil || len(cols) != 0 {
		t.Fatalf("collections = %d (err %v), want none", len(cols), err)
	}
	n, err := svc.store.CountEvents(c.ID)
	if err != nil || n != 0 {
		t.Fatalf("events = %d (err %v), want none", n, err)
	}
	caze, err := svc.store.GetCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if caze.Status == model.CaseStatusAnalyzed {
		t.Fatal("the case was analysed despite the hash mismatch")
	}
}

// analyze_on_mismatch opts in, and then every result must carry the warning.
func TestMemoryWatch_MismatchMayBeAnalysedButIsLabelled(t *testing.T) {
	svc, _ := newWatchTestService(t)
	c, err := svc.CreateCase("watch mismatch opted in", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})
	wrong := strings.Repeat("a", 64)

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 0, AutoAnalyze: boolPointer(true),
		ExpectedSHA256: wrong, AnalyzeOnMismatch: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)
	stepMemoryWatch(t, svc, w.ID)

	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseDone {
		t.Fatalf("phase = %q (%s), want done after opt-in analysis", got.Phase, got.Message)
	}
	if got.HashStatus != memoryWatchHashMismatch {
		t.Fatalf("hash_status = %q, want mismatch", got.HashStatus)
	}
	rep, ok := svc.loadMemoryReport(c.ID, got.CollectionID)
	if !ok {
		t.Fatal("no memory report")
	}
	if joined := strings.Join(rep.Notes, "\n"); !strings.Contains(joined, "does not match") {
		t.Fatalf("memory report does not label the mismatch: %v", rep.Notes)
	}
	events, err := svc.store.ListEventsByCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("no events")
	}
	for _, ev := range events {
		if ev.Extra["hash_status"] != memoryWatchHashMismatch {
			t.Fatalf("event %s is not labelled with the mismatch: extra=%v", ev.EventType, ev.Extra)
		}
	}
}

// ---------------------------------------------------------------------------
// (e) A server restart resumes the watch from its persisted state.
// ---------------------------------------------------------------------------

func TestMemoryWatch_RestartResumesFromPersistedState(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	files := casefiles.NewStore(filepath.Join(root, "files"))

	svc1 := newPermissiveService(db, files)
	clock := newWatchTestClock()
	svc1.memoryWatch.manual = true
	svc1.memoryWatch.now = clock.Now
	svc1.memoryWatch.jobPoll = time.Millisecond
	c, err := svc1.CreateCase("watch restart", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})
	want := watchFileSHA256(t, img)

	w, err := svc1.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 30, AutoAnalyze: boolPointer(true), ExpectedSHA256: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc1, w.ID) // first observation, persisted
	if got := readMemoryWatch(t, svc1, w.ID); got.StableSince == nil {
		t.Fatal("the first observation did not record a stable-since time")
	}

	// "Restart": a fresh Service over the same database and evidence tree.
	svc2 := newPermissiveService(db, files)
	svc2.memoryWatch.manual = true
	svc2.memoryWatch.now = clock.Now
	svc2.memoryWatch.jobPoll = time.Millisecond
	resumed, err := svc2.ResumeMemoryWatches(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if resumed != 1 {
		t.Fatalf("resumed %d watch(es), want 1", resumed)
	}

	clock.Advance(31 * time.Minute)
	stepMemoryWatch(t, svc2, w.ID)

	got := readMemoryWatch(t, svc2, w.ID)
	if got.Phase != memoryWatchPhaseDone {
		t.Fatalf("phase after restart = %q (%s), want done", got.Phase, got.Message)
	}
	cols, err := svc2.store.ListCollections(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cols) != 1 {
		t.Fatalf("collections after restart = %d, want exactly one (no duplicate ingest)", len(cols))
	}
	if cols[0].ArchiveHash != want {
		t.Fatalf("collection hash = %q, want %q", cols[0].ArchiveHash, want)
	}
}

// Re-running the ingest for the same bytes must adopt the existing
// collection rather than creating a second one.
func TestMemoryWatch_RepeatedIngestDoesNotDuplicateTheCollection(t *testing.T) {
	svc, clock := newWatchTestService(t)
	c, err := svc.CreateCase("watch idempotent", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})
	want := watchFileSHA256(t, img)
	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 0, AutoAnalyze: boolPointer(false), ExpectedSHA256: want,
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)
	stepMemoryWatch(t, svc, w.ID)
	first := readMemoryWatch(t, svc, w.ID)
	if first.CollectionID == "" {
		t.Fatalf("first ingest recorded no collection: %+v", first)
	}

	// Simulate the crash window: the collection exists, the watch forgot it.
	forgot := first
	forgot.CollectionID = ""
	forgot.SourceFileID = ""
	forgot.Phase = memoryWatchPhaseStableCheck
	stableSince := clock.Now().Add(-time.Hour)
	forgot.StableSince = &stableSince
	if err := svc.store.UpdateMemoryWatch(forgot); err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)
	again := readMemoryWatch(t, svc, w.ID)
	if again.CollectionID != first.CollectionID {
		t.Fatalf("re-ingest used collection %q, want the existing %q", again.CollectionID, first.CollectionID)
	}
	cols, err := svc.store.ListCollections(c.ID)
	if err != nil || len(cols) != 1 {
		t.Fatalf("collections = %d (err %v), want one", len(cols), err)
	}
}

// ---------------------------------------------------------------------------
// (f) No expected hash => hash_unverified, still analysed, labelled.
// ---------------------------------------------------------------------------

func TestMemoryWatch_NoExpectedHashIsUnverifiedAndLabelled(t *testing.T) {
	svc, _ := newWatchTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("watch unverified", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 2<<20, [2]int64{0, 1 << 20})
	want := watchFileSHA256(t, img)

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: img, StableMinutes: 0, AutoAnalyze: boolPointer(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID)
	stepMemoryWatch(t, svc, w.ID)

	got := readMemoryWatch(t, svc, w.ID)
	if got.Phase != memoryWatchPhaseDone {
		t.Fatalf("phase = %q (%s), want done", got.Phase, got.Message)
	}
	if got.HashStatus != memoryWatchHashUnverified {
		t.Fatalf("hash_status = %q, want unverified", got.HashStatus)
	}
	if got.ObservedSHA256 != want {
		t.Fatalf("observed SHA-256 = %q, want %q", got.ObservedSHA256, want)
	}
	rep, ok := svc.loadMemoryReport(c.ID, got.CollectionID)
	if !ok {
		t.Fatal("no memory report")
	}
	if joined := strings.Join(rep.Notes, "\n"); !strings.Contains(joined, "no expected hash") {
		t.Fatalf("memory report does not label the unverified identity: %v", rep.Notes)
	}
	events, err := svc.store.ListEventsByCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("no events")
	}
	for _, ev := range events {
		if ev.Extra["hash_status"] != memoryWatchHashUnverified {
			t.Fatalf("event %s is not labelled unverified: extra=%v", ev.EventType, ev.Extra)
		}
	}

	// The watch is a first-class entry in the memory-scans surface.
	scans := memoryScanList(t, mux, c.ID)
	found := false
	for _, s := range scans {
		if s["watch_id"] == w.ID {
			found = true
			if s["phase"] != memoryWatchPhaseDone {
				t.Fatalf("memory-scans watch phase = %v, want done", s["phase"])
			}
			if s["kind"] != "memory_watch" {
				t.Fatalf("memory-scans watch kind = %v", s["kind"])
			}
		}
	}
	if !found {
		t.Fatalf("watch %s is absent from GET /memory-scans: %v", w.ID, scans)
	}
}

// ---------------------------------------------------------------------------
// HTTP surface: required client header, validation, list, cancel.
// ---------------------------------------------------------------------------

func watchHTTP(t *testing.T, mux http.Handler, method, path, body string, client string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "127.0.0.1:8080"
	if client != "" {
		req.Header.Set(clientHeaderName, client)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestMemoryWatch_HTTPRequiresClientHeaderValidatesAndCancels(t *testing.T) {
	svc := newTestService(t)
	svc.memoryWatch.manual = true
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := NewRouter(svc, logger, testMaxUploadBytes, false)

	c, err := svc.CreateCase("watch api", "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image.raw")
	if err := os.WriteFile(path, []byte("not really a memory image"), 0o644); err != nil {
		t.Fatal(err)
	}
	create := func(body string) *httptest.ResponseRecorder {
		return watchHTTP(t, mux, "POST", "/api/cases/"+c.ID+"/memory-watch", body, "cli")
	}

	// No client header: refused before routing, exactly like every other
	// state-changing endpoint.
	if rec := watchHTTP(t, mux, "POST", "/api/cases/"+c.ID+"/memory-watch", `{"path":"`+path+`"}`, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("POST without %s: status %d, body %s", clientHeaderName, rec.Code, rec.Body.String())
	}

	// Bad hash material is a request error, not a watch that later fails.
	for _, body := range []string{
		`{}`,
		`{"path":""}`,
		`{"path":"` + path + `","expected_sha256":"abc"}`,
		`{"path":"` + path + `","expected_sha256":"` + strings.Repeat("z", 64) + `"}`,
		`{"path":"` + path + `","stable_minutes":-1}`,
	} {
		if rec := create(body); rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status %d, want 400 (%s)", body, rec.Code, rec.Body.String())
		}
	}

	rec := create(`{"path":"` + path + `"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status %d, body %s", rec.Code, rec.Body.String())
	}
	var created store.MemoryWatch
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Phase != memoryWatchPhaseWaiting {
		t.Fatalf("created watch = %+v", created)
	}
	if created.StableMinutes != 30 {
		t.Fatalf("default stable_minutes = %d, want 30", created.StableMinutes)
	}
	if !created.AutoAnalyze || created.AnalyzeOnMismatch {
		t.Fatalf("default flags = auto_analyze %v, analyze_on_mismatch %v", created.AutoAnalyze, created.AnalyzeOnMismatch)
	}

	// A second active watch for the same path would race itself.
	if rec := create(`{"path":"` + path + `"}`); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate watch status %d, want 409 (%s)", rec.Code, rec.Body.String())
	}

	var list []store.MemoryWatch
	if rec := watchHTTP(t, mux, "GET", "/api/cases/"+c.ID+"/memory-watch", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("list status %d", rec.Code)
	} else if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("list = %+v, want the one watch", list)
	}

	if rec := watchHTTP(t, mux, "DELETE", "/api/cases/"+c.ID+"/memory-watch/"+created.ID, "", "cli"); rec.Code != http.StatusOK {
		t.Fatalf("delete status %d, body %s", rec.Code, rec.Body.String())
	}
	got := readMemoryWatch(t, svc, created.ID)
	if got.Phase != memoryWatchPhaseCancelled {
		t.Fatalf("cancelled watch phase = %q", got.Phase)
	}
	if got.CancelledAt == nil {
		t.Fatal("cancelled watch has no cancellation time")
	}
}
