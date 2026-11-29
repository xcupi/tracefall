package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

// A memory image from a server is mostly zeros. These tests build that shape
// with truncate + a few written ranges, so an 8 GiB image costs the test the
// data bytes and not the image size.

// sparseMemoryImage writes an image of size bytes with data in the given
// [off, off+len) ranges. Every other byte reads as zero.
func sparseMemoryImage(t *testing.T, size int64, ranges ...[2]int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "host.vmem")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1<<20)
	for i := range block {
		block[i] = 0x4D
	}
	for _, r := range ranges {
		for off := r[0]; off < r[1]; off += int64(len(block)) {
			n := r[1] - off
			if n > int64(len(block)) {
				n = int64(len(block))
			}
			if _, err := f.WriteAt(block[:n], off); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// ordinaryFileHash is the SHA-256 of an ordinary whole-file read: the value
// the collection must record, because discovery's one pass may not hash
// anything less than the whole image.
func ordinaryFileHash(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// waitForMemoryScanGrace makes discovery wait for a whole scan, so a test
// that asserts the final coverage does not race the background job.
func waitForMemoryScanGrace(t *testing.T, d time.Duration) {
	t.Helper()
	old := memoryScanGrace
	memoryScanGrace = d
	t.Cleanup(func() {
		memoryScanGrace = old
		forgetMemoryScans()
	})
}

func forgetMemoryScans() {
	memoryScans.Lock()
	memoryScans.byCollection = map[string]*memoryScanJob{}
	memoryScans.Unlock()
}

// fakeNativeScanner stands in for internal/memscan. It proves the contract:
// the extents it is handed, the events it emits, and the report it returns
// all reach the collection unchanged.
type fakeNativeScanner struct {
	name    string
	events  []model.Event
	err     error
	extents []memory.Extent
	size    int64
	emitted int
}

func (f *fakeNativeScanner) Name() string { return f.name }

func (f *fakeNativeScanner) Scan(ctx context.Context, img io.ReaderAt, size int64, extents []memory.Extent, emit memory.NativeEmit) (memory.NativeReport, error) {
	f.extents = append([]memory.Extent(nil), extents...)
	f.size = size
	rep := memory.NativeReport{Scanner: f.name, Counts: map[string]int{}, Capped: map[string]bool{}}
	for _, e := range extents {
		rep.Scanned += e.Len
	}
	rep.Skipped = size - rep.Scanned
	for _, ev := range f.events {
		if err := emit(ev); err != nil {
			return rep, err
		}
		f.emitted++
		rep.Counts[ev.EventType]++
	}
	if f.err != nil {
		return rep, f.err
	}
	return rep, nil
}

func TestMemoryCoverage_DiscoveryMapsTheDataRangesAndHashesInOnePass(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t) // no Volatility: the native-only discovery path
	c, err := svc.CreateCase("coverage", "")
	if err != nil {
		t.Fatal(err)
	}
	const size = int64(8) << 30
	img := sparseMemoryImage(t, size, [2]int64{0, 1 << 30}, [2]int64{4 << 30, 4<<30 + 512<<20})

	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	col := res.Collection
	if col.ArchiveHash != ordinaryFileHash(t, img) {
		t.Error("the collection hash is not the SHA-256 of an ordinary read of the image")
	}
	if len(col.IntegritySHA512) != 128 {
		t.Errorf("integrity sha512 = %q", col.IntegritySHA512)
	}

	rep, ok := svc.loadMemoryReport(c.ID, col.ID)
	if !ok {
		t.Fatal("no memory report was written")
	}
	if rep.Coverage == nil || rep.Coverage.ScanStatus != "complete" {
		t.Fatalf("coverage = %+v", rep.Coverage)
	}
	if rep.Coverage.SizeBytes != size || rep.Coverage.ExtentCount != 2 || rep.Coverage.Granularity != memory.DefaultGranularity {
		t.Errorf("coverage summary = %+v", rep.Coverage)
	}
	if want := int64(1)<<30 + 512<<20; rep.Coverage.DataBytes != want {
		t.Errorf("data bytes = %d, want the two data ranges (%d)", rep.Coverage.DataBytes, want)
	}
	if rep.Coverage.LastDataEnd != 4<<30+512<<20 {
		t.Errorf("last data end = %d", rep.Coverage.LastDataEnd)
	}
	if rep.CoverageWarning == "" {
		t.Error("an image whose data stops 3.5 GiB before its end must carry a coverage warning")
	}
	if !strings.Contains(rep.CoverageWarning, "limited to") {
		t.Errorf("warning = %q, want it to say what the analysis is limited to", rep.CoverageWarning)
	}
	if !containsString(rep.Notes, coverageWarningNote(memory.Coverage{Size: size, DataBytes: rep.Coverage.DataBytes, Warning: rep.CoverageWarning})) {
		t.Errorf("the warning is not repeated in the report's notes: %v", rep.Notes)
	}

	// The map itself is on disk, per collection, and says exactly which
	// blocks hold data.
	raw, err := os.ReadFile(filepath.Join(svc.files.CollectionDir(c.ID, col.ID), memoryExtentsName))
	if err != nil {
		t.Fatalf("no extent map on disk: %v", err)
	}
	var em memoryExtentMap
	if err := json.Unmarshal(raw, &em); err != nil {
		t.Fatal(err)
	}
	if em.Schema != memoryExtentsSchema || em.Size != size || len(em.Extents) != 2 {
		t.Fatalf("extent map = %+v", em)
	}
	if em.Extents[0] != (memory.Extent{Off: 0, Len: 1 << 30}) {
		t.Errorf("first extent = %+v", em.Extents[0])
	}
	if em.Extents[1].Off != 4<<30 || em.Extents[1].Len != 512<<20 {
		t.Errorf("second extent = %+v", em.Extents[1])
	}

	// The pass is a job, and its progress counts bytes actually read.
	p, ok := svc.MemoryScanProgress(col.ID)
	if !ok || !p.Done || p.BytesRead != size || p.BytesTotal != size || p.Percent != 100 {
		t.Errorf("scan progress = %+v (reported %v)", p, ok)
	}
}

func TestMemoryCoverage_IdentifySymbolFailureIsRecordedAsNativeOnlyNotRefused(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	doc := map[string]any{"windows.info.Info": map[string]any{"__error": "Unable to validate the plugin requirements: ['plugins.Info.kernel.layer_name', 'plugins.Info.kernel.symbol_table_name']"}}
	svc, c, img := memFixture(t, doc, "host.vmem")
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatalf("discovery refused an image Volatility could not identify: %v", err)
	}
	col := res.Collection
	if col.SourceType != model.SourceTypeMemoryImage || col.ArchiveHash == "" {
		t.Fatalf("collection = %+v", col)
	}
	rep, ok := svc.loadMemoryReport(c.ID, col.ID)
	if !ok {
		t.Fatal("no memory report")
	}
	if rep.AnalysisMode != memoryModeNativeOnly {
		t.Errorf("analysis mode = %q, want %q", rep.AnalysisMode, memoryModeNativeOnly)
	}
	if !strings.Contains(rep.AnalysisReason, "symbol table") {
		t.Errorf("the reason does not name the symbol table problem: %q", rep.AnalysisReason)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "WITHOUT Volatility") {
		t.Errorf("the report does not say Volatility did not run: %v", rep.Notes)
	}
	if cols, _ := svc.store.ListCollections(c.ID); len(cols) != 1 {
		t.Errorf("%d collections, want the image recorded", len(cols))
	}
}

func TestMemoryCoverage_ImportRunsTheNativeScannerOnTheExtents(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	sc := &fakeNativeScanner{name: "memscan@test", events: []model.Event{
		{EventType: memory.EventMemoryStringIndicator, CommandLine: "powershell -enc SQBFAFgA", Extra: map[string]string{"physical_offset": "1073741824"}},
		{EventType: memory.EventMemoryCommandFragment, CommandLine: "whoami /priv", Extra: map[string]string{"physical_offset": "4294967296"}},
	}}
	svc.SetNativeScanner(sc)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	c, _ := svc.CreateCase("native import", "")
	const size = int64(8) << 30
	img := sparseMemoryImage(t, size, [2]int64{0, 1 << 30}, [2]int64{4 << 30, 4<<30 + 512<<20})

	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if len(ids) != 1 {
		t.Fatalf("catalog holds %d files", len(ids))
	}
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatalf("import: %v", err)
	}

	// The scanner was handed exactly the data ranges and the image size.
	if len(sc.extents) != 2 || sc.extents[0] != (memory.Extent{Off: 0, Len: 1 << 30}) {
		t.Fatalf("scanner extents = %+v", sc.extents)
	}
	if sc.size != size {
		t.Errorf("scanner size = %d, want %d", sc.size, size)
	}

	events, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	var coverage, indicator, fragment bool
	for _, e := range events {
		switch e.EventType {
		case memory.EventMemoryImageCoverage:
			coverage = true
			if e.ArtifactType != model.ArtifactMemoryAnalysis {
				t.Errorf("coverage event artifact = %q", e.ArtifactType)
			}
			if e.Extra["data_bytes"] != "1610612736" {
				t.Errorf("coverage event data_bytes = %q", e.Extra["data_bytes"])
			}
			if e.Extra["coverage_warning"] == "" {
				t.Error("the coverage event does not carry the warning")
			}
		case memory.EventMemoryStringIndicator:
			indicator = e.Extra["physical_offset"] == "1073741824"
			if e.ArtifactType != model.ArtifactMemoryAnalysis || e.Extra["native_scanner"] != "memscan@test" {
				t.Errorf("native event provenance = %+v", e)
			}
			if e.Extra["timestamp_basis"] != "memory_snapshot" {
				t.Errorf("timestamp basis = %q", e.Extra["timestamp_basis"])
			}
			if e.Timestamp.IsZero() {
				t.Error("the event is undated although the collection records a time")
			}
		case memory.EventMemoryCommandFragment:
			fragment = e.CommandLine == "whoami /priv"
		}
	}
	if !coverage || !indicator || !fragment {
		t.Errorf("coverage=%v indicator=%v fragment=%v", coverage, indicator, fragment)
	}

	rep, _ := svc.loadMemoryReport(c.ID, res.Collection.ID)
	if rep.Native == nil || rep.Native.Scanner != "memscan@test" || rep.Native.Scanned != 1610612736 {
		t.Fatalf("native report = %+v", rep.Native)
	}
	if rep.Native.Skipped != size-1610612736 {
		t.Errorf("skipped = %d, want the zero bytes", rep.Native.Skipped)
	}
	if rep.Native.Counts[memory.EventMemoryStringIndicator] != 1 {
		t.Errorf("counts = %+v", rep.Native.Counts)
	}
	if rep.AnalysisMode != memoryModeNativeOnly {
		t.Errorf("analysis mode = %q", rep.AnalysisMode)
	}
}

func TestMemoryCoverage_WithoutAScannerTheCoverageEventIsStillProduced(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	c, _ := svc.CreateCase("no scanner", "")
	img := sparseMemoryImage(t, 8<<20, [2]int64{0, 1 << 20})
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatal(err)
	}
	events, _ := svc.store.ListEvents(c.ID)
	var found bool
	for _, e := range events {
		if e.EventType == memory.EventMemoryImageCoverage {
			found = true
		}
	}
	if !found {
		t.Fatal("no memory_image_coverage event although the image was mapped")
	}
	rep, _ := svc.loadMemoryReport(c.ID, res.Collection.ID)
	if rep.Native != nil {
		t.Errorf("a native report exists although no scanner is registered: %+v", rep.Native)
	}
}

func TestMemoryCoverage_VolatilityAndNativeBothRanAndBothAreRecorded(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc, c, img := memFixture(t, memDoc(), "host.vmem")
	sc := &fakeNativeScanner{name: "memscan@test", events: []model.Event{
		{EventType: memory.EventMemoryPEHeader, FilePath: `C:\Windows\System32\evil.exe`},
	}}
	svc.SetNativeScanner(sc)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := svc.loadMemoryReport(c.ID, res.Collection.ID)
	if rep.AnalysisMode != memoryModeVolatility {
		t.Fatalf("discovery mode = %q", rep.AnalysisMode)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatal(err)
	}
	rep, _ = svc.loadMemoryReport(c.ID, res.Collection.ID)
	if rep.AnalysisMode != memoryModeBoth {
		t.Errorf("analysis mode after import = %q, want %q", rep.AnalysisMode, memoryModeBoth)
	}
	if rep.Native == nil || rep.Native.Scanner != "memscan@test" || len(sc.extents) == 0 {
		t.Errorf("native pass not recorded: %+v (extents %+v)", rep.Native, sc.extents)
	}
	events, _ := svc.store.ListEvents(c.ID)
	var snapshot, pe, coverage bool
	for _, e := range events {
		switch e.EventType {
		case model.EventMemorySnapshot:
			snapshot = true
		case memory.EventMemoryPEHeader:
			pe = true
		case memory.EventMemoryImageCoverage:
			coverage = true
		}
	}
	if !snapshot || !pe || !coverage {
		t.Errorf("snapshot=%v pe=%v coverage=%v, want both analyses and the coverage row", snapshot, pe, coverage)
	}
}

func TestMemoryCoverage_APendingScanFinishesInTheBackground(t *testing.T) {
	waitForMemoryScanGrace(t, 0) // answer at once; the pass continues as a job
	svc := newTestService(t)
	c, _ := svc.CreateCase("pending scan", "")
	img := sparseMemoryImage(t, 512<<20, [2]int64{0, 64 << 20}, [2]int64{448 << 20, 512 << 20})

	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	col := res.Collection
	rep, _ := svc.loadMemoryReport(c.ID, col.ID)
	if rep.Coverage == nil || rep.Coverage.ScanStatus != "pending" {
		t.Fatalf("a request that outran its scan must say so: %+v", rep.Coverage)
	}
	if col.ArchiveHash != "" {
		t.Errorf("a hash was recorded before it was computed: %q", col.ArchiveHash)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		rep, _ = svc.loadMemoryReport(c.ID, col.ID)
		cur, err := svc.store.GetCollection(col.ID)
		if err == nil && rep.Coverage != nil && rep.Coverage.ScanStatus == "complete" && cur.ArchiveHash != "" {
			if cur.ArchiveHash != ordinaryFileHash(t, img) {
				t.Errorf("the hash filled in by the job is not the image's hash")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the background scan never completed: coverage %+v hash %q", rep.Coverage, cur.ArchiveHash)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rep.CoverageWarning != "" {
		t.Errorf("an image whose data reaches its end was warned about: %q", rep.CoverageWarning)
	}
}

func TestMemoryCoverage_TheExtentMapIsRebuiltAtImportIfItIsMissing(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	sc := &fakeNativeScanner{name: "memscan@test"}
	svc.SetNativeScanner(sc)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	c, _ := svc.CreateCase("rebuild", "")
	img := sparseMemoryImage(t, 64<<20, [2]int64{0, 1 << 20}, [2]int64{32 << 20, 33 << 20})
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	// Losing the map must not lose the scan: the import measures it again.
	if err := os.Remove(filepath.Join(svc.files.CollectionDir(c.ID, res.Collection.ID), memoryExtentsName)); err != nil {
		t.Fatal(err)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatal(err)
	}
	if len(sc.extents) != 2 || sc.extents[0].Off != 0 || sc.extents[1].Off != 32<<20 {
		t.Fatalf("extents passed to the scanner = %+v", sc.extents)
	}
	if _, err := os.Stat(filepath.Join(svc.files.CollectionDir(c.ID, res.Collection.ID), memoryExtentsName)); err != nil {
		t.Errorf("the map was not rewritten: %v", err)
	}
}

func TestMemoryCoverage_HTTPDiscoveryWithoutVolatilityStillRecordsTheImage(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	mux := routerFor(svc)
	c := mustCreateCase(t, mux, "http memory")
	img := sparseMemoryImage(t, 4<<20, [2]int64{0, 1 << 20})
	body, _ := json.Marshal(map[string]string{"path": img})
	rec := do(t, mux, http.MethodPost, "/api/cases/"+c.ID+"/ingest", body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var res DiscoverResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Collection.SourceType != model.SourceTypeMemoryImage || res.Collection.ID == "" {
		t.Fatalf("collection = %+v", res.Collection)
	}
	rep, ok := svc.loadMemoryReport(c.ID, res.Collection.ID)
	if !ok || rep.AnalysisMode != memoryModeNativeOnly {
		t.Fatalf("report = %+v (found %v)", rep, ok)
	}
}

func TestMemoryCoverage_AScannerFailureKeepsTheEventsItDidEmit(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	sc := &fakeNativeScanner{name: "memscan@test", err: errors.New("the scan stopped at byte 4096"), events: []model.Event{
		{EventType: memory.EventMemoryEvtxRecord, Provider: "Security", EventID: 4624},
	}}
	svc.SetNativeScanner(sc)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	c, _ := svc.CreateCase("scanner failure", "")
	img := sparseMemoryImage(t, 8<<20, [2]int64{0, 1 << 20})
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatalf("a scanner that failed part way must not fail the import: %v", err)
	}
	events, _ := svc.store.ListEvents(c.ID)
	var evtx bool
	for _, e := range events {
		if e.EventType == memory.EventMemoryEvtxRecord {
			evtx = true
		}
	}
	if !evtx {
		t.Error("the evtx record the scanner emitted before failing was dropped")
	}
	rep, _ := svc.loadMemoryReport(c.ID, res.Collection.ID)
	if rep.Native == nil || !strings.Contains(strings.Join(rep.Native.Notes, " "), "did not complete") {
		t.Errorf("the report does not say the scan was incomplete: %+v", rep.Native)
	}
}

var _ = bytes.MinRead
