package api

import (
	"os"
	"testing"
	"time"

	"tracefall/internal/model"
)

// TestMemoryProgressReal_RealImageReportsLiveBytes runs the pending-progress
// path over the first two GiB of the real case image -- the same bounded view
// the existing real-memory test analyses. It is skipped unless
// TRACEFALL_REAL_MEMORY_RAW names the image, so no ordinary run touches
// evidence. Nothing is copied and nothing is written there.
//
// A 2 GiB view at the share's throughput takes tens of seconds: long enough
// that the pass is still running when the endpoint is first asked, which is
// exactly the state this feature exists for.
func TestMemoryProgressReal_RealImageReportsLiveBytes(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to the raw memory image to run the real progress check")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	window := realMemoryWindow
	if info.Size() < window {
		window = info.Size()
	}
	boundMemoryImageView(t, window)
	waitForMemoryScanGrace(t, 0)

	svc := newTestService(t)
	mux := routerFor(svc)
	c, err := svc.CreateCase("real progress "+time.Now().UTC().Format(time.RFC3339), "")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := svc.DiscoverEvidenceFromPath(c.ID, path)
	if err != nil {
		t.Fatalf("discovery over the first %d bytes: %v", window, err)
	}
	plan := res.Collection
	if plan.ArchiveHash != "" {
		t.Fatalf("the pass finished inside the (zero) grace period; the pending path was not exercised: %q", plan.ArchiveHash)
	}
	if cols, err := svc.store.ListCollections(c.ID); err != nil || len(cols) != 0 {
		t.Fatalf("a collection row exists before the hash: %v (err %v)", cols, err)
	}

	var samples []int64
	waitForCondition(t, 10*time.Minute, "two increasing live byte samples", func() bool {
		entry := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
		read := int64(numberField(t, entry, "bytes_read"))
		if read > 0 && (len(samples) == 0 || read > samples[len(samples)-1]) {
			samples = append(samples, read)
		}
		return len(samples) >= 2
	})
	if samples[1] <= samples[0] {
		t.Fatalf("bytes_read did not advance: %v", samples)
	}
	entry := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
	if got := stringField(t, entry, "path"); got != path {
		t.Errorf("scan path = %q, want %q", got, path)
	}
	if got := numberField(t, entry, "bytes_total"); got != float64(window) {
		t.Errorf("bytes_total = %v, want the offered view %d", got, window)
	}
	if got := numberField(t, entry, "bytes_per_second"); got <= 0 {
		t.Errorf("bytes_per_second = %v after measured reads, want > 0", got)
	}
	t.Logf("live progress while hashing: %d B then %d B of %d B (%.0f MB/s, eta %.0fs)",
		samples[0], samples[1], window,
		numberField(t, entry, "bytes_per_second")/1e6, numberField(t, entry, "eta_seconds"))

	var col model.Collection
	waitForCondition(t, 30*time.Minute, "the collection row with its hash", func() bool {
		cur, err := svc.store.GetCollection(plan.ID)
		if err == nil && cur.ArchiveHash != "" {
			col = cur
			return true
		}
		return false
	})
	if want := hashPrefix(t, path, window); col.ArchiveHash != want {
		t.Errorf("archive hash = %s, want the offered view's hash %s", col.ArchiveHash, want)
	}
	if col.SourceType != model.SourceTypeMemoryImage {
		t.Errorf("source type = %q", col.SourceType)
	}
	t.Logf("collection committed after %s with its hash; no empty-hash row was ever written", time.Since(start).Round(time.Second))

	cards := getJSON[[]map[string]any](t, mux, "/api/cases/"+c.ID+"/evidence")
	if len(cards) != 1 {
		t.Fatalf("evidence list after completion = %v", cards)
	}
	if _, pending := cards[0]["pending_scan"]; pending {
		t.Error("the completed collection is still a pending scan card")
	}
	final := scanEntryFor(t, memoryScanList(t, mux, c.ID), plan.ID)
	if got := stringField(t, final, "phase"); got != PhaseComplete {
		t.Errorf("final phase = %q", got)
	}
	if got := numberField(t, final, "bytes_read"); got != float64(window) {
		t.Errorf("final bytes_read = %v, want %d", got, window)
	}
}
