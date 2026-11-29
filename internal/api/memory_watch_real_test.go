package api

// Real-path test for the durable watch. It is skipped unless the operator
// points TRACEFALL_WATCH_REAL_COPY at a SMALL LOCAL COPY of a memory image
// (for example `head -c 67108864 nc-mem-first10GiB.raw > /tmp/copy.raw`).
//
// It must never be pointed at the acquisition share: the test reads the whole
// file to hash it, and this repository never touches original evidence. The
// expected key is named COPY for that reason.

import (
	"os"
	"testing"
)

func TestMemoryWatch_RealLocalCopy(t *testing.T) {
	path := os.Getenv("TRACEFALL_WATCH_REAL_COPY")
	if path == "" {
		t.Skip("set TRACEFALL_WATCH_REAL_COPY to a small local copy of a memory image to run")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() == 0 || info.IsDir() {
		t.Fatalf("%s is not a non-empty regular file", path)
	}

	svc, _ := newWatchTestService(t)
	c, err := svc.CreateCase("watch real copy", "")
	if err != nil {
		t.Fatal(err)
	}
	want := watchFileSHA256(t, path)
	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: path, StableMinutes: 0, AutoAnalyze: boolPointer(true), ExpectedSHA256: want,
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
	if got.HashStatus != memoryWatchHashVerified || got.ObservedSHA256 != want {
		t.Fatalf("hash verification = %q/%q, want verified/%q", got.HashStatus, got.ObservedSHA256, want)
	}
	col, err := svc.store.GetCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if col.ArchiveHash != want {
		t.Fatalf("collection hash = %q, want %q", col.ArchiveHash, want)
	}
	if col.FileCount != 1 {
		t.Fatalf("collection files = %d, want the one memory-analysis source", col.FileCount)
	}
	events, err := svc.store.ListEventsByCollection(got.CollectionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("no events were produced from the real copy")
	}
}
