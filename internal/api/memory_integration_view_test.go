package api

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"testing"
	"time"

	"tracefall/internal/memory"
)

// boundMemoryImageView replaces the memory pipeline's image opener with one
// that offers only the first window bytes of the file, as a ReaderAt over that
// window. Nothing is copied and nothing is written; this is how a test can
// analyse a bounded part of a multi-terabyte evidence file without reading (or
// hashing) the whole thing.
func boundMemoryImageView(t *testing.T, window int64) {
	t.Helper()
	prev := openMemoryImage
	openMemoryImage = func(path string) (memoryImageView, error) {
		f, err := os.Open(path) // read-only
		if err != nil {
			return memoryImageView{}, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return memoryImageView{}, err
		}
		size := st.Size()
		if window > 0 && window < size {
			size = window
		}
		return memoryImageView{r: io.NewSectionReader(f, 0, size), size: size, close: f.Close}, nil
	}
	t.Cleanup(func() { openMemoryImage = prev })
}

// hashPrefix is the SHA-256 of the first n bytes of path, read independently
// of the pipeline.
func hashPrefix(t *testing.T, path string, n int64) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A bounded view must bound EVERYTHING: the coverage pass (hash, size, extent
// map), the native scan at import, and the import's coverage lookup. If any of
// them fell back to the whole file, the real-image test would either read 4.4
// TB or quietly analyse bytes it claimed not to.
func TestMemoryIntegration_AnalysisReadsOnlyTheOfferedView(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	const fileSize = int64(64) << 20
	// Data at 0-1 MiB and 8-9 MiB; the second range is outside the view.
	img := sparseMemoryImage(t, fileSize, [2]int64{0, 1 << 20}, [2]int64{8 << 20, 9 << 20})
	const window = int64(2) << 20
	boundMemoryImageView(t, window)

	svc := newTestService(t)
	sc := &fakeNativeScanner{name: "memscan@test"}
	svc.SetNativeScanner(sc)
	t.Cleanup(func() { svc.SetNativeScanner(nil) })

	c, err := svc.CreateCase("bounded view", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	col := res.Collection

	rep, ok := svc.loadMemoryReport(c.ID, col.ID)
	if !ok {
		t.Fatal("no memory report")
	}
	if rep.Coverage == nil || rep.Coverage.SizeBytes != window {
		t.Fatalf("coverage size = %+v, want the %d-byte view (not the %d-byte file)", rep.Coverage, window, fileSize)
	}
	if rep.Coverage.DataBytes != 1<<20 || rep.Coverage.ExtentCount != 1 {
		t.Errorf("coverage = %+v, want only the view's 1 MiB of data", rep.Coverage)
	}
	// The collection's identity is the view's hash. That is a property of
	// this test hook -- production hashes the file it was given -- and the
	// real-image test states it rather than pretending it is the file hash.
	if want := hashPrefix(t, img, window); col.ArchiveHash != want {
		t.Errorf("archive hash = %s, want the hash of the offered view %s", col.ArchiveHash, want)
	}
	if rep.ImageSize != fileSize {
		t.Errorf("report image size = %d, want the file size %d (the view is stated by coverage)", rep.ImageSize, fileSize)
	}

	ids, _ := svc.EvidenceFileIDs(c.ID, col.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, col.ID, ids); err != nil {
		t.Fatalf("import: %v", err)
	}
	if sc.size != window {
		t.Errorf("native scanner size = %d, want the offered view %d", sc.size, window)
	}
	if len(sc.extents) != 1 || sc.extents[0] != (memory.Extent{Off: 0, Len: 1 << 20}) {
		t.Errorf("native scanner extents = %+v, want only the view's data", sc.extents)
	}
}
