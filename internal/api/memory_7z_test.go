package api

// The API layer's memory pipeline must treat a Copy-mode 7z archive as the
// raw image it holds: coverage, the native scan, the catalog entry and the
// watch's hash all read the entry's bytes, and nothing is written beside the
// archive.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory/sevenzip"
	"tracefall/internal/memory/sevenzip/sevenziptest"
	"tracefall/internal/model"
)

func apiImage(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i%251) + 1 // non-zero, so the extent map is not empty
	}
	return b
}

func apiArchive(t *testing.T, data []byte, volumes int) string {
	t.Helper()
	dir := t.TempDir()
	files := []sevenziptest.File{{Name: "API-Memory.raw", Data: data}}
	if volumes <= 1 {
		p, err := sevenziptest.Write(dir, "API-Memory.7z", files)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, err := sevenziptest.WriteSplit(dir, "API-Memory.7z", files, (len(data)+volumes-1)/volumes+2048)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenMemoryImageOpensAnArchiveAsTheImage(t *testing.T) {
	data := apiImage(512 << 10)
	arch := apiArchive(t, data, 1)
	view, err := openMemoryImage(arch)
	if err != nil {
		t.Fatalf("openMemoryImage: %v", err)
	}
	defer view.close()
	if view.size != int64(len(data)) {
		t.Fatalf("view size = %d, want the entry's %d bytes", view.size, len(data))
	}
	if view.img == nil || view.img.Archive == nil || view.img.Archive.Entry != "API-Memory.raw" {
		t.Fatalf("view does not describe the archive: %+v", view.img)
	}
	buf := make([]byte, 32)
	if _, err := view.r.ReadAt(buf, int64(len(data)-32)); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(data[len(data)-32:]) {
		t.Fatal("the last bytes of the image differ")
	}
}

func TestBeginMemoryScanOverAnArchiveHashesTheEntry(t *testing.T) {
	svc := newTestService(t)
	data := apiImage(1 << 20)
	arch := apiArchive(t, data, 3)

	scan := svc.beginMemoryScan("case-1", "col-1", arch)
	if !scan.waitFor(-1) {
		t.Fatal("the scan did not finish")
	}
	cov, err, done := scan.result()
	if !done || err != nil {
		t.Fatalf("scan result: done %v err %v", done, err)
	}
	want := sha256.Sum256(data)
	if cov.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("scan hash = %s, want sha256(raw) %s", cov.SHA256, hex.EncodeToString(want[:]))
	}
	if cov.Size != int64(len(data)) {
		t.Fatalf("scan size = %d, want %d", cov.Size, len(data))
	}
	if cov.Archive == nil || !cov.Archive.CRC32Verified || cov.Archive.Volumes < 3 {
		t.Fatalf("archive record = %+v", cov.Archive)
	}
}

func TestSniffMemoryImageAcceptsACopyArchive(t *testing.T) {
	one := apiArchive(t, apiImage(4096), 1)
	if !sniffMemoryImage(one, one) {
		t.Fatal("a single-file Copy archive was not recognised as a memory image")
	}
	dir := t.TempDir()
	two, err := sevenziptest.Write(dir, "two.7z", []sevenziptest.File{
		{Name: "a.raw", Data: apiImage(10)}, {Name: "b.raw", Data: apiImage(10)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sniffMemoryImage(two, two) {
		t.Fatal("a two-file archive was accepted as a memory image")
	}
	raw := filepath.Join(t.TempDir(), "mem.raw")
	if err := os.WriteFile(raw, apiImage(10), 0o644); err != nil {
		t.Fatal(err)
	}
	if !sniffMemoryImage(raw, raw) {
		t.Fatal("a .raw file is no longer recognised")
	}
}

func TestStatWatchTargetSumsTheVolumes(t *testing.T) {
	data := apiImage(200 << 10)
	first := apiArchive(t, data, 3)
	vols, err := sevenzip.VolumePaths(first)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := statWatchTarget(first)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	var latest time.Time
	for _, p := range vols {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		total += st.Size()
		if st.ModTime().After(latest) {
			latest = st.ModTime()
		}
	}
	if stamp.size != total {
		t.Fatalf("watch size = %d, want the summed volumes %d", stamp.size, total)
	}
	if !stamp.mtime.Equal(latest) {
		t.Fatalf("watch mtime = %v, want the latest volume's %v", stamp.mtime, latest)
	}
	// A gap in the numbering is a missing volume: the set cannot be a
	// complete archive, and the stamp must say so rather than treat the
	// remaining files as a stable one.
	if err := os.Remove(vols[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := statWatchTarget(first); err == nil {
		t.Fatal("a split archive with a missing middle volume was stamped as complete")
	}
}

func TestMemoryWatchHashesAnArchiveImage(t *testing.T) {
	svc, _ := newWatchTestService(t)
	c, err := svc.CreateCase("watch archive", "")
	if err != nil {
		t.Fatal(err)
	}
	data := apiImage(1 << 20)
	arch := apiArchive(t, data, 1)
	before := apiDirState(t, filepath.Dir(arch))

	w, err := svc.CreateMemoryWatch(c.ID, MemoryWatchRequest{
		Path: arch, StableMinutes: 0, AutoAnalyze: boolPointer(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	stepMemoryWatch(t, svc, w.ID) // observes and starts the window
	stepMemoryWatch(t, svc, w.ID) // window elapsed, opens and hashes

	got := readMemoryWatch(t, svc, w.ID)
	want := sha256.Sum256(data)
	if got.ObservedSHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("observed SHA-256 = %q, want sha256(raw) %s", got.ObservedSHA256, hex.EncodeToString(want[:]))
	}
	if got.HashStatus != memoryWatchHashUnverified {
		t.Fatalf("hash status = %q, want unverified (no expected hash was supplied)", got.HashStatus)
	}
	if got.BytesTotal != int64(len(data)) {
		t.Fatalf("bytes total = %d, want the entry's %d bytes (not the archive's)", got.BytesTotal, len(data))
	}
	if after := apiDirState(t, filepath.Dir(arch)); !sameDirState(before, after) {
		t.Fatalf("the directory beside the archive changed: %v -> %v", before, after)
	}
	if got.CollectionID == "" || got.SourceFileID == "" {
		t.Fatalf("the stable archive was not catalogued: %+v", got)
	}
	rep, ok := svc.loadMemoryReport(c.ID, got.CollectionID)
	if !ok {
		t.Fatal("no memory.json for the catalogued archive")
	}
	if rep.ImageSize != int64(len(data)) {
		t.Fatalf("report image size = %d, want the entry's %d", rep.ImageSize, len(data))
	}
	if rep.Archive == nil || rep.Archive.Volumes != 1 {
		t.Fatalf("report does not record the archive: %+v", rep.Archive)
	}
	if !strings.Contains(strings.Join(rep.Notes, " "), "archive") {
		t.Fatalf("the report's notes do not mention the archive: %v", rep.Notes)
	}
}

func apiDirState(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		st, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e.Name()+"/"+st.ModTime().UTC().String())
	}
	sort.Strings(out)
	return out
}

func sameDirState(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The archive path is the image: the collection's coverage must not be
// measured against the container's size.
func TestCatalogMemoryImageUsesTheEntrySize(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("catalog archive", "")
	if err != nil {
		t.Fatal(err)
	}
	data := apiImage(300 << 10)
	arch := apiArchive(t, data, 1)
	collectionID := "col-archive"
	collection := model.Collection{
		ID: collectionID, CaseID: c.ID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeMemoryImage, OriginalFilename: arch,
		EvidenceDirectory: svc.files.EvidenceDir(c.ID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}
	if err := svc.files.EnsureCollectionDir(c.ID, collectionID); err != nil {
		t.Fatal(err)
	}
	scan := svc.beginMemoryScan(c.ID, collectionID, arch)
	if !scan.waitFor(-1) {
		t.Fatal("scan did not finish")
	}
	_, rep, err := svc.catalogMemoryImage(c.ID, collection, arch, scan)
	if err != nil {
		t.Fatalf("catalogMemoryImage: %v", err)
	}
	if rep.ImageSize != int64(len(data)) || rep.ImageName != "API-Memory.raw" {
		t.Fatalf("report = %s (%d bytes), want the entry", rep.ImageName, rep.ImageSize)
	}
	if rep.Archive == nil || !rep.Archive.CRC32Verified {
		t.Fatalf("report archive = %+v", rep.Archive)
	}
}
