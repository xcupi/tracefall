package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func nestedMemoryDir(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	b, _ := json.Marshal(memDoc())
	if err := os.WriteFile(filepath.Join(dir, "host01.vmem"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("acquisition notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A crash dump is not a memory image: the extension alone is far too
	// common in a triage folder to hand to Volatility.
	if err := os.WriteFile(filepath.Join(dir, "app.dmp"), []byte("crash"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, "host01.vmem"
}

func TestMemory_AnImageInsideAFolderIsAnalysedAsItsOwnCollection(t *testing.T) {
	svc, c, _ := memFixture(t, memDoc(), "unused.vmem")
	dir, name := nestedMemoryDir(t)
	res, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.RelatedCollections) != 1 {
		t.Fatalf("related collections = %+v, want exactly the .vmem (not the .dmp)", res.RelatedCollections)
	}
	rc := res.RelatedCollections[0]
	if rc.Status != "discovered" || rc.CollectionID == "" || rc.Path != name {
		t.Fatalf("related = %+v", rc)
	}
	col, err := svc.store.GetCollection(rc.CollectionID)
	if err != nil || col.SourceType != model.SourceTypeMemoryImage || col.CaseID != c.ID {
		t.Fatalf("collection = %+v err=%v", col, err)
	}
	if cols, _ := svc.store.ListCollections(c.ID); len(cols) != 2 {
		t.Fatalf("case has %d collections, want folder + memory image", len(cols))
	}
}

func TestMemory_AFolderImageWithoutVolatilityIsRecordedAndSaysSo(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t) // no runner
	c, _ := svc.CreateCase("nested no vol", "")
	dir, name := nestedMemoryDir(t)
	res, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatalf("the folder itself must still be catalogued: %v", err)
	}
	// A memory image inside a folder is still evidence when Volatility is
	// absent: it gets its own collection and the note states the limit.
	if len(res.RelatedCollections) != 1 || res.RelatedCollections[0].Status != "discovered" ||
		res.RelatedCollections[0].Path != name || !strings.Contains(res.RelatedCollections[0].Note, "native analysis only") {
		t.Fatalf("related = %+v", res.RelatedCollections)
	}
	if cols, _ := svc.store.ListCollections(c.ID); len(cols) != 2 {
		t.Fatalf("case has %d collections, want the folder and its memory image", len(cols))
	}
}

func TestMemory_PipelineAnalysesAnImageFoundInsideAFolder(t *testing.T) {
	svc, c, _ := memFixture(t, memDoc(), "unused.vmem")
	svc.pipe.poll = 10 * time.Millisecond
	startWorker(t, svc)
	mux := routerFor(svc)
	dir, _ := nestedMemoryDir(t)
	_, job := enqueue(t, mux, c.ID, map[string]any{"local_path": dir})
	done := waitPipelineJob(t, mux, c.ID, job.ID)
	if done.Status != model.JobSucceeded || num(done.Result, "events") < 5 {
		t.Fatalf("job = %+v: the memory image in the folder produced no events", done)
	}
	evs, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.ArtifactType == model.ArtifactMemoryAnalysis {
			return
		}
	}
	t.Fatal("no memory-analysis event was imported")
}

func TestMemory_NestedDumpsNeedMemoryMagicAndSize(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "Mini010124.dmp")
	if err := os.WriteFile(small, append([]byte("PAGEDU64"), make([]byte, 4096)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if nestedMemoryCandidate(small, "Mini010124.dmp") {
		t.Fatal("a small kernel minidump must not be taken for a memory image")
	}
	named := filepath.Join(dir, "host.lime")
	if err := os.WriteFile(named, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !nestedMemoryCandidate(named, "host.lime") {
		t.Fatal("a memory-specific name is a candidate")
	}

	// Small .bin files (even with PAGEDU64 magic) must not be treated as full
	// nested memory dumps, while a 64 MiB+ raw .bin without container/PE magic
	// IS accepted as a nested raw memory image.
	smallBin := filepath.Join(dir, "small-crash.bin")
	if err := os.WriteFile(smallBin, append([]byte("PAGEDU64"), make([]byte, 4096)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if nestedMemoryCandidate(smallBin, "small-crash.bin") {
		t.Fatal("a small .bin crash dump must not be taken for a nested full memory image")
	}

	largePEBin := filepath.Join(dir, "large-pe.bin")
	if f, err := os.Create(largePEBin); err != nil {
		t.Fatal(err)
	} else {
		_, _ = f.Write([]byte("MZ\x90\x00"))
		_ = f.Truncate(minNestedDumpBytes)
		_ = f.Close()
	}
	if nestedMemoryCandidate(largePEBin, "large-pe.bin") {
		t.Fatal("a large PE .bin must not be taken for a nested memory image")
	}

	largeRawBin := filepath.Join(dir, "ram.bin")
	if f, err := os.Create(largeRawBin); err != nil {
		t.Fatal(err)
	} else {
		_ = f.Truncate(minNestedDumpBytes)
		_ = f.Close()
	}
	if !nestedMemoryCandidate(largeRawBin, "ram.bin") {
		t.Fatal("a 64 MiB+ raw .bin without container/PE magic should be a nested memory candidate")
	}
}

func TestMemoryNested_HeaderlessRawDumpAcceptedWhileZipAndDiskMBRRejected(t *testing.T) {
	dir := t.TempDir()

	// 1. Small headerless .raw (< 64 MiB) must still be rejected.
	smallRaw := filepath.Join(dir, "small.raw")
	if err := os.WriteFile(smallRaw, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if nestedMemoryCandidate(smallRaw, "small.raw") {
		t.Fatal("a small .raw file must not be treated as a nested physical memory dump")
	}

	// 2. Large headerless .raw (page 0 all zeros, >= minNestedDumpBytes) must be accepted.
	largeRaw := filepath.Join(dir, "memdump.raw")
	if f, err := os.Create(largeRaw); err != nil {
		t.Fatal(err)
	} else {
		if err := f.Truncate(minNestedDumpBytes); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()
	}
	if !nestedMemoryCandidate(largeRaw, "memdump.raw") {
		t.Fatal("a 64 MiB+ headerless physical RAM .raw dump should be accepted as a nested memory candidate")
	}

	// 3. Large .raw carrying ZIP magic must be rejected.
	zipRaw := filepath.Join(dir, "archive.raw")
	if f, err := os.Create(zipRaw); err != nil {
		t.Fatal(err)
	} else {
		_, _ = f.Write([]byte("PK\x03\x04"))
		_ = f.Truncate(minNestedDumpBytes)
		_ = f.Close()
	}
	if nestedMemoryCandidate(zipRaw, "archive.raw") {
		t.Fatal("a .raw file carrying ZIP magic must not be treated as a memory image")
	}

	// 4. Large .raw carrying a valid MBR disk partition table must be rejected.
	mbrRaw := filepath.Join(dir, "disk.raw")
	if f, err := os.Create(mbrRaw); err != nil {
		t.Fatal(err)
	} else {
		var mbr [512]byte
		// Partition 1 entry at offset 446: NTFS (0x07), start LBA 2048, size 65536 sectors.
		mbr[446+4] = 0x07
		mbr[446+8] = 0x00
		mbr[446+9] = 0x08
		mbr[446+12] = 0x00
		mbr[446+13] = 0x00
		mbr[446+14] = 0x01
		mbr[510] = 0x55
		mbr[511] = 0xaa
		if _, err := f.Write(mbr[:]); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Truncate(minNestedDumpBytes); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()
	}
	if !sniffDiskImage(mbrRaw) {
		t.Fatal("synthetic MBR fixture was not recognized by sniffDiskImage")
	}
	if nestedMemoryCandidate(mbrRaw, "disk.raw") {
		t.Fatal("a .raw file containing an MBR disk partition table must not be treated as a memory image")
	}
}

func TestMemory_ResumedPipelineFindsTheNestedImageFromTheCase(t *testing.T) {
	svc, c, _ := memFixture(t, memDoc(), "unused.vmem")
	dir, name := nestedMemoryDir(t)
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatal(err)
	}
	got := svc.nestedMemoryCollections(c.ID, dir)
	if len(got) != 1 || got[0].Path != name || got[0].CollectionID == "" {
		t.Fatalf("nested collections from the case = %+v", got)
	}
	if other := svc.nestedMemoryCollections(c.ID, t.TempDir()); len(other) != 0 {
		t.Fatalf("an unrelated folder must find nothing: %+v", other)
	}
}
