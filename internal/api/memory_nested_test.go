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
