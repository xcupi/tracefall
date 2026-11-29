package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

// A real case (redacted): hundreds of sources on one host ended "failed" and
// the job reported only a count. Nothing persisted why, so after the job the
// analyst could not tell an unconfigured optional reader (intact .xel files)
// from damaged evidence. The category and sanitized message must survive the
// job, on the source and in the pipeline result.
func TestPipelinePersistsWhyEachSourceFailed(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("failure reasons persist", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	logs := filepath.Join(root, "Windows", "System32", "winevt", "Logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "Empty.evtx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	garbage := make([]byte, 70000)
	copy(garbage, "ElfFile\x00")
	for i := 8; i < len(garbage); i++ {
		garbage[i] = byte(i * 31)
	}
	if err := os.WriteFile(filepath.Join(logs, "Broken.evtx"), garbage, 0o600); err != nil {
		t.Fatal(err)
	}

	analyze := false
	j, err := svc.EnqueueIngest(c.ID, IngestJobParams{LocalPath: root, Analyze: &analyze})
	if err != nil {
		t.Fatal(err)
	}
	startWorker(t, svc)
	done := waitPipelineJob(t, routerFor(svc), c.ID, j.ID)
	if done.Status != model.JobSucceeded {
		t.Fatalf("job: %+v", done)
	}

	files, err := svc.store.ListSourceFiles(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		if f.ImportStatus != model.SourceFileFailed {
			continue
		}
		if f.ParseCoverage == nil || f.ParseCoverage.Failure == nil {
			t.Errorf("%s failed but no reason was persisted: %+v", f.OriginalFilename, f.ParseCoverage)
			continue
		}
		fl := f.ParseCoverage.Failure
		if fl.Category == "" || fl.Message == "" || fl.Stage == "" {
			t.Errorf("%s: incomplete failure record %+v", f.OriginalFilename, fl)
		}
		got[f.OriginalFilename] = fl.Category
	}
	if got["Empty.evtx"] != ParseFailureEmpty {
		t.Errorf("Empty.evtx category = %q, want %q (all: %v)", got["Empty.evtx"], ParseFailureEmpty, got)
	}
	if got["Broken.evtx"] == "" || got["Broken.evtx"] == ParseFailureEmpty {
		t.Errorf("Broken.evtx category = %q (all: %v)", got["Broken.evtx"], got)
	}

	var res struct {
		FilesFailed int            `json:"files_failed"`
		ByCategory  map[string]int `json:"files_failed_by_category"`
	}
	b, _ := json.Marshal(done.Result)
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, n := range res.ByCategory {
		sum += n
	}
	if res.FilesFailed != 2 || sum != res.FilesFailed || res.ByCategory[ParseFailureEmpty] != 1 {
		t.Errorf("pipeline result must break failures down by category: %s", b)
	}
}
