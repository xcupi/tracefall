package api

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"tracefall/internal/casefiles"
	"tracefall/internal/store"
)

func TestImportEvidence_ParallelSmallFilesMatchSerial(t *testing.T) {
	evDir := t.TempDir()
	// Create 20 small Windows Scheduled Task XML files (ordinary non-streaming <= 4 MiB).
	taskDir := filepath.Join(evDir, "Windows", "System32", "Tasks")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>ACME\admin</Author><Date>2025-05-01T10:%02d:00</Date></RegistrationInfo>
  <Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c echo task-%d</Arguments></Exec></Actions>
</Task>`, i, i)
		if err := os.WriteFile(filepath.Join(taskDir, fmt.Sprintf("Task_%02d", i)), []byte(xml), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runWithWorkers := func(workers int) (int, []string) {
		t.Helper()
		tmp := t.TempDir()
		db, err := store.Open(filepath.Join(tmp, "tf.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		svc := NewService(db, casefiles.NewStore(filepath.Join(tmp, "data")))
		svc.SetParserWorkers(workers)
		if err := svc.SetEvidencePathPolicy([]string{evDir}, false); err != nil {
			t.Fatal(err)
		}
		c, err := svc.CreateCase(fmt.Sprintf("Workers-%d", workers), "")
		if err != nil {
			t.Fatal(err)
		}
		disc, err := svc.DiscoverEvidenceFromPath(c.ID, evDir)
		if err != nil {
			t.Fatal(err)
		}
		allFiles, err := db.ListSourceFilesByCollection(disc.Collection.ID)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, sf := range allFiles {
			if sf.Supported {
				ids = append(ids, sf.ID)
			}
		}
		if len(ids) != 20 {
			t.Fatalf("workers=%d discovered total=%d supported=%d, want 20", workers, len(allFiles), len(ids))
		}
		res, err := svc.ImportEvidence(c.ID, disc.Collection.ID, ids)
		if err != nil {
			t.Fatalf("workers=%d ImportEvidence: %v", workers, err)
		}
		if len(res.Imported) != 20 || len(res.Errors) != 0 {
			t.Fatalf("workers=%d imported=%d errors=%v", workers, len(res.Imported), res.Errors)
		}
		evs, err := db.ListEvents(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		hashes := make([]string, len(evs))
		for i, ev := range evs {
			hashes[i] = ev.DedupHash
		}
		sort.Strings(hashes)
		return len(evs), hashes
	}

	n1, h1 := runWithWorkers(1)
	n4, h4 := runWithWorkers(4)
	if n1 == 0 || n1 != n4 {
		t.Fatalf("event count mismatch: serial=%d parallel=%d", n1, n4)
	}
	for i := range h1 {
		if h1[i] != h4[i] {
			t.Fatalf("dedup hash mismatch at %d: serial=%s parallel=%s", i, h1[i], h4[i])
		}
	}
}
