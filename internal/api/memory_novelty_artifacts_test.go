package api

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/novelty"
)

// TestMemoryNoveltyEndpoint_ComparesNewArtifactKinds pins the endpoint's
// handling of the memory artifact types the plugins-full work added: a task,
// a service, an Amcache entry and a psxview row. The first three must produce
// memory-only findings with the mandatory caveat; the psxview row must be
// reported as uncomparable, never as memory_only.
func TestMemoryNoveltyEndpoint_ComparesNewArtifactKinds(t *testing.T) {
	svc := newTestService(t)
	caseID, memCol, diskCol := "case-nov-art", "col-mem-art", "col-disk-art"
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	if err := svc.store.CreateCase(model.Case{ID: caseID, Name: "novelty-artifacts", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	srcByCol := map[string]string{}
	for _, c := range []struct{ id, st string }{
		{memCol, model.SourceTypeMemoryImage},
		{diskCol, model.SourceTypeUpload},
	} {
		col := model.Collection{ID: c.id, CaseID: caseID, CreatedAt: now, SourceType: c.st,
			IngestionStatus: model.CollectionStatusIngested}
		sf := model.SourceFile{ID: "sf-" + c.id, CaseID: caseID, CollectionID: c.id,
			OriginalFilename: c.id + ".xml", Path: c.id + ".xml",
			ImportStatus: model.SourceFileImported, DiscoveredAt: now}
		if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{sf}); err != nil {
			t.Fatal(err)
		}
		srcByCol[c.id] = sf.ID
	}

	snap := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)
	mem := []model.Event{
		{ID: "m-task-only", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_scheduled_task", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			FilePath: `C:\Users\Public\upd.exe`,
			Extra:    map[string]string{"task_name": `\Evil\Updater`, "action": `C:\Users\Public\upd.exe`, "evidence_kind": "memory"}},
		{ID: "m-task-present", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_scheduled_task", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			FilePath: `C:\Program Files\Contoso\agent.exe`,
			Extra:    map[string]string{"task_name": `\Contoso\Agent`, "action": `C:\Program Files\Contoso\agent.exe`}},
		{ID: "m-service-only", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "service_in_memory", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			FilePath: `C:\Ghost\ghost.exe`,
			Extra:    map[string]string{"service_name": "GhostSvc", "binary": `C:\Ghost\ghost.exe`}},
		{ID: "m-hidden-service-only", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_hidden_service", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			FilePath: `C:\Hidden\h.exe`,
			Extra:    map[string]string{"service_name": "HiddenSvc", "image_path": `C:\Hidden\h.exe`}},
		{ID: "m-amcache-only", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_amcache", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			FilePath: `C:\Temp\dropper.exe`,
			Extra:    map[string]string{"image_path": `C:\Temp\dropper.exe`, "sha1": "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"}},
		{ID: "m-psxview", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_psxview", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "volatility@3",
			ProcessName: "x.exe", Extra: map[string]string{"pslist": "true", "psscan": "false"}},
	}
	disk := []model.Event{
		{ID: "d-task-present", CaseID: caseID, CollectionID: diskCol, Host: "HOST", Timestamp: snap.Add(-24 * time.Hour),
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask, Parser: "scheduledtasks@1",
			ProcessPath: `C:\Program Files\Contoso\agent.exe`, CommandLine: `C:\Program Files\Contoso\agent.exe /run`,
			Extra: map[string]string{"task_name": "Agent", "task_path": `\Contoso\Agent`}},
	}
	fix := func(events []model.Event) {
		for i := range events {
			events[i].SourceFileID = srcByCol[events[i].CollectionID]
		}
	}
	fix(mem)
	fix(disk)
	if err := svc.store.SaveEvents(append(mem, disk...)); err != nil {
		t.Fatal(err)
	}

	mux := routerFor(svc)
	var resp map[string]any
	doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?memory_collection="+memCol, nil, &resp)

	kindCounts := resp["kind_counts"].(map[string]any)
	count := func(kind, status string) int {
		byStatus, ok := kindCounts[kind].(map[string]any)
		if !ok {
			return 0
		}
		n, _ := byStatus[status].(float64)
		return int(n)
	}
	if n := count("scheduled_task", "also_on_disk"); n != 1 {
		t.Errorf("scheduled_task also_on_disk = %d, want 1 (the Contoso task is on disk)", n)
	}
	if n := count("scheduled_task", "memory_only"); n != 1 {
		t.Errorf("scheduled_task memory_only = %d, want 1 (\\Evil\\Updater)", n)
	}
	if n := count("service", "memory_only"); n != 2 {
		t.Errorf("service memory_only = %d, want 2 (svcscan + hidden service)", n)
	}
	if n := count("amcache", "memory_only"); n != 1 {
		t.Errorf("amcache memory_only = %d, want 1", n)
	}
	if n := count("psxview", "uncomparable"); n != 1 {
		t.Errorf("psxview uncomparable = %d, want 1", n)
	}
	if n := count("psxview", "memory_only"); n != 0 {
		t.Errorf("psxview memory_only = %d, want 0: a memory-layout row has no disk counterpart", n)
	}

	if total, _ := resp["memory_only_total"].(float64); int(total) != 4 {
		t.Errorf("memory_only_total = %v, want 4 (task + 2 services + amcache)", resp["memory_only_total"])
	}

	findingsRaw, _ := resp["findings"].([]any)
	if len(findingsRaw) == 0 {
		t.Fatalf("the endpoint returned no findings; want the memory-only task, service and Amcache leads")
	}
	findings := findingsRaw
	byRule := map[string]map[string]any{}
	for _, f := range findings {
		m := f.(map[string]any)
		byRule[m["rule_id"].(string)] = m
	}
	for _, rule := range []string{"memory-only-scheduled-task", "memory-only-service", "memory-only-amcache"} {
		f, ok := byRule[rule]
		if !ok {
			t.Fatalf("no %s finding; findings: %v", rule, findings)
		}
		if desc, _ := f["description"].(string); !strings.Contains(desc, novelty.Caveat) {
			t.Errorf("%s description lacks the mandatory caveat: %q", rule, desc)
		}
		sev, _ := f["severity"].(string)
		if sev != model.SeverityLow && sev != model.SeverityMedium {
			t.Errorf("%s severity = %q, want low or medium", rule, sev)
		}
	}
	if f := byRule["memory-only-scheduled-task"]; f != nil {
		ids, _ := f["event_ids"].([]any)
		for _, id := range ids {
			if id == "m-task-present" {
				t.Errorf("the on-disk Contoso task was reported as memory-only")
			}
		}
	}

	for _, item := range resp["memory_only"].([]any) {
		m := item.(map[string]any)
		if detail, _ := m["detail"].(string); strings.TrimSpace(detail) == "" {
			t.Errorf("memory-only item %v has no detail", m["kind"])
		}
	}
}
