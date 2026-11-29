package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// The novelty endpoint compares a memory collection with the disk evidence of
// the same host. These fixtures keep the two sides deliberately small but
// shaped like the real artifacts: Prefetch/4688/EVTX on disk, psscan/netscan
// and native scanner events in memory.

func noveltyFixture(t *testing.T, svc *Service) (caseID, memCol, diskCol, otherDiskCol string) {
	t.Helper()
	caseID, memCol, diskCol, otherDiskCol = "case-nov", "col-mem", "col-disk", "col-other"
	now := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	if err := svc.store.CreateCase(model.Case{ID: caseID, Name: "novelty", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	srcByCol := map[string]string{}
	for _, c := range []struct{ id, st string }{
		{memCol, model.SourceTypeMemoryImage},
		{diskCol, model.SourceTypeUpload},
		{otherDiskCol, model.SourceTypeUpload},
	} {
		col := model.Collection{ID: c.id, CaseID: caseID, CreatedAt: now, SourceType: c.st,
			IngestionStatus: model.CollectionStatusIngested}
		sf := model.SourceFile{ID: "sf-" + c.id, CaseID: caseID, CollectionID: c.id,
			OriginalFilename: c.id + ".csv", Path: c.id + ".csv",
			ImportStatus: model.SourceFileImported, DiscoveredAt: now}
		if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{sf}); err != nil {
			t.Fatal(err)
		}
		srcByCol[c.id] = sf.ID
	}
	procTime := time.Date(2026, 10, 21, 9, 5, 40, 0, time.UTC)
	snap := time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC)

	mem := []model.Event{
		{ID: "m-proc", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: procTime,
			EventType: model.EventProcessCreate, ArtifactType: model.ArtifactMemoryAnalysis,
			ProcessName: "curl.exe", PID: 44304, Parser: "volatility@3", Confidence: 0.7,
			Extra: map[string]string{"memory_source": "psscan", "evidence_kind": "memory", "timestamp_basis": "process_create_time"}},
		{ID: "m-evtx-150", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_evtx_record", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "memscan@1",
			Extra: map[string]string{"evtx_channel": "Security", "evtx_record_id": "150", "evtx_event_id": "4624", "carved_from_memory": "true"}},
		{ID: "m-evtx-250", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_evtx_record", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "memscan@1",
			Extra: map[string]string{"evtx_channel": "Security", "evtx_record_id": "250", "evtx_event_id": "4624", "carved_from_memory": "true"}},
		{ID: "m-ind-yes", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_string_indicator", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "memscan@1",
			Extra: map[string]string{"kind": "domain", "indicator": "host-c.corp.example"}},
		{ID: "m-ind-no", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: snap,
			EventType: "memory_string_indicator", ArtifactType: model.ArtifactMemoryAnalysis, Parser: "memscan@1",
			Extra: map[string]string{"kind": "domain", "indicator": "not-in-disk.example"}},
		{ID: "m-proc-ghost", CaseID: caseID, CollectionID: memCol, Host: "HOST", Timestamp: procTime,
			EventType: model.EventProcessCreate, ArtifactType: model.ArtifactMemoryAnalysis,
			ProcessName: "ghost.exe", PID: 50001, Parser: "volatility@3", Confidence: 0.7,
			Extra: map[string]string{"memory_source": "psscan", "evidence_kind": "memory"}},
	}
	for i := 0; i < 50; i++ {
		mem = append(mem, model.Event{
			ID: fmt.Sprintf("m-burst-%02d", i), CaseID: caseID, CollectionID: memCol, Host: "HOST",
			Timestamp: snap.Add(-time.Hour).Add(time.Duration(i) * 10 * time.Second),
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactMemoryAnalysis,
			ProcessName: "sqlservr.exe", NetworkDest: "10.0.76.131", NetworkDestPort: 50000 + i,
			Parser: "volatility@3", Confidence: 0.8,
			Extra: map[string]string{"protocol": "UDP", "timestamp_basis": "socket_created"},
		})
	}

	disk := []model.Event{
		{ID: "d-prefetch", CaseID: caseID, CollectionID: diskCol, Host: "HOST", Timestamp: procTime.Add(-3 * time.Hour),
			EventType: model.EventPrefetchExecution, ArtifactType: model.ArtifactPrefetch, ProcessName: "CURL.EXE",
			Parser: "prefetch@1", Confidence: 0.9, Extra: map[string]string{}},
		{ID: "d-evtx-150", CaseID: caseID, CollectionID: diskCol, Host: "HOST", Timestamp: procTime.Add(-time.Hour),
			EventType: model.EventLogonSuccess, EventID: 4624, Provider: "Security",
			ArtifactType: model.ArtifactWindowsEventLog, Parser: "evtx@1", Confidence: 1.0,
			Extra: map[string]string{"evtx_channel": "Security", "evtx_record_id": "150", "evtx_event_id": "4624"}},
		{ID: "d-cmd", CaseID: caseID, CollectionID: diskCol, Host: "HOST", Timestamp: procTime.Add(-2 * time.Hour),
			EventType: model.EventProcessCreate, ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName: "nslookup.exe", CommandLine: `nslookup HOST-C.corp.example`,
			Parser: "evtx@1", Confidence: 1.0, Extra: map[string]string{}},
		{ID: "d-other", CaseID: caseID, CollectionID: otherDiskCol, Host: "OTHERHOST", Timestamp: procTime,
			EventType: model.EventProcessCreate, ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName: "ghost.exe", Parser: "evtx@1", Confidence: 1.0, Extra: map[string]string{}},
	}
	// SaveEvents requires each event's source file to exist (foreign key).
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
	return
}

func TestMemoryNoveltyEndpoint_ComparesMemoryWithSameHostDiskEvidence(t *testing.T) {
	svc := newTestService(t)
	caseID, memCol, diskCol, _ := noveltyFixture(t, svc)
	mux := routerFor(svc)

	var resp map[string]any
	doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?memory_collection="+memCol, nil, &resp)

	disks := noveltyStrings(t, resp["disk_collections"])
	if len(disks) != 1 || disks[0] != diskCol {
		t.Fatalf("default disk collections = %v, want [%s] (same host only)", disks, diskCol)
	}
	counts := resp["status_counts"].(map[string]any)
	if counts["name_on_disk_other_time"] != float64(1) {
		t.Errorf("name_on_disk_other_time = %v, want 1 (curl.exe prefetch hours away)", counts["name_on_disk_other_time"])
	}
	if counts["memory_only"] == float64(0) {
		t.Error("no memory-only findings were reported")
	}
	items := resp["memory_only"].([]any)
	if len(items) == 0 {
		t.Fatal("memory_only list is empty")
	}
	first := items[0].(map[string]any)
	if first["kind"] != "process" {
		t.Errorf("first memory-only item kind = %v, want process (priority order)", first["kind"])
	}
	if caveat, _ := resp["caveat"].(string); caveat == "" {
		t.Error("response carries no caveat")
	}

	// The memory collection's derived label document must exist and be reused
	// idempotently on a second request.
	path := filepath.Join(svc.files.CollectionDir(caseID, memCol), "memory-novelty.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("derived novelty document not written: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != "tracefall.memory-novelty/1" {
		t.Errorf("derived document schema = %v", doc["schema"])
	}
	labels, _ := doc["labels"].(map[string]any)
	if _, ok := labels["m-proc"]; !ok {
		t.Error("derived document has no per-event label for m-proc")
	}

	var second map[string]any
	doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?memory_collection="+memCol, nil, &second)
	if second["cached"] != true {
		t.Errorf("second identical request cached = %v, want true", second["cached"])
	}
	if second["computed_at"] != resp["computed_at"] {
		t.Errorf("cached computed_at changed: %v -> %v", resp["computed_at"], second["computed_at"])
	}

	// Disk events must not be rewritten by the comparison.
	before, err := svc.store.GetEvent("d-prefetch")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before.Extra, map[string]string{}) {
		t.Errorf("disk event Extra was modified: %v", before.Extra)
	}
}

func TestMemoryNoveltyEndpoint_ExplicitDiskCollections(t *testing.T) {
	svc := newTestService(t)
	caseID, memCol, _, otherDiskCol := noveltyFixture(t, svc)
	mux := routerFor(svc)
	q := url.Values{"memory_collection": {memCol}, "disk_collections": {otherDiskCol}}
	var resp map[string]any
	doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?"+q.Encode(), nil, &resp)
	disks := noveltyStrings(t, resp["disk_collections"])
	if len(disks) != 1 || disks[0] != otherDiskCol {
		t.Fatalf("explicit disk collections = %v, want [%s]", disks, otherDiskCol)
	}
	counts := resp["status_counts"].(map[string]any)
	if counts["name_on_disk_other_time"] != float64(0) {
		t.Errorf("curl.exe matched a collection it was not compared with: %v", counts)
	}
}

func TestMemoryNoveltyEndpoint_RejectsUnknownOrNonMemoryCollection(t *testing.T) {
	svc := newTestService(t)
	caseID, _, diskCol, _ := noveltyFixture(t, svc)
	mux := routerFor(svc)

	rec := doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?memory_collection="+diskCol, nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("non-memory collection status = %d, want 400", rec.Code)
	}
	rec = doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty?memory_collection=no-such", nil, nil)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
		t.Errorf("unknown collection status = %d, want 400/404", rec.Code)
	}
	rec = doJSON(t, mux, "GET", "/api/cases/no-such/memory-novelty?memory_collection=x", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown case status = %d, want 404", rec.Code)
	}
}

func TestMemoryNoveltyExport_IsAMemoryCollectionDocumentOnly(t *testing.T) {
	svc := newTestService(t)
	caseID, memCol, _, _ := noveltyFixture(t, svc)
	mux := routerFor(svc)
	rec := doJSON(t, mux, "GET", "/api/cases/"+caseID+"/memory-novelty/export?memory_collection="+memCol, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Temuan baru dari memory (tidak ada di disk)", "not-in-disk.example", "ghost.exe"} {
		if !strings.Contains(body, want) {
			t.Errorf("export lacks %q", want)
		}
	}
	if got := rec.Header().Get("Content-Disposition"); got == "" {
		t.Error("export has no Content-Disposition")
	}
}

func noveltyStrings(t *testing.T, v any) []string {
	t.Helper()
	raw, ok := v.([]any)
	if !ok {
		t.Fatalf("value is not an array: %#v", v)
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		s, ok := x.(string)
		if !ok {
			t.Fatalf("array element is not a string: %#v", x)
		}
		out = append(out, s)
	}
	return out
}
