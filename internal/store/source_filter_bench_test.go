package store

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func seedMixed50kCase(tb testing.TB, bulkCount, securityCount int) (*Store, string, []model.Event) {
	tb.Helper()
	s, err := Open(filepath.Join(tb.TempDir(), "scale.db"))
	if err != nil {
		tb.Fatalf("open store: %v", err)
	}
	tb.Cleanup(func() { s.Close() })

	caseID := "case-scale"
	collID := "col-scale"
	sfBulk := "sf-usn"
	sfSec := "sf-evtx"
	now := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)

	if err := s.CreateCase(model.Case{ID: caseID, Name: "Scale Benchmark Case", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now}); err != nil {
		tb.Fatalf("create case: %v", err)
	}
	col := model.Collection{ID: collID, CaseID: caseID, CreatedAt: now, SourceType: model.SourceTypeDiskImage, IngestionStatus: model.CollectionStatusIngested}
	files := []model.SourceFile{
		{ID: sfBulk, CaseID: caseID, CollectionID: collID, OriginalFilename: "$J", Path: "C/$Extend/$UsnJrnl:$J", ArtifactType: model.ArtifactUsnJournal, Parser: "usnjrnl@1", Supported: true, SHA256: "sha-usn-bench", ImportStatus: model.SourceFileImported, DiscoveredAt: now},
		{ID: sfSec, CaseID: caseID, CollectionID: collID, OriginalFilename: "Security.evtx", Path: "C/Windows/System32/winevt/Logs/Security.evtx", ArtifactType: model.ArtifactWindowsEventLog, Parser: "evtx@1", Supported: true, SHA256: "sha-evtx-bench", ImportStatus: model.SourceFileImported, DiscoveredAt: now},
	}
	if err := s.CreateCollectionWithSourceFiles(col, files); err != nil {
		tb.Fatalf("create collection: %v", err)
	}

	all := make([]model.Event, 0, bulkCount+securityCount)
	const chunk = 1000
	batch := make([]model.Event, 0, chunk)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.SaveEvents(batch); err != nil {
			tb.Fatalf("save events: %v", err)
		}
		batch = batch[:0]
	}

	for i := 0; i < bulkCount; i++ {
		e := model.Event{
			ID:           fmt.Sprintf("usn-%06d", i),
			CaseID:       caseID,
			CollectionID: collID,
			Timestamp:    now.Add(time.Duration(i) * time.Millisecond),
			Host:         "host01",
			EventType:    model.EventUsnCreate,
			FilePath:     fmt.Sprintf(`C:\Windows\Temp\file_%06d.tmp`, i),
			ArtifactType: model.ArtifactUsnJournal,
			SourceFileID: sfBulk,
			Parser:       "usnjrnl@1",
			Confidence:   1.0,
			DedupHash:    fmt.Sprintf("dh-usn-%06d", i),
			Extra:        map[string]string{"usn_reason": "FILE_CREATE", "mft_entry": fmt.Sprintf("%d", 1000+i)},
		}
		all = append(all, e)
		batch = append(batch, e)
		if len(batch) == chunk {
			flush()
		}
	}

	secTypes := []string{
		model.EventProcessCreate,
		model.EventLogonSuccess,
		model.EventLogonFailure,
		model.EventNetworkConnection,
		model.EventRegistryRunKey,
	}
	for i := 0; i < securityCount; i++ {
		et := secTypes[i%len(secTypes)]
		e := model.Event{
			ID:           fmt.Sprintf("sec-%06d", i),
			CaseID:       caseID,
			CollectionID: collID,
			Timestamp:    now.Add(time.Duration(bulkCount+i) * time.Millisecond),
			Host:         "host01",
			User:         "analyst",
			EventType:    et,
			ProcessName:  "powershell.exe",
			ProcessPath:  `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			ArtifactType: model.ArtifactWindowsEventLog,
			SourceFileID: sfSec,
			Parser:       "evtx@1",
			Confidence:   1.0,
			DedupHash:    fmt.Sprintf("dh-sec-%06d", i),
			Extra:        map[string]string{"event_record_id": fmt.Sprintf("%d", i)},
		}
		all = append(all, e)
		batch = append(batch, e)
		if len(batch) == chunk {
			flush()
		}
	}
	flush()
	return s, caseID, all
}

func TestEventFilter_QueryPlanUsesCompositeIndexes(t *testing.T) {
	s, caseID, _ := seedMixed50kCase(t, 200, 40)

	// Verify both composite indexes exist and are recreated idempotently on Open.
	for _, idx := range []string{"idx_events_case_type_ts", "idx_events_case_artifact_ts"} {
		if n := rowCount(t, s, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, idx); n != 1 {
			t.Fatalf("missing index %s", idx)
		}
	}

	checkPlans := func(phase string) {
		cases := []struct {
			name    string
			q       string
			args    []any
			wantAny []string
		}{
			{
				name:    "single event_type",
				q:       `SELECT ` + eventCols + ` FROM events WHERE case_id = ? AND event_type IN (?) AND ` + srcVisible("source_file_id") + ` ORDER BY +timestamp ASC, id ASC`,
				args:    []any{caseID, model.EventProcessCreate},
				wantAny: []string{"idx_events_case_type_ts"},
			},
			{
				name:    "multi event_type",
				q:       `SELECT ` + eventCols + ` FROM events WHERE case_id = ? AND event_type IN (?, ?, ?) AND ` + srcVisible("source_file_id") + ` ORDER BY +timestamp ASC, id ASC`,
				args:    []any{caseID, model.EventProcessCreate, model.EventLogonSuccess, model.EventNetworkConnection},
				wantAny: []string{"idx_events_case_type_ts"},
			},
			{
				name:    "artifact_type",
				q:       `SELECT ` + eventCols + ` FROM events WHERE case_id = ? AND artifact_type IN (?) AND ` + srcVisible("source_file_id") + ` ORDER BY +timestamp ASC, id ASC`,
				args:    []any{caseID, model.ArtifactMemoryAnalysis},
				wantAny: []string{"idx_events_case_artifact_ts"},
			},
		}
		for _, tc := range cases {
			plan := strings.Join(explainPlan(t, s, tc.q, tc.args...), "\n")
			matched := false
			for _, w := range tc.wantAny {
				if strings.Contains(plan, w) {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("[%s] %s: expected one of %v in plan, got:\n%s", phase, tc.name, tc.wantAny, plan)
			}
			if strings.Contains(plan, "idx_events_case_ts_id") {
				t.Errorf("[%s] %s: planner fell back to case-wide scan idx_events_case_ts_id:\n%s", phase, tc.name, plan)
			}
		}
	}

	checkPlans("without-ANALYZE")
	if _, err := s.db.Exec(`ANALYZE`); err != nil {
		t.Fatal(err)
	}
	checkPlans("with-ANALYZE")
}

func TestMigrate_CreatesCompositeEventFilterIndexesIdempotently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migrate-idx.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []string{"idx_events_case_type_ts", "idx_events_case_artifact_ts"} {
		if _, err := s.db.Exec(`DROP INDEX IF EXISTS ` + idx); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen after dropping indexes: %v", err)
	}
	defer s.Close()
	for _, idx := range []string{"idx_events_case_type_ts", "idx_events_case_artifact_ts"} {
		if n := rowCount(t, s, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, idx); n != 1 {
			t.Errorf("migration did not recreate %s", idx)
		}
	}
}

func TestEventSourceLoad_FilterParityWithSliceSource(t *testing.T) {
	s, caseID, all := seedMixed50kCase(t, 200, 50)
	// Add a memory_analysis event and a capture event to exercise artifact + overlap + Within + Names.
	now := time.Date(2026, 3, 15, 11, 0, 0, 0, time.UTC)
	extra := []model.Event{
		{
			ID: "mem-001", CaseID: caseID, CollectionID: "col-scale", Timestamp: now,
			Host: "host01", EventType: model.EventProcessCreate, ProcessName: "implant.exe",
			ArtifactType: model.ArtifactMemoryAnalysis, SourceFileID: "sf-evtx", Parser: "vol@1", Confidence: 1, DedupHash: "dh-mem-1",
		},
		{
			ID: "mem-002", CaseID: caseID, CollectionID: "col-scale", Timestamp: now.Add(time.Second),
			Host: "host01", EventType: model.EventMemoryInjection, ProcessName: "implant.exe",
			ArtifactType: model.ArtifactMemoryAnalysis, SourceFileID: "sf-evtx", Parser: "vol@1", Confidence: 1, DedupHash: "dh-mem-2",
		},
		{
			ID: "pcap-001", CaseID: caseID, CollectionID: "col-scale", Timestamp: now.Add(2 * time.Second),
			Host: "host01", EventType: model.EventWebRequest, FilePath: "/drop/payload.exe",
			ArtifactType: model.ArtifactNetworkCapture, SourceFileID: "sf-evtx", Parser: "pcap@1", Confidence: 1, DedupHash: "dh-pcap-1",
		},
	}
	if err := s.SaveEvents(extra); err != nil {
		t.Fatal(err)
	}
	all = append(all, extra...)
	sliceSrc := model.SliceSource(all)
	storeSrc := s.EventSourceFor(caseID)

	filters := []struct {
		name string
		f    model.EventFilter
	}{
		{"empty", model.EventFilter{}},
		{"single-type", model.EventFilter{Types: []string{model.EventProcessCreate}}},
		{"multi-type", model.EventFilter{Types: []string{model.EventProcessCreate, model.EventLogonSuccess, model.EventRegistryRunKey}}},
		{"artifact-only", model.EventFilter{Artifacts: []string{model.ArtifactMemoryAnalysis}}},
		{"types-or-artifacts-with-overlap", model.EventFilter{Types: []string{model.EventProcessCreate, model.EventLogonSuccess}, Artifacts: []string{model.ArtifactMemoryAnalysis}}},
		{"types-within", model.EventFilter{Types: []string{model.EventWebRequest}, Within: []string{model.ArtifactNetworkCapture}}},
		{"types-and-names", model.EventFilter{Types: []string{model.EventProcessCreate, model.EventWebRequest}, Names: []string{"implant.exe", "payload.exe"}}},
		{"artifacts-and-within-disjoint", model.EventFilter{Artifacts: []string{model.ArtifactMemoryAnalysis}, Within: []string{model.ArtifactNetworkCapture}}},
	}

	for _, tc := range filters {
		t.Run(tc.name, func(t *testing.T) {
			want, err := sliceSrc.Load(tc.f)
			if err != nil {
				t.Fatal(err)
			}
			got, err := storeSrc.Load(tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("len=%d want %d", len(got), len(want))
			}
			for i := range want {
				if got[i].ID != want[i].ID || !got[i].Timestamp.Equal(want[i].Timestamp) {
					t.Fatalf("index %d: got (%s, %v) want (%s, %v)", i, got[i].ID, got[i].Timestamp, want[i].ID, want[i].Timestamp)
				}
			}
		})
	}
}

func TestEventSourceEachIdentity_ParityWithEach(t *testing.T) {
	s, caseID, _ := seedMixed50kCase(t, 100, 20)
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	idEvents := []model.Event{
		{ID: "id-1", CaseID: caseID, CollectionID: "col-scale", Timestamp: now, Host: "host01", EventType: "registry_key_last_write", ArtifactType: model.ArtifactRegistryHive, SourceFileID: "sf-evtx", Parser: "reg@1", DedupHash: "dh-id-1", Extra: map[string]string{"domain": "corp.test", "os_product_name": "Windows Server"}},
		{ID: "id-2", CaseID: caseID, CollectionID: "col-scale", Timestamp: now, Host: "host02", EventType: "registry_key_last_write", ArtifactType: model.ArtifactRegistryHive, SourceFileID: "sf-evtx", Parser: "reg@1", DedupHash: "dh-id-2", Extra: map[string]string{"host_role": "dc", "os_current_build": "20348"}},
		{ID: "id-3", CaseID: caseID, CollectionID: "col-scale", Timestamp: now, Host: "", EventType: "unrelated", ArtifactType: model.ArtifactWindowsEventLog, SourceFileID: "sf-evtx", Parser: "evtx@1", DedupHash: "dh-id-3", Extra: map[string]string{"domain": "ignored-empty-host"}},
	}
	if err := s.SaveEvents(idEvents); err != nil {
		t.Fatal(err)
	}

	src := s.EventSourceFor(caseID)
	collect := func(fn func(func(model.Event) error) error) map[[7]string]bool {
		got := map[[7]string]bool{}
		if err := fn(func(e model.Event) error {
			if e.Host == "" {
				return nil
			}
			k := [7]string{e.CaseID, e.CollectionID, e.Host, e.Extra["domain"], e.Extra["host_role"], e.Extra["os_product_name"], e.Extra["os_current_build"]}
			got[k] = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}

	want := collect(func(cb func(model.Event) error) error {
		return src.Each(func(string) bool { return true }, cb)
	})
	fast := src.(interface {
		EachIdentity(func(model.Event) error) error
	})
	got := collect(fast.EachIdentity)

	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) {
		t.Fatalf("EachIdentity mismatch:\ngot:  %s\nwant: %s", gb, wb)
	}
}

func BenchmarkEventSource_LoadFilteredVsListAll_50k(b *testing.B) {
	s, caseID, _ := seedMixed50kCase(b, 48000, 2000)
	src := s.EventSourceFor(caseID)
	secFilter := model.EventFilter{
		Types: []string{
			model.EventProcessCreate,
			model.EventLogonSuccess,
			model.EventLogonFailure,
			model.EventNetworkConnection,
		},
	}
	memFilter := model.EventFilter{
		Types:     []string{model.EventMemoryInjection},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}

	b.Run("ListEvents_All50k", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, err := s.ListEvents(caseID)
			if err != nil || len(evs) != 50000 {
				b.Fatalf("len=%d err=%v", len(evs), err)
			}
		}
	})

	b.Run("EventFilter_SQLPushdown_50k", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, err := src.Load(secFilter)
			if err != nil || len(evs) != 1600 {
				b.Fatalf("len=%d err=%v", len(evs), err)
			}
		}
	})

	b.Run("EventFilter_MemoryArtifactEmpty_50k", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, err := src.Load(memFilter)
			if err != nil || len(evs) != 0 {
				b.Fatalf("len=%d err=%v", len(evs), err)
			}
		}
	})
}
