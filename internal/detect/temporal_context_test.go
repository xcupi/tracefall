package detect

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func temporalPair() []model.Event {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return []model.Event{
		{ID: "exec", CaseID: "case", CollectionID: "acq", Host: "host01", EventType: model.EventProcessCreate, ProcessName: "agent.exe", ProcessPath: `C:\Tools\agent.exe`, Timestamp: base},
		{ID: "config", CaseID: "case", CollectionID: "acq", Host: "host01", EventType: model.EventRegistryRunKey, ProcessName: "agent.exe", ProcessPath: `C:\Other\agent.exe`, Timestamp: base.Add(time.Minute)},
	}
}

func TestTemporalContextConflictingPathsAbstain(t *testing.T) {
	if got := (executionThenPersistence{}).Evaluate(temporalPair()); len(got) != 0 {
		t.Fatalf("conflicting full paths joined: %+v", got)
	}
}
func TestTemporalContextPolicy(t *testing.T) {
	tests := []struct {
		name                 string
		change               func([]model.Event)
		count                int
		severity, confidence string
	}{
		{"exact path context", func(es []model.Event) { es[1].ProcessPath = es[0].ProcessPath }, 1, "medium", "medium"},
		{"basename uncertain", func(es []model.Event) { es[0].ProcessPath = ""; es[1].ProcessPath = "" }, 1, "low", "low"},
		{"case insensitive", func(es []model.Event) {
			es[1].ProcessPath = `c:\TOOLS\AGENT.EXE`
			es[1].ProcessName = "AGENT.EXE"
			es[1].Host = "HOST01"
		}, 1, "medium", "medium"},
		{"cross acquisition exact", func(es []model.Event) { es[1].ProcessPath = es[0].ProcessPath; es[1].CollectionID = "acq2" }, 1, "medium", "medium"},
		{"unknown acquisition basename", func(es []model.Event) {
			es[0].CollectionID = ""
			es[1].CollectionID = ""
			es[0].ProcessPath = ""
			es[1].ProcessPath = ""
		}, 0, "", ""},
		{"cross acquisition basename", func(es []model.Event) { es[0].ProcessPath = ""; es[1].ProcessPath = ""; es[1].CollectionID = "acq2" }, 0, "", ""},
		{"unknown hosts", func(es []model.Event) { es[0].Host = ""; es[1].Host = "" }, 0, "", ""},
		{"case contradiction", func(es []model.Event) { es[1].CaseID = "other" }, 0, "", ""},
		{"memory artifact", func(es []model.Event) {
			es[1].ProcessPath = es[0].ProcessPath
			es[0].ArtifactType = model.ArtifactMemoryAnalysis
		}, 0, "", ""},
		{"memory basis", func(es []model.Event) {
			es[1].ProcessPath = es[0].ProcessPath
			es[0].Extra = map[string]string{"timestamp_basis": "memory_snapshot"}
		}, 0, "", ""},
		{"undated", func(es []model.Event) { es[0].Timestamp = time.Time{} }, 0, "", ""},
		{"equal", func(es []model.Event) { es[0].Timestamp = es[1].Timestamp }, 0, "", ""},
		{"reversed", func(es []model.Event) { es[0].Timestamp = es[1].Timestamp.Add(time.Second) }, 0, "", ""},
		{"outside window", func(es []model.Event) { es[1].Timestamp = es[0].Timestamp.Add(16 * time.Minute) }, 0, "", ""},
		{"prefetch approximate", func(es []model.Event) {
			es[1].ProcessPath = es[0].ProcessPath
			es[0].EventType = model.EventPrefetchExecution
		}, 1, "low", "low"},
		{"relative unknown", func(es []model.Event) { es[0].ProcessPath = `Tools\agent.exe`; es[1].ProcessPath = `Other\agent.exe` }, 1, "low", "low"},
		{"file path target", func(es []model.Event) {
			es[0].ProcessPath = ""
			es[0].FilePath = `C:\Tools\agent.exe`
			es[1].ProcessPath = ""
			es[1].FilePath = es[0].FilePath
		}, 1, "medium", "medium"},
		{"task xml not target", func(es []model.Event) {
			es[1].EventType = model.EventScheduledTaskCreate
			es[1].ProcessPath = ""
			es[1].FilePath = `C:\Windows\Tasks\agent.exe`
		}, 1, "low", "low"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			es := temporalPair()
			es[1].ProcessPath = es[0].ProcessPath
			tt.change(es)
			before := mustJSON(t, es)
			got := (executionThenPersistence{}).Evaluate(es)
			if len(got) != tt.count {
				t.Fatalf("count=%d want=%d: %+v", len(got), tt.count, got)
			}
			if len(got) > 0 {
				f := got[0]
				if f.Severity != tt.severity || f.Confidence != tt.confidence {
					t.Fatalf("levels=%s/%s want=%s/%s", f.Severity, f.Confidence, tt.severity, tt.confidence)
				}
				if !reflect.DeepEqual(f.SupportingEvents, []string{"exec", "config"}) {
					t.Fatal(f.SupportingEvents)
				}
				if !strings.Contains(f.Description, "does not establish") || strings.Contains(f.Title, "established persistence") {
					t.Fatal(f.Description)
				}
			}
			if mustJSON(t, es) != before {
				t.Fatal("source evidence mutated")
			}
		})
	}
}

func TestTemporalContextIdentityInventoryAndInputs(t *testing.T) {
	es := temporalPair()
	es[1].ProcessPath = es[0].ProcessPath
	es = append(es, model.Event{ID: "metadata-a", CaseID: "case", CollectionID: "acq", Host: "host01", EventType: "metadata", Extra: map[string]string{"domain": "one.example"}}, model.Event{ID: "metadata-b", CaseID: "case", CollectionID: "acq2", Host: "host01", EventType: "metadata", Extra: map[string]string{"domain": "two.example"}})
	if got := (executionThenPersistence{}).Evaluate(es); len(got) != 0 {
		t.Fatal("contradictory case-wide metadata joined", got)
	}
	filtered, err := model.SliceSource(es).Load((executionThenPersistence{}).Inputs())
	if err != nil {
		t.Fatal(err)
	}
	inventory := hostid.Inventory{}
	for _, e := range es {
		inventory.Add(e)
	}
	filtered = append(filtered, inventory.Events()...)
	if got := (executionThenPersistence{}).Evaluate(filtered); len(got) != 0 {
		t.Fatal("Inputs dropped identity blockers", got)
	}
	for _, f := range Run("case", es) {
		if f.RuleID == "execution-persistence-temporal" {
			t.Fatal("engine dropped blockers", f)
		}
	}
}

func TestTemporalContextDeterministicPreference(t *testing.T) {
	es := temporalPair()
	es[1].ProcessPath = es[0].ProcessPath
	exact := es[0]
	exact.ID = "a-exact"
	es[0].ID = "z-exact"
	unknown := es[0]
	unknown.ID = "closer-unknown"
	unknown.ProcessPath = ""
	unknown.Timestamp = unknown.Timestamp.Add(30 * time.Second)
	es = append(es, exact, unknown)
	for i := 0; i < 20; i++ {
		rand.New(rand.NewSource(int64(i))).Shuffle(len(es), func(i, j int) { es[i], es[j] = es[j], es[i] })
		got := (executionThenPersistence{}).Evaluate(es)
		if len(got) != 1 || got[0].SupportingEvents[0] != "a-exact" {
			t.Fatalf("unstable/nonexact choice: %+v", got)
		}
	}
}
func TestTemporalContextPathAndIdentityBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]model.Event)
		want   int
	}{
		{"wrong target", func(es []model.Event) { es[1].ProcessName = "other.exe" }, 0},
		{"wrong host", func(es []model.Event) { es[1].Host = "host02" }, 0},
		{"missing acquisition cross", func(es []model.Event) { es[1].CollectionID = "" }, 0},
		{"unknown hosts cross acquisition", func(es []model.Event) { es[0].Host = ""; es[1].Host = ""; es[1].CollectionID = "acq2" }, 0},
		{"conflicting fields", func(es []model.Event) { es[1].FilePath = `C:\Other\agent.exe` }, 0},
		{"memory config", func(es []model.Event) { es[1].ArtifactType = model.ArtifactMemoryAnalysis }, 0},
		{"snapshot config", func(es []model.Event) { es[1].Extra = map[string]string{"timestamp_basis": "memory_snapshot"} }, 0},
		{"undated config", func(es []model.Event) { es[1].Timestamp = time.Time{} }, 0},
		{"recorded boundary", func(es []model.Event) { es[1].Timestamp = es[0].Timestamp.Add(15 * time.Minute) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			es := temporalPair()
			es[1].ProcessPath = es[0].ProcessPath
			tc.change(es)
			if got := (executionThenPersistence{}).Evaluate(es); len(got) != tc.want {
				t.Fatalf("count=%d want=%d: %+v", len(got), tc.want, got)
			}
		})
	}
	for _, path := range []string{`agent.exe`, `relative\agent.exe`, `%TEMP%\agent.exe`, `C:\Tools\..\Tools\agent.exe`, "C:\\Tools\x0b\\agent.exe"} {
		t.Run(path, func(t *testing.T) {
			es := temporalPair()
			es[0].ProcessPath = path
			es[1].ProcessPath = path
			got := (executionThenPersistence{}).Evaluate(es)
			if len(got) != 1 || got[0].Severity != "low" || got[0].Confidence != "low" {
				t.Fatalf("untrustworthy path escalated: %+v", got)
			}
		})
	}
}

func TestTemporalContextValidatedAliasCrossAcquisition(t *testing.T) {
	es := temporalPair()
	es[1].ProcessPath = es[0].ProcessPath
	es[1].CollectionID = "acq2"
	es[1].Host = "host01.example.test"
	es = append(es, model.Event{ID: "alias-proof", CaseID: "case", CollectionID: "acq", Host: "host01.example.test", EventType: "identity"})
	if got := (executionThenPersistence{}).Evaluate(es); len(got) != 1 {
		t.Fatal("validated alias context lost", got)
	}
	es = append(es, model.Event{ID: "ambiguous", CaseID: "case", CollectionID: "acq3", Host: "host01.other.test", EventType: "identity"})
	if got := (executionThenPersistence{}).Evaluate(es); len(got) != 0 {
		t.Fatal("ambiguous alias joined", got)
	}
}

func TestTemporalContextPrefersExactPrefetchOverUnknownProcess(t *testing.T) {
	es := temporalPair()
	es[1].ProcessPath = es[0].ProcessPath
	pf := es[0]
	pf.ID = "prefetch"
	pf.EventType = model.EventPrefetchExecution
	es[0].ProcessPath = ""
	es = append(es, pf)
	got := (executionThenPersistence{}).Evaluate(es)
	if len(got) != 1 || got[0].SupportingEvents[0] != "prefetch" || got[0].Confidence != "low" || !strings.Contains(got[0].Description, "not a precise process-start instant") {
		t.Fatal(got)
	}
}

func TestTemporalContextSuppressesRoutineSvchostBurstAndDedupes(t *testing.T) {
	base := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID:           "pf-svchost",
			CaseID:       "case",
			CollectionID: "acq",
			Host:         "WKSTN-01",
			EventType:    model.EventPrefetchExecution,
			ProcessName:  "svchost.exe",
			Timestamp:    base,
		},
		{
			ID:           "exec-implant",
			CaseID:       "case",
			CollectionID: "acq",
			Host:         "WKSTN-01",
			EventType:    model.EventProcessCreate,
			ProcessName:  "updater.exe",
			ProcessPath:  `C:\Users\Public\updater.exe`,
			Timestamp:    base,
		},
	}

	// 40 routine Windows svchost.exe -k <group> service snapshots across ControlSet001/002.
	groups := []string{"netsvcs", "LocalServiceNetworkRestricted", "DcomLaunch", "UnistackSvcGroup"}
	for i := 0; i < 40; i++ {
		img := fmt.Sprintf(`%%SystemRoot%%\System32\svchost.exe -k %s -p`, groups[i%len(groups)])
		if i%3 == 0 {
			img = fmt.Sprintf(`C:\Windows\System32\svchost.exe -k %s -p -s Svc%02d`, groups[i%len(groups)], i)
		}
		events = append(events, model.Event{
			ID:           fmt.Sprintf("svc-routine-%02d", i),
			CaseID:       "case",
			CollectionID: "acq",
			Host:         "WKSTN-01",
			EventType:    model.EventRegistryPersistence,
			ProcessName:  "svchost.exe",
			RegistryPath: fmt.Sprintf(`HKLM\SYSTEM\ControlSet001\Services\StockSvc%02d\ImagePath`, i),
			FilePath:     img,
			Timestamp:    base.Add(time.Duration(i+1) * time.Second),
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
				"registry_value_data":       img,
			},
		})
	}

	// Suspicious non-system binary written across ControlSet001 and ControlSet002:
	// must still fire cleanly, deduplicated to 1 finding rather than 2.
	events = append(events,
		model.Event{
			ID:           "svc-suspicious-cs1",
			CaseID:       "case",
			CollectionID: "acq",
			Host:         "WKSTN-01",
			EventType:    model.EventRegistryPersistence,
			ProcessName:  "updater.exe",
			ProcessPath:  `C:\Users\Public\updater.exe`,
			RegistryPath: `HKLM\SYSTEM\ControlSet001\Services\CustomUpdater\ImagePath`,
			FilePath:     `C:\Users\Public\updater.exe`,
			Timestamp:    base.Add(2 * time.Minute),
			Extra:        map[string]string{"registry_persistence_type": "service_image_path"},
		},
		model.Event{
			ID:           "svc-suspicious-cs2",
			CaseID:       "case",
			CollectionID: "acq",
			Host:         "WKSTN-01",
			EventType:    model.EventRegistryPersistence,
			ProcessName:  "updater.exe",
			ProcessPath:  `C:\Users\Public\updater.exe`,
			RegistryPath: `HKLM\SYSTEM\ControlSet002\Services\CustomUpdater\ImagePath`,
			FilePath:     `C:\Users\Public\updater.exe`,
			Timestamp:    base.Add(3 * time.Minute),
			Extra:        map[string]string{"registry_persistence_type": "service_image_path"},
		},
	)

	// Non-system svchost.exe path must NOT be suppressed.
	events = append(events, model.Event{
		ID:           "svc-fake-svchost",
		CaseID:       "case",
		CollectionID: "acq",
		Host:         "WKSTN-01",
		EventType:    model.EventServiceInstall,
		ProcessName:  "svchost.exe",
		FilePath:     `C:\Users\Public\svchost.exe -k netsvcs`,
		Timestamp:    base.Add(4 * time.Minute),
		Extra:        map[string]string{"service_name": "FakeHost"},
	})

	got := (executionThenPersistence{}).Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 (1 deduped suspicious updater + 1 non-system svchost): %+v", len(got), got)
	}
	if got[0].SupportingEvents[1] != "svc-suspicious-cs1" || got[0].Severity != model.SeverityMedium {
		t.Errorf("first finding = %+v, want medium svc-suspicious-cs1", got[0])
	}
	if got[1].SupportingEvents[1] != "svc-fake-svchost" {
		t.Errorf("second finding = %+v, want svc-fake-svchost", got[1])
	}
}
