package detect

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/store"
)

type countingEventSource struct {
	inner     model.EventSource
	loadCalls int
	allLoads  int
}

func (c *countingEventSource) Load(f model.EventFilter) ([]model.Event, error) {
	c.loadCalls++
	if f.All {
		c.allLoads++
	}
	return c.inner.Load(f)
}

func (c *countingEventSource) Refs() ([]model.EventRef, error) {
	return c.inner.Refs()
}

func (c *countingEventSource) Each(needExtra func(string) bool, fn func(model.Event) error) error {
	return c.inner.Each(needExtra, fn)
}

func (c *countingEventSource) EachIdentity(fn func(model.Event) error) error {
	if fast, ok := c.inner.(interface {
		EachIdentity(func(model.Event) error) error
	}); ok {
		return fast.EachIdentity(fn)
	}
	return c.inner.Each(func(string) bool { return true }, fn)
}

func seedDetectMixedCase(tb testing.TB, bulkUsn, extraSecurity int) (*store.Store, string, []model.Event) {
	tb.Helper()
	st, err := store.Open(filepath.Join(tb.TempDir(), "detect-scale.db"))
	if err != nil {
		tb.Fatalf("open store: %v", err)
	}
	tb.Cleanup(func() { st.Close() })

	caseID := "case-detect-scale"
	collID := "col-detect-scale"
	sfUsn := "sf-usn"
	sfEvtx := "sf-evtx"
	base := time.Date(2026, 3, 15, 9, 0, 0, 0, time.UTC)

	if err := st.CreateCase(model.Case{ID: caseID, Name: "Detect Scale Case", Status: model.CaseStatusIngested, CreatedAt: base, UpdatedAt: base}); err != nil {
		tb.Fatalf("create case: %v", err)
	}
	col := model.Collection{ID: collID, CaseID: caseID, CreatedAt: base, SourceType: model.SourceTypeDiskImage, IngestionStatus: model.CollectionStatusIngested}
	files := []model.SourceFile{
		{ID: sfUsn, CaseID: caseID, CollectionID: collID, OriginalFilename: "$J", Path: "C/$Extend/$UsnJrnl:$J", ArtifactType: model.ArtifactUsnJournal, Parser: "usnjrnl@1", Supported: true, SHA256: "sha-usn-detect", ImportStatus: model.SourceFileImported, DiscoveredAt: base},
		{ID: sfEvtx, CaseID: caseID, CollectionID: collID, OriginalFilename: "Security.evtx", Path: "C/Windows/System32/winevt/Logs/Security.evtx", ArtifactType: model.ArtifactWindowsEventLog, Parser: "evtx@1", Supported: true, SHA256: "sha-evtx-detect", ImportStatus: model.SourceFileImported, DiscoveredAt: base},
	}
	if err := st.CreateCollectionWithSourceFiles(col, files); err != nil {
		tb.Fatalf("create collection: %v", err)
	}

	all := make([]model.Event, 0, bulkUsn+extraSecurity+20)
	const chunk = 1000
	batch := make([]model.Event, 0, chunk)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := st.SaveEvents(batch); err != nil {
			tb.Fatalf("save events: %v", err)
		}
		batch = batch[:0]
	}

	add := func(e model.Event) {
		e.CaseID = caseID
		e.CollectionID = collID
		if e.DedupHash == "" {
			e.DedupHash = "dh-" + e.ID
		}
		if e.Confidence == 0 {
			e.Confidence = 1.0
		}
		all = append(all, e)
		batch = append(batch, e)
		if len(batch) == chunk {
			flush()
		}
	}

	// 1. High-volume USN journal noise that no rule needs.
	for i := 0; i < bulkUsn; i++ {
		add(model.Event{
			ID:           fmt.Sprintf("usn-%06d", i),
			Timestamp:    base.Add(time.Duration(i) * time.Millisecond),
			Host:         "host01",
			EventType:    model.EventUsnCreate,
			FilePath:     fmt.Sprintf(`C:\Windows\Temp\item_%06d.dat`, i),
			ArtifactType: model.ArtifactUsnJournal,
			SourceFileID: sfUsn,
			Parser:       "usnjrnl@1",
			Extra:        map[string]string{"usn_reason": "FILE_CREATE"},
		})
	}

	// 2. Realistic rule-triggering events spanning shared and single-use rules.
	sigBase := base.Add(10 * time.Minute)
	add(model.Event{
		ID:                "sig-office-ps",
		Timestamp:         sigBase,
		Host:              "host01",
		User:              "user01",
		EventType:         model.EventProcessCreate,
		ProcessName:       "powershell.exe",
		ProcessPath:       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		ParentProcessName: "winword.exe",
		ParentProcessPath: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`,
		PID:               4200,
		PPID:              2100,
		CommandLine:       "powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
		ArtifactType:      model.ArtifactWindowsEventLog,
		SourceFileID:      sfEvtx,
		Parser:            "evtx@1",
		Extra:             map[string]string{"domain": "example.test"},
	})
	add(model.Event{
		ID:           "sig-runkey",
		Timestamp:    sigBase.Add(20 * time.Second),
		Host:         "host01",
		User:         "user01",
		EventType:    model.EventRegistryRunKey,
		ProcessName:  "powershell.exe",
		ProcessPath:  `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		RegistryPath: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`,
		FilePath:     `C:\Users\Public\updater.exe`,
		ArtifactType: model.ArtifactRegistryHive,
		SourceFileID: sfEvtx,
		Parser:       "registry@1",
	})
	add(model.Event{
		ID:              "sig-net",
		Timestamp:       sigBase.Add(30 * time.Second),
		Host:            "host01",
		User:            "user01",
		EventType:       model.EventNetworkConnection,
		ProcessName:     "powershell.exe",
		ProcessPath:     `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		PID:             4200,
		NetworkSource:   "192.0.2.10",
		NetworkDest:     "198.51.100.44",
		NetworkDestPort: 443,
		ArtifactType:    model.ArtifactWindowsEventLog,
		SourceFileID:    sfEvtx,
		Parser:          "evtx@1",
	})
	add(model.Event{
		ID:           "sig-logclear",
		Timestamp:    sigBase.Add(40 * time.Second),
		Host:         "host01",
		User:         "admin01",
		EventType:    model.EventLogCleared,
		EventID:      1102,
		ArtifactType: model.ArtifactWindowsEventLog,
		SourceFileID: sfEvtx,
		Parser:       "evtx@1",
	})
	for f := 0; f < 6; f++ {
		add(model.Event{
			ID:            fmt.Sprintf("sig-fail-%d", f),
			Timestamp:     sigBase.Add(time.Duration(60+f) * time.Second),
			Host:          "host01",
			User:          "admin01",
			EventType:     model.EventLogonFailure,
			NetworkSource: "203.0.113.5",
			ArtifactType:  model.ArtifactWindowsEventLog,
			SourceFileID:  sfEvtx,
			Parser:        "evtx@1",
			Extra:         map[string]string{"logon_type": "10", "source_ip": "203.0.113.5"},
		})
	}
	add(model.Event{
		ID:            "sig-ok-logon",
		Timestamp:     sigBase.Add(75 * time.Second),
		Host:          "host01",
		User:          "admin01",
		EventType:     model.EventLogonSuccess,
		NetworkSource: "203.0.113.5",
		ArtifactType:  model.ArtifactWindowsEventLog,
		SourceFileID:  sfEvtx,
		Parser:        "evtx@1",
		Extra:         map[string]string{"logon_type": "10", "source_ip": "203.0.113.5"},
	})
	add(model.Event{
		ID:           "sig-priv-logon",
		Timestamp:    sigBase.Add(76 * time.Second),
		Host:         "host01",
		User:         "admin01",
		EventType:    model.EventPrivilegedLogon,
		ArtifactType: model.ArtifactWindowsEventLog,
		SourceFileID: sfEvtx,
		Parser:       "evtx@1",
		Extra:        map[string]string{"privilege_list": "SeDebugPrivilege"},
	})

	// 3. Routine security/process background events.
	secBase := sigBase.Add(2 * time.Minute)
	for i := 0; i < extraSecurity; i++ {
		et := model.EventProcessCreate
		proc := "svchost.exe"
		if i%3 == 1 {
			et = model.EventLogonSuccess
			proc = ""
		} else if i%3 == 2 {
			et = model.EventNetworkConnection
			proc = "chrome.exe"
		}
		add(model.Event{
			ID:              fmt.Sprintf("bg-sec-%06d", i),
			Timestamp:       secBase.Add(time.Duration(i) * time.Millisecond),
			Host:            "host01",
			User:            "user01",
			EventType:       et,
			ProcessName:     proc,
			NetworkDest:     "198.51.100.1",
			NetworkDestPort: 443,
			ArtifactType:    model.ArtifactWindowsEventLog,
			SourceFileID:    sfEvtx,
			Parser:          "evtx@1",
		})
	}
	flush()
	return st, caseID, all
}

func TestRunFrom_StoreParityWithRunOnMixedDataset(t *testing.T) {
	st, caseID, _ := seedDetectMixedCase(t, 2000, 200)

	allEvents, err := st.ListEvents(caseID)
	if err != nil {
		t.Fatal(err)
	}
	want := withoutCreatedAt(Run(caseID, allEvents))
	if len(want) == 0 {
		t.Fatal("expected findings on seeded mixed dataset")
	}

	counter := &countingEventSource{inner: st.EventSourceFor(caseID)}
	gotRaw, err := RunFrom(caseID, counter)
	if err != nil {
		t.Fatal(err)
	}
	got := withoutCreatedAt(gotRaw)

	if mustJSON(t, got) != mustJSON(t, want) {
		t.Fatalf("RunFrom(store) findings differ from Run(allEvents):\ngot  (%d): %s\nwant (%d): %s", len(got), mustJSON(t, got), len(want), mustJSON(t, want))
	}
	if counter.allLoads != 0 {
		t.Errorf("RunFrom executed %d full-case loads; want 0", counter.allLoads)
	}
	if counter.loadCalls >= len(All()) {
		t.Errorf("RunFrom executed %d Load calls across %d rules; expected shared-filter batching to reduce redundant loads", counter.loadCalls, len(All()))
	}
	t.Logf("parity verified: %d findings, %d rules evaluated in %d EventSource.Load calls (0 full loads)", len(got), len(All()), counter.loadCalls)
}

func BenchmarkDetect_RunFullSliceVsRunFromStore_50k(b *testing.B) {
	st, caseID, _ := seedDetectMixedCase(b, 48000, 2000)

	b.Run("ListEventsAll_Then_Run_50k", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, err := st.ListEvents(caseID)
			if err != nil {
				b.Fatal(err)
			}
			fs := Run(caseID, evs)
			if len(fs) == 0 {
				b.Fatal("expected findings")
			}
		}
	})

	b.Run("RunFrom_Store_SQLPushdown_50k", func(b *testing.B) {
		b.ReportAllocs()
		src := st.EventSourceFor(caseID)
		for i := 0; i < b.N; i++ {
			fs, err := RunFrom(caseID, src)
			if err != nil {
				b.Fatal(err)
			}
			if len(fs) == 0 {
				b.Fatal("expected findings")
			}
		}
	})
}
