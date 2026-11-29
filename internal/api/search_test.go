package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func seedSearchCase(t *testing.T, svc *Service, caseName string, files []model.SourceFile, events []model.Event, findings []model.Finding, corrs []model.Correlation) model.Case {
	t.Helper()
	c, err := svc.CreateCase(caseName, "Global search test case")
	if err != nil {
		t.Fatalf("CreateCase(%q): %v", caseName, err)
	}
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	col := model.Collection{
		ID:              "col-" + c.ID,
		CaseID:          c.ID,
		CreatedAt:       now,
		SourceType:      model.SourceTypeLocalPath,
		IngestionStatus: model.CollectionStatusIngested,
	}
	if len(files) == 0 {
		files = []model.SourceFile{
			{
				ID:               "sf-" + c.ID,
				CaseID:           c.ID,
				CollectionID:     col.ID,
				OriginalFilename: "security.evtx.csv",
				Path:             "Windows/System32/winevt/Logs/security.evtx.csv",
				ArtifactType:     model.ArtifactWindowsEventLog,
				Parser:           "evtxcsv@1",
				Supported:        true,
				ImportStatus:     model.SourceFileImported,
				EventCount:       len(events),
				DiscoveredAt:     now,
			},
		}
	} else {
		for i := range files {
			if files[i].CaseID == "" {
				files[i].CaseID = c.ID
			}
			if files[i].CollectionID == "" {
				files[i].CollectionID = col.ID
			}
			if files[i].DiscoveredAt.IsZero() {
				files[i].DiscoveredAt = now
			}
		}
	}
	if err := svc.store.CreateCollectionWithSourceFiles(col, files); err != nil {
		t.Fatalf("CreateCollectionWithSourceFiles: %v", err)
	}

	defaultSFID := files[0].ID
	for i := range events {
		if events[i].CaseID == "" {
			events[i].CaseID = c.ID
		}
		if events[i].CollectionID == "" {
			events[i].CollectionID = col.ID
		}
		if events[i].SourceFileID == "" {
			events[i].SourceFileID = defaultSFID
		}
		if events[i].ArtifactType == "" {
			events[i].ArtifactType = model.ArtifactWindowsEventLog
		}
		if events[i].Parser == "" {
			events[i].Parser = "evtxcsv@1"
		}
	}
	if len(events) > 0 {
		if err := svc.store.SaveEvents(events); err != nil {
			t.Fatalf("SaveEvents: %v", err)
		}
	}
	for i := range findings {
		if findings[i].CaseID == "" {
			findings[i].CaseID = c.ID
		}
	}
	if len(findings) > 0 {
		if err := svc.store.SaveFindings(findings); err != nil {
			t.Fatalf("SaveFindings: %v", err)
		}
	}
	for i := range corrs {
		if corrs[i].CaseID == "" {
			corrs[i].CaseID = c.ID
		}
	}
	if len(corrs) > 0 {
		if err := svc.store.SaveCorrelations(corrs); err != nil {
			t.Fatalf("SaveCorrelations: %v", err)
		}
	}
	return c
}

func TestCaseSearch_AllFiveBucketsAndSortingAndLimits(t *testing.T) {
	svc := newTestService(t)
	mux := routerFor(svc)

	t1 := time.Date(2026, 6, 15, 8, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	files := []model.SourceFile{
		{
			ID:               "sf-beacon-1",
			OriginalFilename: "beacon_trace.evtx.csv",
			Path:             "triage/logs/beacon_trace.evtx.csv",
			ArtifactType:     model.ArtifactWindowsEventLog,
			Parser:           "evtxcsv@1",
			Supported:        true,
			SHA256:           "deadbeef0000111122223333444455556666777788889999aaaabbbbccccdddd",
			ImportStatus:     model.SourceFileImported,
			EventCount:       12,
		},
		{
			ID:               "sf-other-2",
			OriginalFilename: "unrelated.log",
			Path:             "triage/logs/unrelated.log",
			ArtifactType:     model.ArtifactSyslog,
			Parser:           "syslog@1",
			Supported:        true,
			ImportStatus:     model.SourceFileDiscovered,
		},
	}

	events := []model.Event{
		{
			ID:            "ev-beacon-1",
			SourceFileID:  "sf-beacon-1",
			Timestamp:     t1,
			Host:          "WKSTN-01",
			User:          "alice",
			EventType:     model.EventProcessCreate,
			ProcessName:   "powershell.exe",
			CommandLine:   "powershell.exe -enc beacon-c2.example/stage1",
			FilePath:      `C:\Users\alice\AppData\Local\Temp\beacon.exe`,
			NetworkDest:   "beacon-c2.example",
			NetworkSource: "10.0.0.15",
		},
		{
			ID:           "ev-beacon-2",
			SourceFileID: "sf-beacon-1",
			Timestamp:    t2,
			Host:         "WKSTN-01",
			User:         "alice",
			EventType:    model.EventNetworkConnection,
			ProcessName:  "beacon.exe",
			NetworkDest:  "198.51.100.1", // documentation IP excluded from public IOCs, still an event
			Extra:        map[string]string{"url": "https://beacon-c2.example/checkin"},
		},
		{
			ID:           "ev-beacon-3",
			SourceFileID: "sf-beacon-1",
			Timestamp:    t3,
			Host:         "WKSTN-01",
			User:         "alice",
			EventType:    model.EventNetworkConnection,
			ProcessName:  "beacon.exe",
			NetworkDest:  "8.8.4.4",
			Extra:        map[string]string{"url": "https://beacon-c2.example/exfil"},
		},
	}
	// Add extra matching events to verify total count vs limit truncation.
	for i := 0; i < 9; i++ {
		events = append(events, model.Event{
			ID:           "ev-beacon-extra-" + string(rune('a'+i)),
			SourceFileID: "sf-beacon-1",
			Timestamp:    t1.Add(time.Duration(i+1) * time.Minute),
			Host:         "WKSTN-01",
			User:         "bob",
			EventType:    model.EventProcessCreate,
			ProcessName:  "cmd.exe",
			CommandLine:  "cmd.exe /c echo beacon check",
		})
	}

	findings := []model.Finding{
		{
			ID:               "f-low",
			RuleID:           "rule-beacon-low",
			Title:            "Low beacon anomaly",
			Severity:         model.SeverityLow,
			Confidence:       model.ConfidenceLow,
			Description:      "Observed beacon string in command line",
			SupportingEvents: []string{"ev-beacon-1"},
			Techniques:       []string{"T1059.001"},
			FirstSeen:        t3,
			LastSeen:         t3,
		},
		{
			ID:               "f-crit-older",
			RuleID:           "rule-beacon-crit-1",
			Title:            "Critical beacon C2 execution",
			Severity:         model.SeverityCritical,
			Confidence:       model.ConfidenceHigh,
			Description:      "Confirmed beacon staging to https://beacon-c2.example/stage1",
			SupportingEvents: []string{"ev-beacon-1", "ev-beacon-3"},
			Techniques:       []string{"T1071.001"},
			FirstSeen:        t1,
			LastSeen:         t2,
		},
		{
			ID:               "f-crit-newer",
			RuleID:           "rule-beacon-crit-2",
			Title:            "Critical beacon persistence",
			Severity:         model.SeverityCritical,
			Confidence:       model.ConfidenceHigh,
			Description:      "Secondary beacon persistence observed",
			SupportingEvents: []string{"ev-beacon-3"},
			Techniques:       []string{"T1547.001"},
			FirstSeen:        t3,
			LastSeen:         t3,
		},
	}

	corrs := []model.Correlation{
		{
			ID:          "corr-beacon-1",
			Type:        model.CorrelationProcessChain,
			Title:       "PowerShell to beacon execution chain",
			Description: "Parent powershell.exe spawned beacon.exe and contacted C2",
			EventIDs:    []string{"ev-beacon-1", "ev-beacon-3"},
			FirstSeen:   t1,
			LastSeen:    t3,
		},
	}

	c := seedSearchCase(t, svc, "Beacon Investigation", files, events, findings, corrs)

	var resp CaseSearchResponse
	rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=BEACON&limit=2", nil, &resp)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	if resp.CaseID != c.ID {
		t.Errorf("case_id = %q, want %q", resp.CaseID, c.ID)
	}
	if resp.Query != "BEACON" {
		t.Errorf("query = %q, want %q", resp.Query, "BEACON")
	}
	if resp.Limit != 2 {
		t.Errorf("limit = %d, want 2", resp.Limit)
	}

	// Counts reflect total matches before limit truncation.
	if resp.Counts.Findings != 3 {
		t.Errorf("counts.findings = %d, want 3", resp.Counts.Findings)
	}
	if resp.Counts.Events != 12 {
		t.Errorf("counts.events = %d, want 12", resp.Counts.Events)
	}
	if resp.Counts.Correlations != 1 {
		t.Errorf("counts.correlations = %d, want 1", resp.Counts.Correlations)
	}
	if resp.Counts.Files != 1 {
		t.Errorf("counts.files = %d, want 1", resp.Counts.Files)
	}
	if resp.Counts.IOCs < 1 {
		t.Errorf("counts.iocs = %d, want >= 1 (got iocs=%+v)", resp.Counts.IOCs, resp.IOCs)
	}
	wantTotal := resp.Counts.Findings + resp.Counts.Events + resp.Counts.Correlations + resp.Counts.Files + resp.Counts.IOCs
	if resp.Counts.Total != wantTotal {
		t.Errorf("counts.total = %d, want %d", resp.Counts.Total, wantTotal)
	}

	// Per-category slices respect limit=2.
	if len(resp.Findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2", len(resp.Findings))
	}
	// Severity sort: critical > low; within critical, newer first_seen comes first.
	if resp.Findings[0].ID != "f-crit-newer" || resp.Findings[1].ID != "f-crit-older" {
		t.Errorf("finding sort order = [%s, %s], want [f-crit-newer, f-crit-older]", resp.Findings[0].ID, resp.Findings[1].ID)
	}
	if len(resp.Events) != 2 {
		t.Fatalf("len(events) = %d, want 2", len(resp.Events))
	}
	if resp.Events[0].Snippet == "" {
		t.Errorf("expected non-empty snippet on event hit: %+v", resp.Events[0])
	}
	if len(resp.Correlations) != 1 || resp.Correlations[0].ID != "corr-beacon-1" {
		t.Errorf("correlations = %+v, want [corr-beacon-1]", resp.Correlations)
	}
	if len(resp.Files) != 1 || resp.Files[0].ID != "sf-beacon-1" {
		t.Errorf("files = %+v, want [sf-beacon-1]", resp.Files)
	}
	if len(resp.IOCs) == 0 || len(resp.IOCs) > 2 {
		t.Errorf("len(iocs) = %d, want 1..2", len(resp.IOCs))
	}

	// Verify file SHA-256 search and technique search also match.
	var shaResp CaseSearchResponse
	rec = doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=deadbeef00001111", nil, &shaResp)
	if rec.Code != http.StatusOK || shaResp.Counts.Files != 1 {
		t.Fatalf("sha256 search: code=%d files=%d", rec.Code, shaResp.Counts.Files)
	}

	var techResp CaseSearchResponse
	rec = doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=T1071.001", nil, &techResp)
	if rec.Code != http.StatusOK || techResp.Counts.Findings != 1 || techResp.Findings[0].ID != "f-crit-older" {
		t.Fatalf("technique search: code=%d findings=%+v", rec.Code, techResp.Findings)
	}
}

func TestCaseSearch_LiteralWildcardEscaping(t *testing.T) {
	svc := newTestService(t)
	mux := routerFor(svc)

	now := time.Date(2026, 6, 15, 11, 0, 0, 0, time.UTC)
	c := seedSearchCase(t, svc, "Wildcard Escape Case",
		[]model.SourceFile{
			{
				ID:               "sf-lit-1",
				OriginalFilename: "report_100%_final.csv",
				Path:             "files/report_100%_final.csv",
				ArtifactType:     model.ArtifactWindowsEventLog,
				Parser:           "evtxcsv@1",
				Supported:        true,
				SHA256:           "1111111111111111111111111111111111111111111111111111111111111111",
				ImportStatus:     model.SourceFileImported,
			},
			{
				ID:               "sf-lit-2",
				OriginalFilename: "reportX1000Xfinal.csv",
				Path:             "files/reportX1000Xfinal.csv",
				ArtifactType:     model.ArtifactWindowsEventLog,
				Parser:           "evtxcsv@1",
				Supported:        true,
				SHA256:           "2222222222222222222222222222222222222222222222222222222222222222",
				ImportStatus:     model.SourceFileImported,
			},
		},
		[]model.Event{
			{
				ID:           "ev-percent-literal",
				SourceFileID: "sf-lit-1",
				Timestamp:    now,
				EventType:    model.EventProcessCreate,
				ProcessName:  "cmd.exe",
				CommandLine:  "cmd.exe /c echo 100%_exact_match",
			},
			{
				ID:           "ev-percent-nonmatch",
				SourceFileID: "sf-lit-2",
				Timestamp:    now.Add(time.Second),
				EventType:    model.EventProcessCreate,
				ProcessName:  "cmd.exe",
				CommandLine:  "cmd.exe /c echo 100999XexactXmatch",
			},
		},
		nil,
		nil,
	)

	var resp CaseSearchResponse
	rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q="+url.QueryEscape("100%_"), nil, &resp)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if resp.Counts.Events != 1 || len(resp.Events) != 1 || resp.Events[0].ID != "ev-percent-literal" {
		t.Errorf("literal %%/_ event match failed: counts.events=%d events=%+v", resp.Counts.Events, resp.Events)
	}
	if resp.Counts.Files != 1 || len(resp.Files) != 1 || resp.Files[0].ID != "sf-lit-1" {
		t.Errorf("literal %%/_ file match failed: counts.files=%d files=%+v", resp.Counts.Files, resp.Files)
	}

	// Single underscore must not match arbitrary single character.
	var respUnder CaseSearchResponse
	rec = doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q="+url.QueryEscape("exact_match"), nil, &respUnder)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if respUnder.Counts.Events != 1 || respUnder.Events[0].ID != "ev-percent-literal" {
		t.Errorf("underscore acted as wildcard: events=%+v", respUnder.Events)
	}
}

func TestCaseSearch_StrictCrossCaseIsolation(t *testing.T) {
	svc := newTestService(t)
	mux := routerFor(svc)

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	caseA := seedSearchCase(t, svc, "Case Alpha",
		[]model.SourceFile{
			{
				ID:               "sf-alpha",
				OriginalFilename: "alpha_sharedtoken_artifact.evtx.csv",
				Path:             "alpha/alpha_sharedtoken_artifact.evtx.csv",
				ArtifactType:     model.ArtifactWindowsEventLog,
				Parser:           "evtxcsv@1",
				Supported:        true,
				SHA256:           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				ImportStatus:     model.SourceFileImported,
			},
		},
		[]model.Event{
			{
				ID:           "ev-alpha",
				SourceFileID: "sf-alpha",
				Timestamp:    now,
				Host:         "ALPHA-HOST",
				User:         "alpha_user",
				EventType:    model.EventProcessCreate,
				ProcessName:  "alpha.exe",
				CommandLine:  "alpha.exe --tag sharedtoken --c2 https://alpha-only.example/p",
				NetworkDest:  "alpha-only.example",
			},
		},
		[]model.Finding{
			{
				ID:               "f-alpha",
				RuleID:           "rule-sharedtoken-alpha",
				Title:            "Alpha sharedtoken finding",
				Severity:         model.SeverityHigh,
				Confidence:       model.ConfidenceHigh,
				Description:      "Alpha finding referencing https://alpha-only.example/p",
				SupportingEvents: []string{"ev-alpha"},
				FirstSeen:        now,
				LastSeen:         now,
			},
		},
		[]model.Correlation{
			{
				ID:          "corr-alpha",
				Type:        model.CorrelationEntity,
				Title:       "Alpha sharedtoken correlation",
				Description: "Alpha correlation detail",
				EventIDs:    []string{"ev-alpha"},
				FirstSeen:   now,
				LastSeen:    now,
			},
		},
	)

	caseB := seedSearchCase(t, svc, "Case Beta",
		[]model.SourceFile{
			{
				ID:               "sf-beta",
				OriginalFilename: "beta_only_secret_sharedtoken.evtx.csv",
				Path:             "beta/beta_only_secret_sharedtoken.evtx.csv",
				ArtifactType:     model.ArtifactWindowsEventLog,
				Parser:           "evtxcsv@1",
				Supported:        true,
				ImportStatus:     model.SourceFileImported,
			},
		},
		[]model.Event{
			{
				ID:           "ev-beta",
				SourceFileID: "sf-beta",
				Timestamp:    now,
				Host:         "BETA-HOST",
				User:         "beta_secret_user",
				EventType:    model.EventProcessCreate,
				ProcessName:  "beta_secret.exe",
				CommandLine:  "beta_secret.exe --tag sharedtoken --c2 https://beta-only-secret.example/q",
				NetworkDest:  "beta-only-secret.example",
			},
		},
		[]model.Finding{
			{
				ID:               "f-beta",
				RuleID:           "rule-beta-only-secret",
				Title:            "Beta only secret sharedtoken finding",
				Severity:         model.SeverityCritical,
				Confidence:       model.ConfidenceHigh,
				Description:      "Beta secret finding https://beta-only-secret.example/q",
				SupportingEvents: []string{"ev-beta"},
				FirstSeen:        now,
				LastSeen:         now,
			},
		},
		[]model.Correlation{
			{
				ID:          "corr-beta",
				Type:        model.CorrelationEntity,
				Title:       "Beta only secret sharedtoken correlation",
				Description: "Beta secret correlation",
				EventIDs:    []string{"ev-beta"},
				FirstSeen:   now,
				LastSeen:    now,
			},
		},
	)
	_ = caseB

	// 1. Searching Case A for a Case-B-only token MUST return zero results in every bucket.
	var leakResp CaseSearchResponse
	rec := doJSON(t, mux, "GET", "/api/cases/"+caseA.ID+"/search?q=beta", nil, &leakResp)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if leakResp.Counts.Total != 0 ||
		len(leakResp.Findings) != 0 ||
		len(leakResp.Events) != 0 ||
		len(leakResp.Correlations) != 0 ||
		len(leakResp.Files) != 0 ||
		len(leakResp.IOCs) != 0 {
		t.Fatalf("CROSS-CASE LEAK DETECTED in Case A for Case B token: %+v", leakResp)
	}

	// 2. Searching Case A for a shared token MUST return ONLY Case A items, never Case B.
	var sharedResp CaseSearchResponse
	rec = doJSON(t, mux, "GET", "/api/cases/"+caseA.ID+"/search?q=sharedtoken", nil, &sharedResp)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if sharedResp.Counts.Findings != 1 || sharedResp.Findings[0].ID != "f-alpha" {
		t.Errorf("findings leak or mismatch: %+v", sharedResp.Findings)
	}
	if sharedResp.Counts.Events != 1 || sharedResp.Events[0].ID != "ev-alpha" {
		t.Errorf("events leak or mismatch: %+v", sharedResp.Events)
	}
	if sharedResp.Counts.Correlations != 1 || sharedResp.Correlations[0].ID != "corr-alpha" {
		t.Errorf("correlations leak or mismatch: %+v", sharedResp.Correlations)
	}
	if sharedResp.Counts.Files != 1 || sharedResp.Files[0].ID != "sf-alpha" {
		t.Errorf("files leak or mismatch: %+v", sharedResp.Files)
	}
	for _, ioc := range sharedResp.IOCs {
		if strings.Contains(strings.ToLower(ioc.Value), "beta") {
			t.Errorf("IOC leak from Case B: %+v", ioc)
		}
	}
}

func TestCaseSearch_ValidationAndErrors(t *testing.T) {
	svc := newTestService(t)
	mux := routerFor(svc)

	c := seedSearchCase(t, svc, "Validation Case", nil, nil, nil, nil)

	// Missing q -> 400
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search", nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("missing q: status = %d, want 400", rec.Code)
	}
	// Empty / whitespace q -> 400
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=%20%20%09", nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("whitespace q: status = %d, want 400", rec.Code)
	}
	// Oversized q (257 chars) -> 400
	over := strings.Repeat("a", 257)
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q="+over, nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized q: status = %d, want 400", rec.Code)
	}
	// Exact boundary q (256 chars) -> 200
	exact := strings.Repeat("a", 256)
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q="+exact, nil, nil); rec.Code != http.StatusOK {
		t.Errorf("256-char q: status = %d, want 200", rec.Code)
	}
	// Non-integer limit -> 400
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=test&limit=abc", nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("non-int limit: status = %d, want 400", rec.Code)
	}
	// Limit clamping: 0 -> 1, 99 -> 20, omitted -> 8
	var resp CaseSearchResponse
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=test&limit=0", nil, &resp); rec.Code != http.StatusOK || resp.Limit != 1 {
		t.Errorf("limit=0: code=%d limit=%d, want 200/1", rec.Code, resp.Limit)
	}
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=test&limit=99", nil, &resp); rec.Code != http.StatusOK || resp.Limit != 20 {
		t.Errorf("limit=99: code=%d limit=%d, want 200/20", rec.Code, resp.Limit)
	}
	if rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/search?q=test", nil, &resp); rec.Code != http.StatusOK || resp.Limit != 8 {
		t.Errorf("default limit: code=%d limit=%d, want 200/8", rec.Code, resp.Limit)
	}
	// Missing case -> 404
	if rec := doJSON(t, mux, "GET", "/api/cases/nonexistent-case-id/search?q=test", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("missing case: status = %d, want 404", rec.Code)
	}
}
