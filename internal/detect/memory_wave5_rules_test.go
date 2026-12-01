package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestMemoryFindEvilHighSignal_CriticalAndHighTypes(t *testing.T) {
	base := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	rule := memoryFindEvilHighSignal{}

	events := []model.Event{
		// Critical types (including mixed-case findevil_type)
		{
			ID: "fe-crit-1", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "svchost.exe", PID: 1420,
			Extra: map[string]string{
				"pid": "1420", "process": "svchost.exe", "findevil_type": "pe_inject",
				"address": "0x000001a00000", "end_address": "0x000001a20000",
				"description": "Unbacked PE header in private memory", "memory_source": "memprocfs.findevil",
			},
		},
		{
			ID: "fe-crit-2", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "chrome.exe", PID: 2048,
			Extra: map[string]string{
				"pid": "2048", "process": "chrome.exe", "findevil_type": "YARA_HIT",
				"address": "0x000002b00000", "rule_name": "synthetic_c2_implant_v1",
				"description":   "YARA hit inside browser process must never be suppressed",
				"memory_source": "memprocfs.findevil",
			},
		},
		{
			ID: "fe-crit-3", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(2 * time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "explorer.exe", PID: 3100,
			Extra: map[string]string{
				"pid": "3100", "process": "explorer.exe", "findevil_type": "SLEEPING_BEACON",
				"address": "0x000003c00000", "description": "Ekko sleep obfuscation timer pattern",
			},
		},
		{
			ID: "fe-crit-4", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(3 * time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "System", PID: 4,
			Extra: map[string]string{
				"pid": "4", "process": "System", "findevil_type": "DRIVER_UNLINKED",
				"address": "0xfffff80012340000", "description": "Unlinked driver object in pool",
			},
		},
		// High types (ConfidenceHigh)
		{
			ID: "fe-high-1", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(4 * time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "rundll32.exe", PID: 4412,
			Extra: map[string]string{
				"pid": "4412", "process": "rundll32.exe", "findevil_type": "THREAD_UNBACKED",
				"address": "0x000004d00000", "description": "Thread start address outside loaded modules",
			},
		},
		{
			ID: "fe-high-2", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(5 * time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "notepad.exe", PID: 5500,
			Extra: map[string]string{
				"pid": "5500", "process": "notepad.exe", "findevil_type": "RWX",
				"address": "0x000005e00000", "description": "Private PAGE_EXECUTE_READWRITE page",
			},
		},
		// Unknown/benign type -> ignored
		{
			ID: "fe-ignored-1", CaseID: "case-w5", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base.Add(6 * time.Second), ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryFindEvilHit,
			ProcessName: "notepad.exe", PID: 5500,
			Extra: map[string]string{
				"pid": "5500", "process": "notepad.exe", "findevil_type": "INFO_NOTE",
			},
		},
	}

	findings := rule.Evaluate(events)
	if len(findings) != 6 {
		t.Fatalf("got %d findings, want 6: %+v", len(findings), findings)
	}

	byTitle := map[string]model.Finding{}
	for _, f := range findings {
		byTitle[f.Title] = f
	}

	// Verify chrome.exe YARA_HIT was NOT suppressed and is CRITICAL / HIGH.
	foundChromeYara := false
	for _, f := range findings {
		if strings.Contains(f.Title, "YARA_HIT") && strings.Contains(f.Title, "chrome.exe") {
			foundChromeYara = true
			if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
				t.Errorf("chrome YARA_HIT got %s/%s, want critical/high", f.Severity, f.Confidence)
			}
			if !strings.Contains(f.Description, "synthetic_c2_implant_v1") {
				t.Errorf("expected rule_name in description: %s", f.Description)
			}
		}
		if strings.Contains(f.Title, "THREAD_UNBACKED") {
			if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
				t.Errorf("THREAD_UNBACKED got %s/%s, want high/high", f.Severity, f.Confidence)
			}
		}
		if strings.Contains(f.Title, "RWX") && strings.Contains(f.Title, "notepad.exe") {
			if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceMedium {
				t.Errorf("notepad RWX got %s/%s, want high/medium", f.Severity, f.Confidence)
			}
		}
	}
	if !foundChromeYara {
		t.Fatalf("expected chrome.exe YARA_HIT finding, got titles: %v", byTitle)
	}
}

func TestMemoryFindEvilHighSignal_JITAllowlistAppliesOnlyToHeuristicRWXAndPrivateExec(t *testing.T) {
	base := time.Date(2026, 8, 1, 12, 10, 0, 0, time.UTC)
	rule := memoryFindEvilHighSignal{}

	allowlisted := []string{
		"chrome.exe", "msedge.exe", "firefox.exe", "code.exe", "teams.exe",
		"java.exe", "javaw.exe", "node.exe", "dotnet.exe", "w3wp.exe", "sqlservr.exe",
	}

	var suppressedEvents []model.Event
	for i, proc := range allowlisted {
		suppressedEvents = append(suppressedEvents,
			model.Event{
				ID: "rwx-" + proc, CaseID: "case-w5", Host: "APP-01.example.org", Timestamp: base.Add(time.Duration(i) * time.Second),
				EventType: eventMemoryFindEvilHit, ProcessName: proc, PID: int64(1000 + i),
				Extra: map[string]string{"findevil_type": "RWX", "address": "0x10000"},
			},
			model.Event{
				ID: "pexec-" + proc, CaseID: "case-w5", Host: "APP-01.example.org", Timestamp: base.Add(time.Duration(i) * time.Second),
				EventType: eventMemoryFindEvilHit, ProcessName: proc, PID: int64(2000 + i),
				Extra: map[string]string{"findevil_type": "PRIVATE_EXEC", "address": "0x20000"},
			},
		)
	}
	if got := rule.Evaluate(suppressedEvents); len(got) != 0 {
		t.Fatalf("expected 0 findings for allowlisted JIT/browser RWX & PRIVATE_EXEC, got %d: %+v", len(got), got)
	}

	// Never suppress PE_INJECT, PE_PATCHED, PROC_HOLLOW, YARA_HIT, SLEEPING_BEACON on allowlisted browsers/JITs.
	mustFireTypes := []string{"PE_INJECT", "PE_PATCHED", "PROC_HOLLOW", "YARA_HIT", "SLEEPING_BEACON", "PE_HDR_MOD", "THREAD_UNBACKED"}
	var mustFireEvents []model.Event
	for i, feType := range mustFireTypes {
		mustFireEvents = append(mustFireEvents, model.Event{
			ID: "must-" + feType, CaseID: "case-w5", Host: "APP-01.example.org", Timestamp: base.Add(time.Duration(i) * time.Second),
			EventType: eventMemoryFindEvilHit, ProcessName: `C:\Program Files\Java\bin\java.exe`, PID: 3333,
			Extra: map[string]string{"findevil_type": feType, "address": "0x30000"},
		})
	}
	got := rule.Evaluate(mustFireEvents)
	if len(got) != len(mustFireTypes) {
		t.Fatalf("got %d findings for non-suppressed types on java.exe, want %d", len(got), len(mustFireTypes))
	}
}

func TestMemoryFindEvilHighSignal_GroupingRedactionUndatedAndFilterParity(t *testing.T) {
	rule := memoryFindEvilHighSignal{}

	// Multi-page hits on the same (case, host, pid, findevil_type) with zero timestamps and secret-like description.
	events := []model.Event{
		{
			ID: "fe-2", CaseID: "case-w5", CollectionID: "col-1", Host: "SRV-02.example.com",
			EventType: eventMemoryFindEvilHit, ProcessName: "spoolsv.exe", PID: 777,
			Extra: map[string]string{
				"findevil_type": "PROC_HOLLOW",
				"address":       "0x000001000000", "end_address": "0x000001004000",
				"description": "Hollowed section fetching https://ops:SecretURLPass77@files.example.org/stage.bin",
			},
		},
		{
			ID: "fe-1", CaseID: "case-w5", CollectionID: "col-1", Host: "SRV-02.example.com",
			EventType: eventMemoryFindEvilHit, ProcessName: "spoolsv.exe", PID: 777,
			Extra: map[string]string{
				"findevil_type": "PROC_HOLLOW",
				"address":       "0x000002000000", "end_address": "0x000002008000",
				"description": "Hollowed image with password=SuperSecretLabValue99",
			},
		},
		// Unrelated event type to verify Inputs() filter parity.
		{
			ID: "other-1", CaseID: "case-w5", CollectionID: "col-1", Host: "SRV-02.example.com",
			EventType: model.EventProcessCreate, ProcessName: "cmd.exe", PID: 888,
		},
	}

	full := rule.Evaluate(events)
	if len(full) != 1 {
		t.Fatalf("expected 1 grouped finding for multi-page hits, got %d: %+v", len(full), full)
	}
	f := full[0]
	if len(f.SupportingEvents) != 2 {
		t.Fatalf("expected 2 supporting events, got %d", len(f.SupportingEvents))
	}
	if strings.Contains(f.Title+" "+f.Description, "0001-01-01") {
		t.Errorf("undated finding printed zero year: %s", f.Description)
	}
	if strings.Contains(f.Description, "SuperSecretLabValue99") || strings.Contains(f.Description, "SecretURLPass77") {
		t.Errorf("expected secrets to be redacted from description: %s", f.Description)
	}
	if !strings.Contains(f.Description, "<redacted>") {
		t.Errorf("expected <redacted> marker in description: %s", f.Description)
	}

	filtered, err := model.SliceSource(events).Load(rule.Inputs())
	if err != nil {
		t.Fatalf("SliceSource.Load failed: %v", err)
	}
	fromFiltered := rule.Evaluate(filtered)
	if len(fromFiltered) != len(full) || fromFiltered[0].Title != full[0].Title || fromFiltered[0].Description != full[0].Description {
		t.Fatalf("Inputs() filter mismatch:\nfull:     %+v\nfiltered: %+v", full, fromFiltered)
	}

	// Verify catalog entry exists and covers both bands.
	doc, ok := DocFor(rule.ID())
	if !ok {
		t.Fatalf("missing catalog entry for %s", rule.ID())
	}
	if doc.BaseSeverity != model.SeverityHigh || doc.MaxSeverity != model.SeverityCritical ||
		doc.BaseConfidence != model.ConfidenceMedium || doc.MaxConfidence != model.ConfidenceHigh {
		t.Errorf("unexpected catalog bands: %+v", doc)
	}
}
