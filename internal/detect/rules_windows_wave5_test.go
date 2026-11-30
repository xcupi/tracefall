package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestRMMRemoteAccessActivityRule(t *testing.T) {
	r := rmmRemoteAccessActivityRule{}

	events := []model.Event{
		{
			ID:            "rmm-1",
			CaseID:        "c1",
			EventType:     model.EventRMMSession,
			ArtifactType:  model.ArtifactRMMLog,
			User:          "alice",
			NetworkSource: "198.51.100.10",
			Extra: map[string]string{
				"rmm_tool":      "anydesk",
				"rmm_direction": "incoming",
				"rmm_action":    "session_request",
				"remote_id":     "987654321",
			},
		},
		{
			ID:           "rmm-2",
			CaseID:       "c1",
			EventType:    model.EventRMMSession,
			ArtifactType: model.ArtifactRMMLog,
			User:         "alice",
			Extra: map[string]string{
				"rmm_tool":      "anydesk",
				"rmm_direction": "incoming",
				"rmm_action":    "file_transfer",
				"remote_id":     "987654321",
			},
		},
		{
			ID:           "rmm-3",
			CaseID:       "c1",
			EventType:    model.EventRMMSession,
			ArtifactType: model.ArtifactRMMLog,
			User:         "bob",
			Extra: map[string]string{
				"rmm_tool":      "teamviewer",
				"rmm_direction": "incoming",
				"rmm_action":    "remote_control",
				"remote_id":     "112233445",
			},
		},
		{
			// Outgoing benign session without file transfer/command -> should be skipped.
			ID:           "rmm-4",
			CaseID:       "c1",
			EventType:    model.EventRMMSession,
			ArtifactType: model.ArtifactRMMLog,
			Extra: map[string]string{
				"rmm_tool":      "anydesk",
				"rmm_direction": "outgoing",
				"rmm_action":    "session_connection",
				"remote_id":     "555555555",
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityHigh || findings[0].Confidence != model.ConfidenceHigh {
		t.Fatalf("expected HIGH/HIGH for AnyDesk file transfer, got %s/%s", findings[0].Severity, findings[0].Confidence)
	}
	if findings[1].Severity != model.SeverityMedium || findings[1].Confidence != model.ConfidenceMedium {
		t.Fatalf("expected MEDIUM/MEDIUM for TeamViewer remote control, got %s/%s", findings[1].Severity, findings[1].Confidence)
	}
}

func TestWindowsAppCompatCustomShimRule(t *testing.T) {
	r := windowsAppCompatCustomShimRule{}

	events := []model.Event{
		{
			ID:           "sdb-stock",
			CaseID:       "c1",
			EventType:    model.EventAppCompatShim,
			ArtifactType: model.ArtifactWindowsAppCompatSDB,
			ProcessName:  "legacy.exe",
			Extra: map[string]string{
				"sdb_stock":  "true",
				"sdb_path":   "Windows/AppPatch/sysmain.sdb",
				"target_exe": "legacy.exe",
				"shim_name":  "WinXPSP3",
			},
		},
		{
			ID:           "sdb-custom",
			CaseID:       "c1",
			EventType:    model.EventAppCompatShim,
			ArtifactType: model.ArtifactWindowsAppCompatSDB,
			ProcessName:  "notepad.exe",
			CommandLine:  `C:\ProgramData\evil.dll`,
			Extra: map[string]string{
				"sdb_stock":       "false",
				"sdb_path":        "Windows/AppPatch/Custom/{11111111-2222-3333-4444-555555555555}.sdb",
				"sdb_name":        "CustomPersist",
				"sdb_database_id": "44332211-6655-8877-99aa-bbccddeeff00",
				"target_exe":      "notepad.exe",
				"shim_type":       "shim_ref",
				"shim_name":       "InjectDll",
				"shim_dll":        `C:\ProgramData\evil.dll`,
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Severity != model.SeverityHigh || findings[0].RuleID != "windows-appcompat-custom-shim" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}
