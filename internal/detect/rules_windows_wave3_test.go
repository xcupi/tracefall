package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsWave3Rules(t *testing.T) {
	ts := time.Date(2026, 4, 15, 19, 0, 0, 0, time.UTC)

	events := []model.Event{
		// 1. Positive HIGH: NotifyCmdLine persistence (T1197)
		{
			ID: "1", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
			EventType:    model.EventBITSTransfer,
			ArtifactType: model.ArtifactWindowsBITSQmgr,
			Extra: map[string]string{
				"qmgr_source_file": "qmgr.db",
				"job_name":         "SystemUpdater",
				"owner_sid":        "S-1-5-21-100-200-300-1001",
				"notify_cmdline":   `C:\Windows\System32\cmd.exe`,
				"notify_params":    `/c C:\Users\Public\beacon.exe`,
				"remote_url":       "http://198.51.100.10/beacon.exe",
				"local_path":       `C:\Users\Public\beacon.exe`,
			},
		},
		// 2. Positive HIGH: Raw IP download to staging path without NotifyCmdLine
		{
			ID: "2", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
			EventType:    model.EventBITSTransfer,
			ArtifactType: model.ArtifactWindowsBITSQmgr,
			Extra: map[string]string{
				"qmgr_source_file": "qmgr.db",
				"job_name":         "Stage2",
				"remote_url":       "http://203.0.113.55:8080/payload.ps1",
				"local_path":       `C:\Windows\Temp\payload.ps1`,
			},
		},
		// 3. Anti-FP: Legitimate Windows Update download with no NotifyCmdLine
		{
			ID: "3", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
			EventType:    model.EventBITSTransfer,
			ArtifactType: model.ArtifactWindowsBITSQmgr,
			Extra: map[string]string{
				"qmgr_source_file": "qmgr.db",
				"job_name":         "WindowsUpdate",
				"remote_url":       "https://download.windowsupdate.com/d/msdownload/update/patch.cab",
				"local_path":       `C:\Windows\SoftwareDistribution\Download\patch.cab`,
			},
		},
	}

	got := (bitsQmGRSuspiciousJobRule{}).Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
		}
	}

	// Ensure EVTX bitsSuspiciousDownloadRule emits ZERO duplicates for qmgr.db events.
	gotEVTX := (bitsSuspiciousDownloadRule{}).Evaluate(events)
	if len(gotEVTX) != 0 {
		t.Fatalf("bitsSuspiciousDownloadRule emitted %d duplicate findings for qmgr.db events: %+v", len(gotEVTX), gotEVTX)
	}
}
