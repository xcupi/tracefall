package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestRemovableMediaDocumentAccessRule(t *testing.T) {
	now := time.Date(2025, 4, 15, 10, 30, 0, 0, time.UTC)
	rule := removableMediaDocumentAccessRule{}

	events := []model.Event{
		{
			ID: "ev-mount", CaseID: "case-1", Host: "ACME-WS01", Timestamp: now,
			EventType: model.EventDeviceActivity,
			Extra: map[string]string{
				"device_source":       "mounted_devices",
				"drive_letter":        "E:",
				"mounted_device_data": `_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#AA0102030405&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`,
			},
		},
		{
			ID: "ev-doc1", CaseID: "case-1", Host: "ACME-WS01", User: "jdoe", Timestamp: now.Add(2 * time.Minute),
			EventType: model.EventJumpListTargetMetadata,
			FilePath:  `E:\Finance\Quarterly_Budget.xlsx`,
		},
		{
			ID: "ev-doc2", CaseID: "case-1", Host: "ACME-WS01", User: "jdoe", Timestamp: now.Add(3 * time.Minute),
			EventType: model.EventLnkTargetAccessed,
			FilePath:  `E:\Finance\Client_Proposal.docx`,
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	if fs[0].RuleID != "removable-media-document-access" {
		t.Errorf("rule id = %q", fs[0].RuleID)
	}
	if fs[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high for >=2 distinct documents", fs[0].Severity)
	}

	// Negative case: access on C: drive (non-removable) or without matching USBSTOR mount must not fire.
	benign := []model.Event{
		events[0],
		{
			ID: "ev-local", CaseID: "case-1", Host: "ACME-WS01", User: "jdoe", Timestamp: now.Add(time.Minute),
			EventType: model.EventJumpListTargetMetadata,
			FilePath:  `C:\Users\jdoe\Documents\Quarterly_Budget.xlsx`,
		},
		{
			ID: "ev-other-drive", CaseID: "case-1", Host: "ACME-WS01", User: "jdoe", Timestamp: now.Add(time.Minute),
			EventType: model.EventJumpListTargetMetadata,
			FilePath:  `Z:\Shares\Quarterly_Budget.xlsx`,
		},
	}
	if got := rule.Evaluate(benign); len(got) != 0 {
		t.Errorf("expected 0 findings on non-USB drives, got %+v", got)
	}
}

func TestWave12FalsePositiveSuppressions(t *testing.T) {
	now := time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("pcap_rawip_internal_webapp_static_assets_suppressed", func(t *testing.T) {
		rule := pcapHTTPRawIPC2BeaconRule{}
		var evs []model.Event
		paths := []string{"/", "/static/app.js", "/assets/logo.png", "/css/main.css", "/api/products"}
		for i, p := range paths {
			evs = append(evs, model.Event{
				ID: "ev-" + p, CaseID: "c1", Timestamp: now.Add(time.Duration(i) * time.Second),
				ArtifactType: model.ArtifactNetworkCapture,
				EventType:    model.EventNetworkConnection,
				NetworkDest:  "172.18.10.2",
				Extra: map[string]string{
					"protocol":   "http",
					"host":       "172.18.10.2:3000",
					"http_uri":   p,
					"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
				},
			})
		}
		if got := rule.Evaluate(evs); len(got) != 0 {
			t.Errorf("expected 0 findings for internal RFC1918 web app browsing, got %+v", got)
		}
	})

	t.Run("benign_run_key_and_appx_delegate_execute_suppressed", func(t *testing.T) {
		runRule := newRegistryRunKey{}
		runEvs := []model.Event{
			{
				ID: "r1", CaseID: "c1", Host: "WS01", Timestamp: now,
				EventType:    model.EventRegistryRunKey,
				RegistryPath: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OneDriveSetup`,
				Extra:        map[string]string{"value_data": `C:\Windows\SysWOW64\OneDriveSetup.exe /thfirstsetup`},
			},
			{
				ID: "r2", CaseID: "c1", Host: "WS01", Timestamp: now,
				EventType:    model.EventRegistryRunKey,
				RegistryPath: `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\FeedsShellFeedsTaskbarViewMode`,
				FilePath:     `REG ADD "HKCU\Software\Microsoft\Windows\CurrentVersion\Feeds" /v "ShellFeedsTaskbarViewMode" /t REG_DWORD /f /d 2`,
				Extra:        map[string]string{"registry_value_name": "FeedsShellFeedsTaskbarViewMode"},
			},
		}
		if got := runRule.Evaluate(runEvs); len(got) != 0 {
			t.Errorf("expected 0 run-key findings for OneDriveSetup/Feeds, got %+v", got)
		}

		extRule := registryPersistenceExtended{}
		appxEvs := []model.Event{
			{
				ID: "a1", CaseID: "c1", Host: "WS01", Timestamp: now,
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKCU\Software\Classes\AppX4hxtad77fbk3jkkeerkrm0ze94wjf3s9\Shell\open\command`,
				Extra:        map[string]string{"value_name": "DelegateExecute", "value_data": `{12345678-1234-1234-1234-1234567890ab}`},
			},
		}
		if got := extRule.Evaluate(appxEvs); len(got) != 0 {
			t.Errorf("expected 0 extended persistence findings for UWP AppX DelegateExecute, got %+v", got)
		}
	})
}
