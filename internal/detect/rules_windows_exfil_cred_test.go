package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestPowerShellOffensiveScriptBlockRule(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	r := powershellOffensiveScriptBlockRule{}

	events := []model.Event{
		{
			ID: "ps-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType: model.EventPowerShellScript, EventID: 4104,
			CommandLine: "# PowerSploit File: PowerView.ps1\nfunction Get-DomainUser {}",
		},
		{
			ID: "ps-2", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Second),
			EventType: model.EventPowerShellScript, EventID: 4104,
			CommandLine: "$User.PSObject.TypeNames.Insert(0, 'PowerView.User.Raw')",
		},
		{
			ID: "ps-benign", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventPowerShellScript, EventID: 4104,
			CommandLine: "Get-Service | Where-Object {$_.Status -eq 'Running'}",
		},
	}

	got := r.Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1 grouped PowerView finding: %+v", len(got), got)
	}
	if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh || len(got[0].SupportingEvents) != 2 {
		t.Fatalf("unexpected finding: %+v", got[0])
	}
}

func TestExternalFTPExfiltrationRule(t *testing.T) {
	base := time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC)
	r := externalFTPExfiltrationRule{}

	events := []model.Event{
		// External FTP control + 50 MiB passive data upload + FileZilla entry -> HIGH/HIGH
		{
			ID: "ftp-ctl", CaseID: "c1", Timestamp: base,
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "198.51.100.25", NetworkDestPort: 21,
			Extra: map[string]string{"bytes_to_server": "440", "bytes_to_client": "1800"},
		},
		{
			ID: "ftp-data", CaseID: "c1", Timestamp: base.Add(5 * time.Second),
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "198.51.100.25", NetworkDestPort: 28325,
			Extra: map[string]string{"bytes_to_server": "52428800", "bytes_to_client": "0"},
		},
		{
			ID: "fz-1", CaseID: "c1", User: "operator",
			EventType: model.EventFileZillaServerEntry, ArtifactType: model.ArtifactFileZillaServer,
			NetworkDest: "198.51.100.25", NetworkDestPort: 21,
		},
		// Negative 1: Large upload to RFC1918 private IP -> ignored
		{
			ID: "priv-ctl", CaseID: "c1", Timestamp: base,
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "10.0.0.50", NetworkDestPort: 21,
		},
		{
			ID: "priv-data", CaseID: "c1", Timestamp: base.Add(5 * time.Second),
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "10.0.0.50", NetworkDestPort: 28325,
			Extra: map[string]string{"bytes_to_server": "52428800", "bytes_to_client": "0"},
		},
		// Negative 2: Large HTTPS upload with NO FTP/FileZilla corroboration -> ignored
		{
			ID: "https-up", CaseID: "c1", Timestamp: base.Add(10 * time.Second),
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "203.0.113.80", NetworkDestPort: 443,
			Extra: map[string]string{"bytes_to_server": "52428800", "bytes_to_client": "0"},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh || len(got[0].SupportingEvents) != 3 {
		t.Fatalf("unexpected exfil finding: %+v", got[0])
	}
}

func TestProcessMemoryCredentialDumpRule(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r := processMemoryCredentialDumpRule{}

	t.Run("detects ProcessHacker paired with user dump and kdbx", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "ph-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
				EventType: model.EventAmcacheApplication, ArtifactType: model.ArtifactAmcache,
				FilePath: `C:\Program Files\Process Hacker 2\kprocesshacker.sys`,
			},
			{
				ID: "dmp-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Minute),
				EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
				FilePath: `pid9180.dmp.lnk`,
			},
			{
				ID: "kdbx-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Minute),
				EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
				FilePath: `Database.kdbx.lnk`,
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("got %+v, want 1 HIGH/HIGH finding", got)
		}
	})

	t.Run("ignores Windows WER and CrashDumps noise", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "wer-1", CaseID: "c2", Host: "WKSTN-01", Timestamp: base,
				EventType: model.EventFilesystemCreated, ArtifactType: "ntfs_mft",
				FilePath: `\Users\alice\AppData\Local\CrashDumps\explorer.exe.1234.dmp`,
			},
			{
				ID: "minidump-1", CaseID: "c2", Host: "WKSTN-01", Timestamp: base.Add(time.Second),
				EventType: model.EventFilesystemCreated, ArtifactType: "ntfs_mft",
				FilePath: `\Windows\Minidump\050126-1000-01.dmp`,
			},
		}
		if got := r.Evaluate(events); len(got) != 0 {
			t.Fatalf("expected 0 findings on crash dump noise, got %+v", got)
		}
	})
}

func TestServicePersistenceWindowsRootEscalation(t *testing.T) {
	base := time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC)
	r := servicePersistence{}

	events := []model.Event{
		{
			ID: "svc-evil", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType: model.EventServiceInstall, FilePath: `%systemroot%\abCdEfGh.exe`,
			Extra: map[string]string{"service_name": "xYzA", "start_type": "demand start"},
		},
		{
			ID: "svc-sysmon", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Second),
			EventType: model.EventServiceInstall, FilePath: `C:\WINDOWS\Sysmon64.exe`,
			Extra: map[string]string{"service_name": "Sysmon64", "start_type": "auto start"},
		},
	}
	got := r.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		if f.SupportingEvents[0] == "svc-evil" && (f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh) {
			t.Errorf("expected HIGH/HIGH for random %%systemroot%%\\*.exe service, got %+v", f)
		}
		if f.SupportingEvents[0] == "svc-sysmon" && f.Severity != model.SeverityLow {
			t.Errorf("expected LOW for Sysmon64.exe service, got %+v", f)
		}
	}
}

func TestDoubleExtensionMasqueradingRule(t *testing.T) {
	base := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	r := doubleExtensionMasqueradingRule{}

	events := []model.Event{
		{
			ID: "dl1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			ArtifactType: model.ArtifactBrowserDownload, EventType: model.EventBrowserDownload,
			FilePath: `C:\Users\alice\Downloads\Invoice-2026.pdf.exe`,
		},
		{
			ID: "ua1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Minute),
			ArtifactType: model.ArtifactUserAssist, EventType: model.EventUserAssistActivity,
			FilePath: `C:\Users\alice\Downloads\Invoice-2026.pdf.exe`,
		},
		{
			ID: "benign1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Minute),
			ArtifactType: model.ArtifactBrowserDownload, EventType: model.EventBrowserDownload,
			FilePath: `C:\Users\alice\Downloads\QuarterlyReport.pdf`,
		},
		{
			ID: "benign2", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(3 * time.Minute),
			ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventProcessCreate,
			FilePath: `C:\Program Files\App\Setup.v2.1.exe`,
		},
	}
	got := r.Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
		t.Fatalf("expected HIGH/HIGH when executed via UserAssist, got %s/%s", got[0].Severity, got[0].Confidence)
	}
	if len(got[0].SupportingEvents) != 2 {
		t.Fatalf("expected 2 supporting events, got %v", got[0].SupportingEvents)
	}
}
