package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWinDefenderOrLSAProtectionTampering(t *testing.T) {
	base := time.Date(2026, 5, 10, 14, 0, 0, 0, time.UTC)
	r := winDefenderOrLSAProtectionTampering{}

	positives := []struct {
		name     string
		ev       model.Event
		wantCrit bool
	}{
		{
			name: "Set-MpPreference disable realtime",
			ev: model.Event{
				ID: "e1", CaseID: "c1", Host: "WKSTN-01", User: "admin", Timestamp: base,
				EventType:   model.EventPowerShellScript,
				CommandLine: `Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true`,
			},
			wantCrit: true,
		},
		{
			name: "RunAsPPL disabled via reg add",
			ev: model.Event{
				ID: "e2", CaseID: "c1", Host: "WKSTN-01", User: "admin", Timestamp: base.Add(time.Minute),
				EventType:   model.EventProcessCreate,
				CommandLine: `reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f`,
			},
			wantCrit: true,
		},
		{
			name: "RunAsPPL disabled via registry event",
			ev: model.Event{
				ID: "e3", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Minute),
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`,
				Extra:        map[string]string{"value_name": "RunAsPPL", "registry_data": "0x0"},
			},
			wantCrit: true,
		},
		{
			name: "bcdedit safeboot network",
			ev: model.Event{
				ID: "e4", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(3 * time.Minute),
				EventType:   model.EventProcessCreate,
				CommandLine: `bcdedit.exe /set {default} safeboot network`,
			},
			wantCrit: true,
		},
		{
			name: "broad ExclusionPath C:\\Users",
			ev: model.Event{
				ID: "e5", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(4 * time.Minute),
				EventType:   model.EventPowerShellScript,
				CommandLine: `Add-MpPreference -ExclusionPath "C:\Users"`,
			},
			wantCrit: false,
		},
	}

	for _, tc := range positives {
		got := r.Evaluate([]model.Event{tc.ev})
		if len(got) != 1 {
			t.Fatalf("%s: want 1 finding, got %d", tc.name, len(got))
		}
		wantSev := model.SeverityHigh
		if tc.wantCrit {
			wantSev = model.SeverityCritical
		}
		if got[0].Severity != wantSev {
			t.Errorf("%s: want severity %s, got %s", tc.name, wantSev, got[0].Severity)
		}
	}

	// Anti-FP: re-enabling Defender, enabling RunAsPPL=1, deleting safeboot.
	negatives := []model.Event{
		{
			ID: "n1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType:   model.EventPowerShellScript,
			CommandLine: `Set-MpPreference -DisableRealtimeMonitoring $false`,
		},
		{
			ID: "n2", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType:    model.EventRegistryPersistence,
			RegistryPath: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`,
			Extra:        map[string]string{"value_name": "RunAsPPL", "registry_data": "1"},
		},
		{
			ID: "n3", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType:   model.EventProcessCreate,
			CommandLine: `bcdedit /deletevalue {default} safeboot`,
		},
	}
	if got := r.Evaluate(negatives); len(got) != 0 {
		t.Fatalf("anti-FP cases fired: %+v", got)
	}
}

func TestWinPowerShellAMSIOrHistoryEvasion(t *testing.T) {
	base := time.Date(2026, 5, 10, 14, 10, 0, 0, time.UTC)
	r := winPowerShellAMSIOrHistoryEvasion{}

	amsiPatch := model.Event{
		ID: "a1", CaseID: "c1", Host: "WKSTN-02", User: "ops", Timestamp: base,
		EventType:   model.EventPowerShellScript,
		CommandLine: `$addr = [Win32]::GetProcAddress($h, "AmsiScanBuffer"); [Win32]::VirtualProtect($addr, 5, 0x40, [ref]$p); [System.Runtime.InteropServices.Marshal]::Copy($patch, 0, $addr, 6)`,
	}
	gotAMSI := r.Evaluate([]model.Event{amsiPatch})
	if len(gotAMSI) != 1 || gotAMSI[0].Severity != model.SeverityCritical {
		t.Fatalf("AMSI patch: got %+v", gotAMSI)
	}

	psHist := model.Event{
		ID: "h1", CaseID: "c1", Host: "WKSTN-02", User: "ops", Timestamp: base.Add(time.Minute),
		EventType:   model.EventPowerShellScript,
		CommandLine: `Set-PSReadLineOption -HistorySaveStyle SaveNothing`,
	}
	gotHist := r.Evaluate([]model.Event{psHist})
	if len(gotHist) != 1 || gotHist[0].Severity != model.SeverityHigh {
		t.Fatalf("PSReadLine SaveNothing: got %+v", gotHist)
	}

	benign := []model.Event{
		{
			ID: "b1", CaseID: "c1", Host: "WKSTN-02", Timestamp: base,
			EventType:   model.EventPowerShellScript,
			CommandLine: `Get-PSReadLineOption | Format-List`,
		},
		{
			ID: "b2", CaseID: "c1", Host: "WKSTN-02", Timestamp: base,
			EventType:   model.EventPowerShellScript,
			CommandLine: `Set-PSReadLineOption -HistorySaveStyle SaveIncrementally`,
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("anti-FP PowerShell history fired: %+v", got)
	}
}

func TestAWSSSMRoutineDocumentNotBypassedBySyntheticCommandLine(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	ev := model.Event{
		ID: "ssm1", CaseID: "c1", Timestamp: base,
		EventType:   eventAWSCloudTrail,
		CommandLine: "SendCommand document=AWS-RunPatchBaseline",
		Extra: map[string]string{
			"event_name":   "SendCommand",
			"ssm_document": "AWS-RunPatchBaseline",
		},
	}
	if got := (awsSSMRemoteExecution{}).Evaluate([]model.Event{ev}); len(got) != 0 {
		t.Fatalf("routine AWS-RunPatchBaseline must not fire when CommandLine is synthetic summary: %+v", got)
	}
}

func TestSuspiciousHTTPPayloadCapture_FrontendJSAntiFP(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	mk := func(id, uri, fname, disp string) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", ArtifactType: model.ArtifactNetworkCapture,
			EventType: model.EventWebRequest, Timestamp: base,
			NetworkSource: "192.0.2.10", NetworkDest: "198.51.100.20", NetworkDestPort: 3000,
			Extra: map[string]string{
				"http_host": "198.51.100.20:3000", "uri": uri, "status": "200", "reassembly": "complete",
				"filename": fname, "content_type": "application/javascript",
				"response_size": "24000", "response_sha256": strings.Repeat("cd", 32),
				"has_content_disposition": disp, "body_is_text": "true",
			},
		}
	}
	r := suspiciousHTTPPayloadCapture{}
	for _, ev := range []model.Event{
		mk("f1", "/static/js/main.chunk.js", "main.chunk.js", ""),
		mk("f2", "/assets/vendor.min.js", "vendor.min.js", ""),
		mk("f3", "/ring/app.js", "app.js", ""),
	} {
		if got := r.Evaluate([]model.Event{ev}); len(got) != 0 {
			t.Errorf("frontend JS %s must not fire: %+v", ev.Extra["uri"], got)
		}
	}
	// Staged non-frontend JS or JS with Content-Disposition MUST still fire.
	for _, ev := range []model.Event{
		mk("m1", "/drop.js", "drop.js", ""),
		mk("m2", "/static/js/payload_stager.js", "payload_stager.js", ""),
		mk("m3", "/assets/app.js", "app.js", "true"),
	} {
		if got := r.Evaluate([]model.Event{ev}); len(got) != 1 {
			t.Errorf("malicious/staged JS %s must fire, got %d", ev.Extra["uri"], len(got))
		}
	}
}

func TestWebAttackIndicators_DeduplicatesLogAndPCAP(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	uri := "/search?q=' UNION SELECT username,password FROM users--"
	evs := []model.Event{
		{
			ID: "log1", CaseID: "c1", Host: "web-01", Timestamp: base,
			EventType: model.EventWebRequest, ArtifactType: model.ArtifactWebAccessLog,
			NetworkSource: "203.0.113.55",
			Extra:         map[string]string{"method": "GET", "uri": uri, "status": "200"},
		},
		{
			ID: "pcap1", CaseID: "c1", Host: "", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "203.0.113.55",
			Extra:         map[string]string{"method": "GET", "uri": uri, "status": "200"},
		},
	}
	got := (webAttackIndicators{}).Evaluate(evs)
	if len(got) != 1 {
		t.Fatalf("want 1 deduplicated finding across web_access_log+network_capture, got %d", len(got))
	}
	if !strings.Contains(got[0].Description, "Corroborated by network packet capture") {
		t.Errorf("expected PCAP corroboration note, got: %s", got[0].Description)
	}
}

func TestLinuxWave2_StockOSAllowlists(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	// 1. Stock vendor udev rule under /usr/lib/udev/rules.d/ using plain /bin/sh.
	vendorUdev := model.Event{
		ID: "u1", CaseID: "c1", Host: "linux-01", Timestamp: base,
		EventType: eventLinuxPersistenceEntry,
		FilePath:  "/usr/lib/udev/rules.d/40-vm-hotadd.rules",
		Extra: map[string]string{
			"persistence_kind": "udev",
			"config_file":      "/usr/lib/udev/rules.d/40-vm-hotadd.rules",
			"command":          `/bin/sh -c 'echo 1 > /sys/devices/system/cpu/cpu1/online'`,
		},
	}
	if got := (linuxUdevOrLDPreloadPersistence{}).Evaluate([]model.Event{vendorUdev}); len(got) != 0 {
		t.Errorf("vendor udev rule must not fire: %+v", got)
	}

	// 2. Stock /etc/profile.d/vte-2.91.sh
	vteProfile := model.Event{
		ID: "p1", CaseID: "c1", Host: "linux-01", Timestamp: base,
		EventType: eventLinuxPersistenceEntry,
		FilePath:  "/etc/profile.d/vte-2.91.sh",
		Extra: map[string]string{
			"persistence_kind": "shell_profile",
			"config_file":      "/etc/profile.d/vte-2.91.sh",
			"command":          `PROMPT_COMMAND="__vte_prompt_command"`,
		},
	}
	if got := (linuxShellProfilePersistence{}).Evaluate([]model.Event{vteProfile}); len(got) != 0 {
		t.Errorf("stock vte.sh profile must not fire: %+v", got)
	}

	// 3. Logrotate 0-byte /var/log/btmp paired with /var/log/btmp.1 within ±60s.
	rotated := []model.Event{
		{
			ID: "r1", CaseID: "c1", Host: "linux-01", Timestamp: base,
			EventType: model.EventFilesystemCreated,
			FilePath:  "/var/log/btmp",
			Extra:     map[string]string{"anti_forensic_flag": "zeroed_log_file"},
		},
		{
			ID: "r2", CaseID: "c1", Host: "linux-01", Timestamp: base.Add(-5 * time.Second),
			EventType: model.EventFilesystemModified,
			FilePath:  "/var/log/btmp.1",
		},
	}
	if got := (linuxLogTamperingOrDevNullSymlink{}).Evaluate(rotated); len(got) != 0 {
		t.Errorf("logrotate rotated btmp must not fire: %+v", got)
	}

	// 4. Stock /etc/skel/.bashrc and .gitignore dot-hidden entries.
	skel := []model.Event{
		{
			ID: "s1", CaseID: "c1", Host: "linux-01", Timestamp: base,
			EventType: model.EventFilesystemCreated,
			FilePath:  "/etc/skel/.bashrc",
			Extra:     map[string]string{"anti_forensic_flag": "dot_hidden_system_path"},
		},
		{
			ID: "s2", CaseID: "c1", Host: "linux-01", Timestamp: base,
			EventType: model.EventFilesystemCreated,
			FilePath:  "/var/www/html/.gitignore",
			Extra:     map[string]string{"anti_forensic_flag": "dot_hidden_system_path"},
		},
	}
	if got := (linuxSUIDOrDevHiddenFile{}).Evaluate(skel); len(got) != 0 {
		t.Errorf("stock /etc/skel and .gitignore must not fire: %+v", got)
	}
}

func TestMacOSDownloadToExecutionBurst_DeduplicatesSafariAndQuarantine(t *testing.T) {
	base := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	evs := []model.Event{
		{
			ID: "dl1", CaseID: "c1", Host: "mac-01", User: "alice", Timestamp: base,
			EventType: eventMacOSSafariDownload,
			FilePath:  "/Users/alice/Downloads/Update.dmg",
			Extra:     map[string]string{"download_filename": "Update.dmg", "url": "https://cdn.example.org/Update.dmg"},
		},
		{
			ID: "dl2", CaseID: "c1", Host: "mac-01", User: "alice", Timestamp: base.Add(3 * time.Second),
			EventType: eventMacOSQuarantineEvent,
			FilePath:  "/Users/alice/Downloads/Update.dmg",
			Extra:     map[string]string{"download_filename": "Update.dmg", "data_url": "https://cdn.example.org/Update.dmg"},
		},
		{
			ID: "ln1", CaseID: "c1", Host: "mac-01", User: "alice", Timestamp: base.Add(45 * time.Second),
			EventType: eventMacOSKnowledgeCEntry,
			Extra:     map[string]string{"stream_name": "/app/usage", "bundle_id": "com.apple.DiskImageMounter"},
		},
	}
	got := (macosDownloadToExecutionBurst{}).Evaluate(evs)
	if len(got) != 1 {
		t.Fatalf("want 1 merged download-to-execution finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Description, "macos_quarantine_event+macos_safari_download") {
		t.Errorf("expected merged source notation, got: %s", got[0].Description)
	}
}
