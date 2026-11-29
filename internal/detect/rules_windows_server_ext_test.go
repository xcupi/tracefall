package detect

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/attck"
	"tracefall/internal/model"
)

func TestEventLogClearedRule(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	mk1102 := func(id, host string, off time.Duration) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", Host: host, User: "admin", Timestamp: base.Add(off),
			ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventLogCleared, EventID: 1102,
			Extra: map[string]string{
				"event_provider": "Microsoft-Windows-Eventlog", "event_channel": "Security",
				"cleared_channel": "Security", "outcome": "success",
			},
		}
	}
	mk104 := func(id, host, cleared string, off time.Duration) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", Host: host, User: "admin", Timestamp: base.Add(off),
			ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventLogCleared, EventID: 104,
			Extra: map[string]string{
				"event_provider": "Microsoft-Windows-Eventlog", "event_channel": "System",
				"cleared_channel": cleared, "outcome": "success",
			},
		}
	}

	r := eventLogClearedRule{}

	t.Run("multi-channel burst including Security 1102 emits one grouped high finding", func(t *testing.T) {
		events := []model.Event{
			mk1102("b-sec", "DC01", 0),
			mk104("b-ps", "DC01", "Microsoft-Windows-PowerShell/Operational", 30*time.Second),
			mk104("b-sys", "DC01", "System", 90*time.Second),
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1 grouped burst finding: %+v", len(got), got)
		}
		f := got[0]
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("burst severity/confidence = %s/%s, want high/high", f.Severity, f.Confidence)
		}
		if len(f.SupportingEvents) != 3 {
			t.Errorf("burst supporting events = %v, want 3 events", f.SupportingEvents)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1070.001" {
			t.Errorf("burst techniques = %v, want [T1070.001]", f.Techniques)
		}
		if !strings.Contains(f.Title, "3 channels") {
			t.Errorf("unexpected burst title: %q", f.Title)
		}
	})

	t.Run("multi-channel 104-only burst within 5 minutes emits one grouped high finding", func(t *testing.T) {
		events := []model.Event{
			mk104("c-ps", "SRV02", "Microsoft-Windows-PowerShell/Operational", 0),
			mk104("c-app", "SRV02", "Application", 2*time.Minute),
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(got), got)
		}
		if got[0].Severity != model.SeverityHigh || len(got[0].SupportingEvents) != 2 {
			t.Errorf("unexpected 104 burst finding: %+v", got[0])
		}
	})

	t.Run("standalone 1102 fires high; single-channel 104 and 4719 do not duplicate baseline rules", func(t *testing.T) {
		events := []model.Event{
			mk1102("e-1102", "DC01", 0),
			// >5 minutes later: standalone single-channel 104 must NOT fire here (handled by windows-event-log-cleared).
			mk104("e-104-single", "DC01", "Microsoft-Windows-PowerShell/Operational", 10*time.Minute),
			// Same channel cleared twice in 1 minute (only 1 distinct channel) must NOT trigger multi-channel burst.
			mk104("e-104-dup1", "SRV03", "Application", 0),
			mk104("e-104-dup2", "SRV03", "Application", time.Minute),
			// Standalone 4719 must NOT fire here (handled by windows-audit-policy-changed).
			{
				ID: "e-4719", CaseID: "c1", Host: "DC01", User: "admin", Timestamp: base.Add(2 * time.Minute),
				ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventAuditPolicyChange, EventID: 4719,
				Extra: map[string]string{
					"event_provider": "Microsoft-Windows-Security-Auditing", "event_channel": "Security",
					"audit_subcategory_guid": "{0CCE9215-69AE-11D9-BED3-505054503030}", "outcome": "success",
				},
			},
			// Negatives: failed outcome, wrong provider.
			{
				ID: "e-neg-fail", CaseID: "c1", Host: "DC01", Timestamp: base.Add(15 * time.Minute),
				ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventLogCleared, EventID: 1102,
				Extra: map[string]string{"event_provider": "Microsoft-Windows-Eventlog", "event_channel": "Security", "outcome": "failure"},
			},
			{
				ID: "e-neg-prov", CaseID: "c1", Host: "DC01", Timestamp: base.Add(20 * time.Minute),
				ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventLogCleared, EventID: 1102,
				Extra: map[string]string{"event_provider": "OtherProvider", "event_channel": "Security", "outcome": "success"},
			},
		}

		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1 (only standalone 1102): %+v", len(got), got)
		}
		if got[0].SupportingEvents[0] != "e-1102" || got[0].Severity != model.SeverityHigh || got[0].Techniques[0] != "T1070.001" {
			t.Errorf("1102 finding unexpected: %+v", got[0])
		}
	})

	t.Run("standalone 104 clearing security-control channels fires high", func(t *testing.T) {
		events := []model.Event{
			mk104("sec-fw", "DC01", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", 0),
			mk104("sec-def", "SRV02", "Microsoft-Windows-Windows Defender/Operational", 0),
			mk104("sec-sysmon", "SRV03", "Microsoft-Windows-Sysmon/Operational", 0),
		}
		got := r.Evaluate(events)
		if len(got) != 3 {
			t.Fatalf("got %d findings, want 3 security-control channel clear findings: %+v", len(got), got)
		}
		for _, f := range got {
			if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
				t.Errorf("finding %q severity/confidence = %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
			}
			if len(f.Techniques) != 1 || f.Techniques[0] != "T1070.001" {
				t.Errorf("finding %q techniques = %v, want [T1070.001]", f.Title, f.Techniques)
			}
		}
	})
}

func TestShadowCopyDeletionRule(t *testing.T) {
	base := time.Date(2026, 4, 1, 11, 0, 0, 0, time.UTC)
	positives := []struct {
		id       string
		typ      string
		cmd      string
		wantConf string
	}{
		{"p1", model.EventProcessCreate, `vssadmin.exe delete shadows /all /quiet`, model.ConfidenceHigh},
		{"p2", model.EventProcessCreate, `cmd.exe /c wmic shadowcopy delete /nointeractive`, model.ConfidenceHigh},
		{"p3", model.EventProcessCreate, `wbadmin delete catalog -quiet`, model.ConfidenceHigh},
		{"p4", model.EventProcessCreate, `wbadmin.exe delete systemstatebackup -keepVersions:0`, model.ConfidenceHigh},
		{"p5", model.EventProcessCreate, `bcdedit /set {default} recoveryenabled No`, model.ConfidenceHigh},
		{"p6", model.EventProcessCreate, `bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures`, model.ConfidenceHigh},
		{"p7", model.EventPowerShellScript, `Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }`, model.ConfidenceMedium},
	}
	negatives := []string{
		`vssadmin list shadows`,
		`vssadmin.exe list writers`,
		`vssadmin list shadowstorage`,
		`wmic shadowcopy list brief`,
		`wbadmin get versions`,
		`bcdedit /enum`,
		`bcdedit /set {default} recoveryenabled Yes`,
		``,
	}

	var events []model.Event
	for i, p := range positives {
		events = append(events, model.Event{
			ID: p.id, CaseID: "c1", Host: "SRV01", User: "admin",
			Timestamp: base.Add(time.Duration(i) * time.Minute),
			EventType: p.typ, ProcessName: "cmd.exe", CommandLine: p.cmd,
		})
	}
	for i, cmd := range negatives {
		events = append(events, model.Event{
			ID: "neg-" + itoa(i), CaseID: "c1", Host: "SRV01", User: "admin",
			Timestamp: base.Add(time.Duration(20+i) * time.Minute),
			EventType: model.EventProcessCreate, ProcessName: "vssadmin.exe", CommandLine: cmd,
		})
	}

	r := shadowCopyDeletionRule{}
	got := r.Evaluate(events)
	if len(got) != len(positives) {
		t.Fatalf("got %d findings, want %d (read-only commands must not fire): %+v", len(got), len(positives), got)
	}
	for i, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != positives[i].wantConf {
			t.Errorf("%s: got sev=%s conf=%s, want high/%s", positives[i].id, f.Severity, f.Confidence, positives[i].wantConf)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1490" {
			t.Errorf("%s: techniques=%v, want [T1490]", positives[i].id, f.Techniques)
		}
	}
}

func TestNTFSTimestompingIndicatorRule(t *testing.T) {
	fnTime := time.Date(2026, 4, 10, 12, 0, 0, 123456700, time.UTC)
	mk := func(id, path, recType string, siTime time.Time) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", Host: "SRV01",
			Timestamp:    siTime,
			ArtifactType: model.ArtifactMFT,
			EventType:    model.EventFilesystemCreated,
			FilePath:     path,
			Extra: map[string]string{
				"mft_file_reference": "1024-1",
				"record_type":        recType,
				"fn_created":         fnTime.Format(time.RFC3339Nano),
			},
		}
	}

	events := []model.Event{
		// Backdated executable in System32 with zeroed $SI sub-seconds -> medium/medium.
		mk("m-exec-zero", `C:\Windows\System32\evil.exe`, "file", time.Date(2026, 3, 11, 12, 0, 0, 0, time.UTC)),
		// Backdated executable in suspicious user-writable Temp path -> medium/medium.
		mk("m-temp-exe", `C:\Users\alice\AppData\Local\Temp\stage.exe`, "file", fnTime.Add(-48*time.Hour)),
		// Backdated script in neutral non-OS path (non-zero subsec) -> low/low.
		mk("m-tools-ps1", `C:\Tools\script.ps1`, "file", fnTime.Add(-72*time.Hour)),
		// Negatives (real-world anti-FP):
		// Routine System32 DLL installed by Windows Setup with non-zero sub-seconds -> must NOT fire.
		mk("m-sys32-wim", `C:\Windows\System32\legit.dll`, "file", fnTime.Add(-365*24*time.Hour)),
		// Non-executable text/schema file -> must NOT fire.
		mk("m-doc", `C:\Data\report.txt`, "file", fnTime.Add(-72*time.Hour)),
		// UWP package binary under AppData\Local\Packages -> must NOT fire.
		mk("m-uwp", `C:\Users\alice\AppData\Local\Packages\App_123\tool.dll`, "file", fnTime.Add(-365*24*time.Hour)),
		// Forward-dated ($SI > $FN) -> must NOT fire.
		mk("m-fwd", `C:\Tools\forward.ps1`, "file", fnTime.Add(5*24*time.Hour)),
		// Delta <= 24h (23 hours) -> must not fire.
		mk("m-within24", `C:\Tools\ok.exe`, "file", fnTime.Add(-23*time.Hour)),
		// Directory -> must not fire.
		mk("m-dir", `C:\Tools\NewFolder`, "directory", fnTime.Add(-100*time.Hour)),
		// Routine WinSxS path -> must not fire.
		mk("m-winsxs", `C:\Windows\WinSxS\amd64_test\foo.dll`, "file", fnTime.Add(-365*24*time.Hour)),
		// NTFS metafile -> must not fire.
		mk("m-meta", `\$MFT`, "file", fnTime.Add(-365*24*time.Hour)),
		// Non-MFT event -> must not fire.
		{
			ID: "m-nonmft", CaseID: "c1", Timestamp: fnTime.Add(-72 * time.Hour),
			ArtifactType: model.ArtifactLNK, EventType: model.EventFilesystemCreated,
			FilePath: `C:\Tools\a.exe`, Extra: map[string]string{"fn_created": fnTime.Format(time.RFC3339Nano)},
		},
	}

	r := ntfsTimestompingIndicatorRule{}
	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}

	byID := map[string]model.Finding{}
	for _, f := range got {
		byID[f.SupportingEvents[0]] = f
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1070.006" {
			t.Errorf("%s: techniques=%v, want [T1070.006]", f.SupportingEvents[0], f.Techniques)
		}
	}
	if byID["m-exec-zero"].Severity != model.SeverityMedium || byID["m-exec-zero"].Confidence != model.ConfidenceMedium {
		t.Errorf("m-exec-zero = %s/%s, want medium/medium", byID["m-exec-zero"].Severity, byID["m-exec-zero"].Confidence)
	}
	if byID["m-temp-exe"].Severity != model.SeverityMedium || byID["m-temp-exe"].Confidence != model.ConfidenceMedium {
		t.Errorf("m-temp-exe = %s/%s, want medium/medium", byID["m-temp-exe"].Severity, byID["m-temp-exe"].Confidence)
	}
	if byID["m-tools-ps1"].Severity != model.SeverityLow || byID["m-tools-ps1"].Confidence != model.ConfidenceLow {
		t.Errorf("m-tools-ps1 = %s/%s, want low/low", byID["m-tools-ps1"].Severity, byID["m-tools-ps1"].Confidence)
	}
}

func TestKerberoastingRC4TicketRule(t *testing.T) {
	base := time.Date(2026, 4, 1, 13, 0, 0, 0, time.UTC)
	mk := func(id, user, svc, enc, status string, off time.Duration) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", Host: "DC01", User: user, NetworkSource: "10.0.1.50",
			Timestamp: base.Add(off), ArtifactType: model.ArtifactWindowsEventLog,
			EventType: model.EventKerberosServiceTicket, EventID: 4769,
			Extra: map[string]string{
				"service_name":           svc,
				"ticket_encryption_type": enc,
				"status":                 status,
			},
		}
	}

	// Single user requesting 1 RC4 service -> medium/medium.
	single := []model.Event{
		mk("k-single", "alice", "MSSQLSvc/sql01", "0x17", "0x0", 0),
		// Negatives:
		mk("k-aes", "alice", "MSSQLSvc/sql02", "0x12", "0x0", time.Minute),
		mk("k-machine", "alice", "FILESRV01$", "0x17", "0x0", 2*time.Minute),
		mk("k-krbtgt", "alice", "krbtgt", "0x17", "0x0", 3*time.Minute),
		mk("k-failed", "alice", "HTTP/web01", "0x17", "0x1b", 4*time.Minute),
	}
	r := kerberoastingRC4TicketRule{}
	got := r.Evaluate(single)
	if len(got) != 1 {
		t.Fatalf("single: got %d findings, want 1: %+v", len(got), got)
	}
	if got[0].Severity != model.SeverityMedium || got[0].Confidence != model.ConfidenceMedium || got[0].Techniques[0] != "T1558.003" {
		t.Errorf("single finding unexpected: %+v", got[0])
	}

	// Burst: 3 distinct non-machine services in 5 minutes -> escalated to high/high.
	burst := []model.Event{
		mk("b1", "roaster", "MSSQLSvc/sql01", "0x17", "0x0", 0),
		mk("b2", "roaster", "HTTP/intranet", "0x17", "0x0", 2*time.Minute),
		mk("b3", "roaster", "CIFS/backup01", "23", "", 4*time.Minute),
	}
	gotBurst := r.Evaluate(burst)
	if len(gotBurst) != 3 {
		t.Fatalf("burst: got %d findings, want 3", len(gotBurst))
	}
	for _, f := range gotBurst {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("burst finding not escalated: %+v", f)
		}
	}
}

func TestDCSyncDirectoryReplicationRule(t *testing.T) {
	base := time.Date(2026, 4, 1, 14, 0, 0, 0, time.UTC)
	mk := func(id, user, props string, off time.Duration) model.Event {
		return model.Event{
			ID: id, CaseID: "c1", Host: "DC01", User: user,
			Timestamp: base.Add(off), ArtifactType: model.ArtifactWindowsEventLog,
			EventType: model.EventDirectoryServiceAccess, EventID: 4662,
			Extra: map[string]string{
				"object_type": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
				"access_mask": "0x100",
				"properties":  props,
			},
		}
	}

	events := []model.Event{
		// Non-machine account with Get-Changes-All -> high/high.
		mk("d-all", "compromised_admin", "Control Access {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", 0),
		// Non-machine account with Get-Changes -> high/medium.
		mk("d-chg", "sync_user", "Control Access {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}", time.Minute),
		// Non-machine account with Filtered-Set -> high/medium.
		mk("d-flt", "sync_user2", "{89e95b76-444d-4c62-991a-0facbeda640c}", 2*time.Minute),
		// Negatives:
		mk("d-dc", "DC02$", "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", 3*time.Minute),
		mk("d-sys", "SYSTEM", "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", 4*time.Minute),
		mk("d-ntsys", `NT AUTHORITY\SYSTEM`, "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}", 5*time.Minute),
		mk("d-other", "alice", "{bf967aba-0de6-11d0-a285-00aa003049e2}", 6*time.Minute),
	}

	r := dcsyncDirectoryReplicationRule{}
	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	if got[0].SupportingEvents[0] != "d-all" || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh || got[0].Techniques[0] != "T1003.006" {
		t.Errorf("d-all unexpected: %+v", got[0])
	}
	if got[1].SupportingEvents[0] != "d-chg" || got[1].Severity != model.SeverityHigh || got[1].Confidence != model.ConfidenceMedium {
		t.Errorf("d-chg unexpected: %+v", got[1])
	}
	if got[2].SupportingEvents[0] != "d-flt" || got[2].Severity != model.SeverityHigh || got[2].Confidence != model.ConfidenceMedium {
		t.Errorf("d-flt unexpected: %+v", got[2])
	}
}

func TestWinRMRemoteSessionRule(t *testing.T) {
	base := time.Date(2026, 4, 1, 15, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "w6", CaseID: "c1", Host: "WKSTN01", User: "admin", NetworkDest: "SRV02.corp.local",
			Timestamp: base, EventType: model.EventWinRMSession, EventID: 6,
			Extra: map[string]string{"remote_host": "SRV02.corp.local"},
		},
		{
			ID: "w91", CaseID: "c1", Host: "SRV02", User: "admin", NetworkSource: "10.0.1.20",
			Timestamp: base.Add(time.Minute), EventType: model.EventWinRMSession, EventID: 91,
			Extra: map[string]string{"shell_id": "{1}", "remote_host": "10.0.1.20"},
		},
		{
			ID: "w169", CaseID: "c1", Host: "SRV02", User: "CORP\\admin", NetworkSource: "10.0.1.20",
			Timestamp: base.Add(2 * time.Minute), EventType: model.EventWinRMSession, EventID: 169,
			Extra: map[string]string{"auth_mechanism": "Negotiate"},
		},
		// Negatives: loopback & empty context.
		{
			ID: "w-local", CaseID: "c1", Host: "SRV02", User: "admin", NetworkDest: "localhost",
			Timestamp: base.Add(3 * time.Minute), EventType: model.EventWinRMSession, EventID: 6,
			Extra: map[string]string{"remote_host": "localhost"},
		},
		{
			ID: "w-loopip", CaseID: "c1", Host: "SRV02", User: "admin", NetworkSource: "127.0.0.1",
			Timestamp: base.Add(4 * time.Minute), EventType: model.EventWinRMSession, EventID: 91,
			Extra: map[string]string{"shell_id": "{2}"},
		},
		{
			ID: "w-empty", CaseID: "c1", Host: "SRV02",
			Timestamp: base.Add(5 * time.Minute), EventType: model.EventWinRMSession, EventID: 91,
			Extra: map[string]string{"shell_id": "{3}"},
		},
	}

	r := winrmRemoteSessionRule{}
	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	if got[0].SupportingEvents[0] != "w6" || got[0].Severity != model.SeverityLow || got[0].Confidence != model.ConfidenceMedium || got[0].Techniques[0] != "T1021.006" {
		t.Errorf("w6 unexpected: %+v", got[0])
	}
	if got[1].SupportingEvents[0] != "w91" || got[1].Severity != model.SeverityMedium || got[1].Confidence != model.ConfidenceMedium {
		t.Errorf("w91 unexpected: %+v", got[1])
	}
	if got[2].SupportingEvents[0] != "w169" || got[2].Severity != model.SeverityLow || got[2].Confidence != model.ConfidenceMedium {
		t.Errorf("w169 unexpected: %+v", got[2])
	}
}

func TestWinServerExtRules_InputsParityCatalogAndATTCK(t *testing.T) {
	base := time.Date(2026, 4, 2, 9, 0, 0, 0, time.UTC)
	events := []model.Event{
		{ID: "e1", CaseID: "c1", Host: "DC01", User: "admin", Timestamp: base, ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventLogCleared, EventID: 1102, Extra: map[string]string{"event_provider": "Microsoft-Windows-Eventlog", "event_channel": "Security", "outcome": "success"}},
		{ID: "e2", CaseID: "c1", Host: "DC01", User: "admin", Timestamp: base.Add(time.Minute), ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventAuditPolicyChange, EventID: 4719, Extra: map[string]string{"event_provider": "Microsoft-Windows-Security-Auditing", "event_channel": "Security", "outcome": "success"}},
		{ID: "e3", CaseID: "c1", Host: "SRV01", User: "admin", Timestamp: base.Add(2 * time.Minute), EventType: model.EventProcessCreate, ProcessName: "vssadmin.exe", CommandLine: "vssadmin delete shadows /all /quiet"},
		{ID: "e4", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(-72 * time.Hour), ArtifactType: model.ArtifactMFT, EventType: model.EventFilesystemCreated, FilePath: `C:\Tools\drop.exe`, Extra: map[string]string{"record_type": "file", "fn_created": base.Format("2006-01-02T15:04:05.9999999Z")}},
		{ID: "e5", CaseID: "c1", Host: "DC01", User: "alice", Timestamp: base.Add(3 * time.Minute), ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventKerberosServiceTicket, EventID: 4769, Extra: map[string]string{"service_name": "MSSQLSvc/sql01", "ticket_encryption_type": "0x17", "status": "0x0"}},
		{ID: "e6", CaseID: "c1", Host: "DC01", User: "attacker", Timestamp: base.Add(4 * time.Minute), ArtifactType: model.ArtifactWindowsEventLog, EventType: model.EventDirectoryServiceAccess, EventID: 4662, Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"}},
		{ID: "e7", CaseID: "c1", Host: "SRV01", User: "admin", NetworkSource: "10.0.0.5", Timestamp: base.Add(5 * time.Minute), EventType: model.EventWinRMSession, EventID: 91, Extra: map[string]string{"shell_id": "{s1}"}},
		// Unrelated decoy event
		{ID: "decoy", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(6 * time.Minute), EventType: model.EventDNSQuery, NetworkDest: "example.com"},
	}

	rank := map[string]int{model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4}
	confRank := map[string]int{model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3}

	src := model.SliceSource(events)
	for _, r := range windowsServerExtRules() {
		in, ok := r.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("rule %s does not implement Inputs() model.EventFilter", r.ID())
		}
		filtered, err := src.Load(in.Inputs())
		if err != nil {
			t.Fatal(err)
		}
		fullOut := withoutCreatedAt(r.Evaluate(events))
		filteredOut := withoutCreatedAt(r.Evaluate(filtered))
		if len(fullOut) == 0 {
			t.Errorf("rule %s produced 0 findings on fixture set", r.ID())
		}
		if !reflect.DeepEqual(fullOut, filteredOut) {
			t.Errorf("rule %s: Inputs() filter findings differ from full set", r.ID())
		}

		// Reverse input order determinism check.
		rev := make([]model.Event, len(events))
		for i := range events {
			rev[i] = events[len(events)-1-i]
		}
		if !reflect.DeepEqual(fullOut, withoutCreatedAt(r.Evaluate(rev))) {
			t.Errorf("rule %s: findings depend on input order", r.ID())
		}

		// Catalog & ATT&CK verification.
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("rule %s missing from catalog", r.ID())
		}
		for _, f := range fullOut {
			if rank[f.Severity] < rank[doc.BaseSeverity] || rank[f.Severity] > rank[doc.MaxSeverity] {
				t.Errorf("%s severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("%s confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
			for _, tid := range f.Techniques {
				if _, found := attck.Lookup(tid); !found {
					t.Errorf("%s references unregistered ATT&CK technique %q", r.ID(), tid)
				}
			}
			if strings.Contains(f.Description, "FakeSecret123!") {
				t.Errorf("%s leaked secret", r.ID())
			}
		}
	}
}
