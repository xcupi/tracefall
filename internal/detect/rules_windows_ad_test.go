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

	t.Run("standalone shadow copy mount without cred copy stays medium", func(t *testing.T) {
		events := []model.Event{
			{
				ID: "ntfs-mount-only", CaseID: "c2", Host: "DC02", Timestamp: base,
				EventType: model.EventServiceMessage, EventID: 4,
				Extra: map[string]string{
					"action":         "ntfs_volume_mounted",
					"device_name":    `\Device\HarddiskVolumeShadowCopy2`,
					"is_shadow_copy": "true",
					"category":       "ntfs_shadow_copy_mount",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityMedium || got[0].Confidence != model.ConfidenceMedium {
			t.Errorf("standalone VSS severity/confidence = %s/%s, want medium/medium", got[0].Severity, got[0].Confidence)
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
}
