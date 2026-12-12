package detect

import (
	"testing"
	"time"

	"tracefall/internal/attck"
	"tracefall/internal/model"
)

func TestCatalogATTCKTechniquesAllRegistered(t *testing.T) {
	for _, doc := range Catalog() {
		for _, id := range doc.Techniques {
			if _, ok := attck.Lookup(id); !ok {
				t.Errorf("rule %q references unregistered ATT&CK technique %q", doc.ID, id)
			}
		}
	}
	for _, id := range []string{"T1210", "T1222.002", "T1548.002", "T1555", "T1555.004", "T1555.005", "T1558"} {
		if _, ok := attck.Lookup(id); !ok {
			t.Errorf("expected ATT&CK technique %q to be registered", id)
		}
	}
}

func TestWave23_WMI5859StockSCMFilteredAndCustomAggregated(t *testing.T) {
	now := time.Date(2025, 3, 1, 9, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "e1", CaseID: "c1", Host: "WKSTN-01.CORP.LOCAL", EventType: model.EventWMIActivity,
			EventID: 5859, Timestamp: now,
			Extra: map[string]string{"namespace": "//./root/CIMV2", "query": "select * from MSFT_SCMEventLogEvent"},
		},
		{
			ID: "e2", CaseID: "c1", Host: "WKSTN-01.CORP.LOCAL", EventType: model.EventWMIActivity,
			EventID: 5859, Timestamp: now.Add(time.Minute),
			Extra: map[string]string{"namespace": "//./root/subscription", "query": "SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"},
		},
		{
			ID: "e3", CaseID: "c1", Host: "WKSTN-01", EventType: model.EventWMIActivity,
			EventID: 5859, Timestamp: now.Add(2 * time.Minute),
			Extra: map[string]string{"namespace": "//./root/subscription", "query": "SELECT * FROM __InstanceModificationEvent WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"},
		},
	}
	got := (wmiPermanentSubscription5861Rule{}).Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("expected 1 aggregated non-stock WMI finding (stock SCM ignored), got %d: %+v", len(got), got)
	}
	if len(got[0].SupportingEvents) != 2 {
		t.Errorf("expected 2 aggregated supporting events, got %d", len(got[0].SupportingEvents))
	}
}

func TestWave23_TLSFirstPartyMicrosoftSNISuppressedNonMSSurfaced(t *testing.T) {
	now := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "t1", CaseID: "c1", EventType: model.EventTLSHandshake, Timestamp: now,
			NetworkSource: "10.0.0.5", NetworkDest: "20.114.58.89", NetworkDestPort: 443,
			Extra: map[string]string{"ja3s": "ae4edc6faf64d08308082ad26be60767", "tls_server_name": "msedge.api.cdp.microsoft.com"},
		},
		{
			ID: "t2", CaseID: "c1", EventType: model.EventTLSHandshake, Timestamp: now.Add(time.Second),
			NetworkSource: "10.0.0.5", NetworkDest: "23.32.61.25", NetworkDestPort: 443,
			Extra: map[string]string{"ja3": "a0e9f5d64349fb13191bc781f81f42e1", "tls_server_name": "assets.msn.com"},
		},
		{
			ID: "t3", CaseID: "c1", EventType: model.EventTLSHandshake, Timestamp: now.Add(2 * time.Second),
			NetworkSource: "10.0.0.5", NetworkDest: "198.51.100.44", NetworkDestPort: 443,
			Extra: map[string]string{"ja3s": "ae4edc6faf64d08308082ad26be60767", "tls_server_name": "updates.example-c2.invalid"},
		},
	}
	got := (networkSuspiciousTLSCertOrJA3Rule{}).Evaluate(events)
	if len(got) != 1 || got[0].SupportingEvents[0] != "t3" {
		t.Fatalf("expected only non-Microsoft JA3S finding t3, got %d: %+v", len(got), got)
	}
}

func TestWave23_SquirrelSlackRunKeyBenignVsSuspicious(t *testing.T) {
	now := time.Date(2025, 3, 1, 11, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "r1", CaseID: "c1", Host: "WKSTN-01", EventType: model.EventRegistryRunKey, Timestamp: now,
			RegistryPath: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\com.squirrel.slack.slack`,
			Extra: map[string]string{
				"value_name": "com.squirrel.slack.slack",
				"value_data": `"C:\Users\jdoe\AppData\Local\slack\slack.exe" --process-start-args --startup`,
			},
		},
		{
			ID: "r2", CaseID: "c1", Host: "WKSTN-01", EventType: model.EventRegistryRunKey, Timestamp: now.Add(time.Second),
			RegistryPath: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\com.squirrel.slack.slack`,
			Extra: map[string]string{
				"value_name": "com.squirrel.slack.slack",
				"value_data": `"C:\Users\jdoe\AppData\Local\Temp\dropper.exe" --startup`,
			},
		},
	}
	got := (newRegistryRunKey{}).Evaluate(events)
	if len(got) != 1 || got[0].SupportingEvents[0] != "r2" {
		t.Fatalf("expected benign Slack Run key suppressed and suspicious dropper r2 retained, got %+v", got)
	}
}

func TestWave23_WERStagingCrashesAggregatedAndFirewallHostCanonicalized(t *testing.T) {
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	werEvents := []model.Event{
		{ID: "w1", CaseID: "c1", Host: "WKSTN-01", EventType: model.EventApplicationCrash, Timestamp: now, ProcessName: "installer-stub.exe", ProcessPath: `C:\Users\jdoe\AppData\Local\Temp\7zS1\installer-stub.exe`},
		{ID: "w2", CaseID: "c1", Host: "WKSTN-01.CORP.LOCAL", EventType: model.EventApplicationCrash, Timestamp: now.Add(time.Minute), ProcessName: "installer-stub.exe", ProcessPath: `C:\Users\jdoe\AppData\Local\Temp\7zS2\installer-stub.exe`},
	}
	wGot := (windowsWERSuspiciousCrashRule{}).Evaluate(werEvents)
	if len(wGot) != 1 || len(wGot[0].SupportingEvents) != 2 {
		t.Fatalf("expected 1 aggregated WER finding with 2 events, got %+v", wGot)
	}

	fwEvents := []model.Event{
		{ID: "f1", CaseID: "c1", Host: "WKSTN-01", EventType: model.EventFirewallChange, EventID: 2033, Timestamp: now, Extra: map[string]string{"action": "firewall_all_rules_deleted"}},
		{ID: "f2", CaseID: "c1", Host: "WKSTN-01.CORP.LOCAL", EventType: model.EventFirewallChange, EventID: 2033, Timestamp: now.Add(time.Second), Extra: map[string]string{"action": "firewall_all_rules_deleted"}},
	}
	fGot := (firewallSuspiciousRule{}).Evaluate(fwEvents)
	if len(fGot) != 1 || len(fGot[0].SupportingEvents) != 2 {
		t.Fatalf("expected 1 canonicalized firewall finding across shortname+FQDN, got %+v", fGot)
	}
}
