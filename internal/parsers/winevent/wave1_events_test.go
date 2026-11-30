package winevent_test

import (
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

func TestSMBShareAccess5140And5145(t *testing.T) {
	t.Run("5140 admin share accessed", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Security",
			Provider: "Microsoft-Windows-Security-Auditing",
			EventID:  5140,
			Data: map[string]string{
				"SubjectUserName":   "jdoe",
				"SubjectDomainName": "CORP",
				"SubjectUserSid":    "S-1-5-21-100-200-300-1105",
				"SubjectLogonId":    "0x2a1b3c",
				"ObjectType":        "File",
				"IpAddress":         "10.10.10.50",
				"IpPort":            "54321",
				"ShareName":         `\\*\ADMIN$`,
				"ShareLocalPath":    `\??\C:\Windows`,
				"AccessMask":        "0x1",
			},
		})
		if !ok {
			t.Fatal("expected Security 5140 to map")
		}
		if ev.EventType != model.EventSMBShareAccess {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventSMBShareAccess)
		}
		if ev.NetworkSource != "10.10.10.50" {
			t.Errorf("NetworkSource = %q, want 10.10.10.50", ev.NetworkSource)
		}
		if ev.User != "jdoe" {
			t.Errorf("User = %q, want jdoe", ev.User)
		}
		if ev.Extra["share_name"] != `\\*\ADMIN$` {
			t.Errorf("share_name = %q", ev.Extra["share_name"])
		}
		if ev.Extra["action"] != "smb_share_accessed" {
			t.Errorf("action = %q", ev.Extra["action"])
		}
	})

	t.Run("5145 detailed file share object check", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Security",
			Provider: "Microsoft-Windows-Security-Auditing",
			EventID:  5145,
			Data: map[string]string{
				"SubjectUserName":    "jdoe",
				"SubjectDomainName":  "CORP",
				"IpAddress":          "10.10.10.50",
				"IpPort":             "54322",
				"ShareName":          `\\*\ADMIN$`,
				"RelativeTargetName": "PSEXESVC.exe",
				"AccessMask":         "0x12019f",
				"AccessList":         "%%4417 %%4418",
			},
		})
		if !ok {
			t.Fatal("expected Security 5145 to map")
		}
		if ev.EventType != model.EventSMBShareAccess {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventSMBShareAccess)
		}
		if ev.Extra["relative_target_name"] != "PSEXESVC.exe" {
			t.Errorf("relative_target_name = %q", ev.Extra["relative_target_name"])
		}
		if ev.FilePath != `\\*\ADMIN$\PSEXESVC.exe` {
			t.Errorf("FilePath = %q", ev.FilePath)
		}
		if ev.Extra["action"] != "smb_share_object_checked" {
			t.Errorf("action = %q", ev.Extra["action"])
		}
	})
}

func TestWMIPermanentSubscription5859And5861(t *testing.T) {
	t.Run("5859 permanent event filter registered", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Microsoft-Windows-WMI-Activity/Operational",
			Provider: "Microsoft-Windows-WMI-Activity",
			EventID:  5859,
			Data: map[string]string{
				"NamespaceName": `//./root/subscription`,
				"Name":          "EvilFilter",
				"Query":         "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'",
				"User":          `NT AUTHORITY\SYSTEM`,
				"Processid":     "4321",
			},
		})
		if !ok {
			t.Fatal("expected WMI 5859 to map")
		}
		if ev.EventType != model.EventWMIActivity {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventWMIActivity)
		}
		if ev.Extra["action"] != "permanent_event_filter_registered" {
			t.Errorf("action = %q", ev.Extra["action"])
		}
		if ev.Extra["filter_name"] != "EvilFilter" {
			t.Errorf("filter_name = %q", ev.Extra["filter_name"])
		}
		if ev.PID != 4321 {
			t.Errorf("PID = %d, want 4321", ev.PID)
		}
	})

	t.Run("5861 permanent filter-to-consumer binding", func(t *testing.T) {
		var ev model.Event
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Microsoft-Windows-WMI-Activity/Operational",
			Provider: "Microsoft-Windows-WMI-Activity",
			EventID:  5861,
			Data: map[string]string{
				"Namespace":     `root\subscription`,
				"ESS":           "EvilFilter",
				"CONSUMER":      `CommandLineEventConsumer.Name="EvilConsumer"`,
				"PossibleCause": `Binding EventFilter: EvilFilter to CommandLineEventConsumer: powershell.exe -enc AAAA`,
			},
		})
		if !ok {
			t.Fatal("expected WMI 5861 to map")
		}
		if ev.EventType != model.EventWMIActivity {
			t.Fatalf("EventType = %q, want %q", ev.EventType, model.EventWMIActivity)
		}
		if ev.Extra["action"] != "permanent_subscription_registered" {
			t.Errorf("action = %q", ev.Extra["action"])
		}
		if ev.Extra["consumer"] != `CommandLineEventConsumer.Name="EvilConsumer"` {
			t.Errorf("consumer = %q", ev.Extra["consumer"])
		}
	})

	t.Run("5857 routine provider load stays unmapped", func(t *testing.T) {
		var ev model.Event
		if winevent.Normalize(&ev, winevent.Input{
			Channel:  "Microsoft-Windows-WMI-Activity/Operational",
			Provider: "Microsoft-Windows-WMI-Activity",
			EventID:  5857,
			Data: map[string]string{
				"ProviderName": "CIMWin32",
			},
		}) {
			t.Fatal("expected routine WMI 5857 to stay unmapped")
		}
	})
}
