package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

func TestRDPClient_Wave2ExpandedEvents(t *testing.T) {
	// EID 1025: connected to server
	e1025, ok := g02Direct(winevent.Input{
		Channel:  rdpClientChannel,
		Provider: rdpClientProvider,
		EventID:  1025,
		Data:     map[string]string{"Name": "Server Name", "Value": "192.0.2.55", "CustomLevel": "Info"},
	})
	if !ok || e1025.EventType != model.EventRDPClientActivity || e1025.Extra["action"] != "client_connected_server" || e1025.Extra["target_server"] != "192.0.2.55" {
		t.Fatalf("unexpected 1025: ok=%v ev=%+v", ok, e1025)
	}

	// EID 1027: connected to domain with SessionId
	e1027, ok := g02Direct(winevent.Input{
		Channel:  rdpClientChannel,
		Provider: rdpClientProvider,
		EventID:  1027,
		Data:     map[string]string{"DomainName": "CORP.EXAMPLE", "SessionId": "4"},
	})
	if !ok || e1027.EventType != model.EventRDPClientActivity || e1027.Extra["action"] != "client_connected_domain" || e1027.Extra["target_domain"] != "CORP.EXAMPLE" || e1027.Extra["session_id"] != "4" {
		t.Fatalf("unexpected 1027: ok=%v ev=%+v", ok, e1027)
	}

	// EID 1029: Base64(SHA-256(UserName))
	e1029, ok := g02Direct(winevent.Input{
		Channel:  rdpClientChannel,
		Provider: rdpClientProvider,
		EventID:  1029,
		Data:     map[string]string{"TraceMessage": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="},
	})
	if !ok || e1029.EventType != model.EventRDPClientActivity || e1029.Extra["action"] != "client_username_hash" || e1029.Extra["username_sha256_b64"] != "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" {
		t.Fatalf("unexpected 1029: ok=%v ev=%+v", ok, e1029)
	}

	// EID 1102: multi-transport connection
	e1102, ok := g02Direct(winevent.Input{
		Channel:  rdpClientChannel,
		Provider: rdpClientProvider,
		EventID:  1102,
		Data:     map[string]string{"ServerAddress": "198.51.100.14"},
	})
	if !ok || e1102.EventType != model.EventRDPClientActivity || e1102.Extra["action"] != "client_multitransport_connect" || e1102.Extra["server_address"] != "198.51.100.14" {
		t.Fatalf("unexpected 1102: ok=%v ev=%+v", ok, e1102)
	}

	// Verify Security 1102 (audit log cleared) is NOT intercepted by RDPClient 1102.
	sec1102, ok := g02Direct(winevent.Input{
		Channel:  "Security",
		Provider: "Microsoft-Windows-Eventlog",
		EventID:  1102,
		Data:     map[string]string{"SubjectUserName": "admin", "SubjectDomainName": "CORP"},
	})
	if !ok || sec1102.EventType != model.EventLogCleared {
		t.Fatalf("Security 1102 was broken: ok=%v type=%q", ok, sec1102.EventType)
	}
}

func TestSetupServicingEvents(t *testing.T) {
	for _, tc := range []struct {
		id     int
		action string
	}{
		{2, "servicing_package_installed"},
		{4, "servicing_package_reboot_required"},
		{7, "servicing_package_changing"},
		{9, "servicing_update_state"},
	} {
		ev, ok := g02Direct(winevent.Input{
			Channel:  "Setup",
			Provider: "Microsoft-Windows-Servicing",
			EventID:  tc.id,
			Data: map[string]string{
				"PackageIdentifier": "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.1000.1.0",
				"UpdateName":        "FS-Data-Deduplication",
				"ErrorCode":         "0x0",
			},
		})
		if !ok || ev.EventType != model.EventPackageChange || ev.Extra["action"] != tc.action {
			t.Fatalf("Setup EID %d: ok=%v type=%q action=%q", tc.id, ok, ev.EventType, ev.Extra["action"])
		}
		if ev.Extra["update_name"] != "FS-Data-Deduplication" || ev.Extra["error_code"] != "0x0" {
			t.Fatalf("Setup EID %d extras: %+v", tc.id, ev.Extra)
		}
	}
}

func TestDeduplicationAndServerManagerEvents(t *testing.T) {
	ev6153, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-Deduplication/Operational",
		Provider: "Microsoft-Windows-Deduplication",
		EventID:  6153,
		Data: map[string]string{
			"VolumeName":         `D:`,
			"SavedSpace":         "104857600",
			"OptimizedFileCount": "250",
			"SavingsRate":        "42",
		},
	})
	if !ok || ev6153.EventType != model.EventServiceMessage || ev6153.Extra["saved_space"] != "104857600" || ev6153.Extra["optimized_file_count"] != "250" || ev6153.Extra["savings_rate"] != "42" {
		t.Fatalf("unexpected dedup 6153: ok=%v ev=%+v", ok, ev6153)
	}

	for _, id := range []int{6157, 6158, 6170} {
		ev, ok := g02Direct(winevent.Input{
			Channel:  "Microsoft-Windows-Deduplication/Operational",
			Provider: "Microsoft-Windows-Deduplication",
			EventID:  id,
			Data:     map[string]string{"VolumeName": `D:`},
		})
		if !ok || ev.EventType != model.EventServiceMessage {
			t.Fatalf("dedup op EID %d not mapped: ok=%v", id, ok)
		}
	}

	ev8243, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-Deduplication/Diagnostic",
		Provider: "Microsoft-Windows-Deduplication",
		EventID:  8243,
		Data:     map[string]string{"VolumeName": `D:`, "Message": "Chunk store check"},
	})
	if !ok || ev8243.EventType != model.EventServiceMessage || ev8243.Extra["action"] != "dedup_diagnostic" {
		t.Fatalf("unexpected dedup diag 8243: ok=%v ev=%+v", ok, ev8243)
	}

	for _, tc := range []struct {
		id     int
		action string
	}{
		{203, "server_feature_install_started"},
		{204, "server_feature_install_completed"},
	} {
		ev, ok := g02Direct(winevent.Input{
			Channel:  "Microsoft-Windows-ServerManager-DeploymentProvider/Operational",
			Provider: "Microsoft-Windows-ServerManager-DeploymentProvider",
			EventID:  tc.id,
			Data:     map[string]string{"FeatureName": "FS-Data-Deduplication", "Status": "Success"},
		})
		if !ok || ev.EventType != model.EventPackageChange || ev.Extra["action"] != tc.action || ev.Extra["feature_name"] != "FS-Data-Deduplication" {
			t.Fatalf("ServerManager %d: ok=%v ev=%+v", tc.id, ok, ev)
		}
	}
}

func TestApplicationChannel_QuickAssist_Msi_Crash(t *testing.T) {
	// Quick Assist
	qaCases := []struct {
		msg    string
		action string
	}{
		{"QuickAssist.exe launched by user", "launched"},
		{"beginsharing relay=westus.communication.microsoft.com senderUserId=8:acs:11111111-2222-3333-4444-555555555555_0000001a", "begin_sharing"},
		{"sharingsessionconnected relay=eastus.communication.microsoft.com", "sharing_session_connected"},
		{"setsharingmode FullControl", "set_sharing_mode"},
		{"endsharing session closed", "end_sharing"},
	}
	for _, tc := range qaCases {
		ev, ok := g02Direct(winevent.Input{
			Channel:  "Application",
			Provider: "QuickAssist",
			EventID:  100,
			Data:     map[string]string{"Message": tc.msg},
		})
		if !ok || ev.EventType != model.EventRMMSession || ev.Extra["rmm_tool"] != "quick_assist" || ev.Extra["action"] != tc.action {
			t.Fatalf("QuickAssist %q: ok=%v ev=%+v", tc.msg, ok, ev)
		}
	}
	evQA, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "QuickAssist",
		EventID:  101,
		Data:     map[string]string{"Message": `beginsharing relay=westus.communication.microsoft.com senderUserId="8:acs:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_0001"`},
	})
	if !ok || evQA.NetworkDest != "westus.communication.microsoft.com" || evQA.Extra["sender_user_id"] != "8:acs:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_0001" {
		t.Fatalf("QuickAssist relay/ACS extraction failed: %+v", evQA)
	}

	// MsiInstaller
	ev1033, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "MsiInstaller",
		EventID:  1033,
		Data: map[string]string{
			"param1": "Example Remote Host",
			"param2": "7.2.2.0",
			"param4": "Example Corp",
			"param5": "0",
		},
	})
	if !ok || ev1033.EventType != model.EventPackageChange || ev1033.Extra["product_name"] != "Example Remote Host" || ev1033.Extra["product_version"] != "7.2.2.0" {
		t.Fatalf("unexpected MsiInstaller 1033: ok=%v ev=%+v", ok, ev1033)
	}
	ev1040, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "MsiInstaller",
		EventID:  1040,
		Data:     map[string]string{"param1": `C:\Users\jdoe\Downloads\setup.msi`, "param2": "4242"},
	})
	if !ok || ev1040.FilePath != `C:\Users\jdoe\Downloads\setup.msi` || ev1040.PID != 4242 {
		t.Fatalf("unexpected MsiInstaller 1040: ok=%v ev=%+v", ok, ev1040)
	}
	for _, id := range []int{1042, 11707} {
		ev, ok := g02Direct(winevent.Input{
			Channel:  "Application",
			Provider: "MsiInstaller",
			EventID:  id,
			Data:     map[string]string{"param1": `C:\Temp\agent.msi`},
		})
		if !ok || ev.EventType != model.EventPackageChange {
			t.Fatalf("MsiInstaller %d not mapped", id)
		}
	}

	// Native Application.evtx StringArray format stored in Data1
	ev1033Arr, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "MsiInstaller",
		EventID:  1033,
		Data:     map[string]string{"Data1": "Install, 3.32.3, 1033, 0, AcmeVendor, (NULL)"},
	})
	if !ok || ev1033Arr.Extra["product_name"] != "Install" || ev1033Arr.Extra["product_version"] != "3.32.3" ||
		ev1033Arr.Extra["product_language"] != "1033" || ev1033Arr.Extra["install_status"] != "0" ||
		ev1033Arr.Extra["manufacturer"] != "AcmeVendor" {
		t.Fatalf("MsiInstaller 1033 StringArray fields wrong: ok=%v extra=%+v", ok, ev1033Arr.Extra)
	}
	ev1040Arr, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "MsiInstaller",
		EventID:  1040,
		Data:     map[string]string{"Data1": `C:\Users\alice\Downloads\setup.msi, 9888, (NULL), (NULL), (NULL), (NULL)`},
	})
	if !ok || ev1040Arr.FilePath != `C:\Users\alice\Downloads\setup.msi` || ev1040Arr.PID != 9888 {
		t.Fatalf("MsiInstaller 1040 StringArray fields wrong: ok=%v file=%q pid=%d", ok, ev1040Arr.FilePath, ev1040Arr.PID)
	}
	ev11707Arr, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "MsiInstaller",
		EventID:  11707,
		Data:     map[string]string{"Data1": "Product: Install -- Installation completed successfully., (NULL), (NULL), (NULL), (NULL), (NULL)"},
	})
	if !ok || ev11707Arr.Extra["product_name"] != "Install" {
		t.Fatalf("MsiInstaller 11707 StringArray fields wrong: ok=%v extra=%+v", ok, ev11707Arr.Extra)
	}

	// Application Error 1000
	ev1000, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "Application Error",
		EventID:  1000,
		Data: map[string]string{
			"AppName":       "notepad.exe",
			"AppVersion":    "10.0.22621.1",
			"ModuleName":    "ntdll.dll",
			"ExceptionCode": "0xc0000005",
			"ProcessId":     "0x1234",
			"AppPath":       `C:\Windows\System32\notepad.exe`,
		},
	})
	if !ok || ev1000.EventType != model.EventApplicationCrash || ev1000.ProcessName != "notepad.exe" || ev1000.Extra["faulting_module"] != "ntdll.dll" || ev1000.PID != 0x1234 {
		t.Fatalf("unexpected Application Error 1000: ok=%v ev=%+v", ok, ev1000)
	}

	// Windows Error Reporting 1001
	ev1001, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "Windows Error Reporting",
		EventID:  1001,
		Data: map[string]string{
			"BucketId":  "1987654321",
			"EventName": "APPCRASH",
			"P1":        "helper.exe",
			"P4":        "vcruntime140.dll",
		},
	})
	if !ok || ev1001.EventType != model.EventApplicationCrash || ev1001.ProcessName != "helper.exe" || ev1001.Extra["faulting_module"] != "vcruntime140.dll" || ev1001.Extra["wer_event_name"] != "APPCRASH" {
		t.Fatalf("unexpected WER 1001: ok=%v ev=%+v", ok, ev1001)
	}
}

func TestWLANAutoConfigChannelEvents(t *testing.T) {
	ev8001, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-WLAN-AutoConfig/Operational",
		Provider: "Microsoft-Windows-WLAN-AutoConfig",
		EventID:  8001,
		Data: map[string]string{
			"SSID":                 "CorpWiFi-5G",
			"ProfileName":          "CorpWiFi-5G",
			"InterfaceDescription": "Intel(R) Wi-Fi 6 AX201",
			"InterfaceGuid":        "{11111111-2222-3333-4444-555555555555}",
			"ConnectionMode":       "Automatic connection with a profile",
		},
	})
	if !ok || ev8001.EventType != model.EventNetworkConnection {
		t.Fatalf("WLAN 8001 not mapped: ok=%v ev=%+v", ok, ev8001)
	}
	if ev8001.Extra["ssid"] != "CorpWiFi-5G" || ev8001.Extra["action"] != "wlan_connected" || ev8001.NetworkDest != "CorpWiFi-5G" {
		t.Errorf("WLAN 8001 fields unexpected: dest=%q extra=%+v", ev8001.NetworkDest, ev8001.Extra)
	}

	ev11005, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-WLAN-AutoConfig/Operational",
		Provider: "Microsoft-Windows-WLAN-AutoConfig",
		EventID:  11005,
		Data: map[string]string{
			"SSID":          "Guest-Net",
			"LocalMAC":      "AA:BB:CC:DD:EE:FF",
			"AuthAlgorithm": "WPA2-Personal",
			"Cipher":        "CCMP",
		},
	})
	if !ok || ev11005.Extra["auth_algorithm"] != "WPA2-Personal" || ev11005.Extra["cipher_algorithm"] != "CCMP" || ev11005.Extra["local_mac"] != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("WLAN 11005 fields unexpected: ok=%v ev=%+v", ok, ev11005)
	}

	if _, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-WLAN-AutoConfig/Operational",
		Provider: "Microsoft-Windows-WLAN-AutoConfig",
		EventID:  99999,
		Data:     map[string]string{"SSID": "Ignored"},
	}); ok {
		t.Errorf("unexpected mapping for unsupported WLAN event ID 99999")
	}
}

func TestUACFileVirtualizationChannelEvents(t *testing.T) {
	ev4000, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-UAC-FileVirtualization/Operational",
		Provider: "Microsoft-Windows-UAC-FileVirtualization",
		EventID:  4000,
		Data: map[string]string{
			"Sid":                    "S-1-5-21-1000-2000-3000-1105",
			"FileNameBuffer":         `\Device\HarddiskVolume4\ProgramData\Vendor\data.bin.locked`,
			"ProcessImageNameBuffer": `\Device\HarddiskVolume4\Windows\System32\rundll32.exe`,
			"Flags":                  "0x1",
			"IrpMajorFunction":       "0",
		},
	})
	if !ok || ev4000.EventType != model.EventFilesystemModified {
		t.Fatalf("UAC 4000 not mapped: ok=%v ev=%+v", ok, ev4000)
	}
	if ev4000.ProcessName != "rundll32.exe" || !strings.HasSuffix(ev4000.FilePath, "data.bin.locked") || ev4000.User != "S-1-5-21-1000-2000-3000-1105" {
		t.Errorf("UAC 4000 fields unexpected: proc=%q file=%q user=%q", ev4000.ProcessName, ev4000.FilePath, ev4000.User)
	}

	ev5004, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-UAC-FileVirtualization/Operational",
		Provider: "Microsoft-Windows-UAC-FileVirtualization",
		EventID:  5004,
		Data: map[string]string{
			"Sid":                    "S-1-5-21-1000-2000-3000-1105",
			"FileNameBuffer":         `\Device\HarddiskVolume4\ProgramData\Vendor\readme.txt`,
			"ProcessImageNameBuffer": `\Device\HarddiskVolume4\Windows\System32\rundll32.exe`,
			"CreateOptions":          "0x60",
			"DesiredAccess":          "0x120116",
		},
	})
	if !ok || ev5004.EventType != model.EventFileCreate || ev5004.Extra["action"] != "uac_create_virtualized" {
		t.Fatalf("UAC 5004 not mapped: ok=%v ev=%+v", ok, ev5004)
	}

	if _, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-UAC-FileVirtualization/Operational",
		Provider: "Microsoft-Windows-UAC-FileVirtualization",
		EventID:  9999,
		Data:     map[string]string{},
	}); ok {
		t.Errorf("unexpected mapping for unsupported UAC event ID 9999")
	}
}

func TestNormalizeDNSClientOperational(t *testing.T) {
	ev3008, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-DNS-Client/Operational",
		Provider: "Microsoft-Windows-DNS-Client",
		EventID:  3008,
		Data: map[string]string{
			"QueryName":    "telemetry.corp.example.",
			"QueryType":    "1",
			"QueryOptions": "140737488355328",
			"QueryStatus":  "0",
			"QueryResults": "type: 5 edge.corp.example;::ffff:198.51.100.42;198.51.100.43;",
			"ServerList":   "10.0.0.2",
			"NetworkIndex": "4",
		},
	})
	if !ok || ev3008.EventType != model.EventDNSQuery {
		t.Fatalf("DNS Client 3008 not mapped: ok=%v ev=%+v", ok, ev3008)
	}
	if ev3008.NetworkDest != "telemetry.corp.example" {
		t.Errorf("NetworkDest = %q, want telemetry.corp.example", ev3008.NetworkDest)
	}
	if ev3008.Extra["action"] != "dns_query_completed" || ev3008.Extra["resolved_ips"] != "198.51.100.42,198.51.100.43" {
		t.Errorf("DNS Client 3008 extras unexpected: action=%q resolved_ips=%q", ev3008.Extra["action"], ev3008.Extra["resolved_ips"])
	}
	if ev3008.Extra["dns_server"] != "10.0.0.2" {
		t.Errorf("dns_server = %q, want 10.0.0.2", ev3008.Extra["dns_server"])
	}

	ev3006, ok := g02Direct(winevent.Input{
		Channel:  "Microsoft-Windows-DNS-Client/Operational",
		Provider: "Microsoft-Windows-DNS-Client",
		EventID:  3006,
		Data: map[string]string{
			"QueryName": "updates.corp.example",
			"QueryType": "28",
		},
	})
	if !ok || ev3006.EventType != model.EventDNSQuery || ev3006.Extra["action"] != "dns_query_started" {
		t.Fatalf("DNS Client 3006 not mapped: ok=%v ev=%+v", ok, ev3006)
	}
}

func TestNormalizeAppError1000StringArray(t *testing.T) {
	ev, ok := g02Direct(winevent.Input{
		Channel:  "Application",
		Provider: "Application Error",
		EventID:  1000,
		Data: map[string]string{
			"Data1": `CorpSync.exe, 4.2.1.0, 64551234, ntdll.dll, 10.0.19041.2788, 2f715b17, c0000005, 000000000004a1b2, f54, 01d980a1b2c3d4e5, C:\Program Files\CorpSync\CorpSync.exe, C:\Windows\SYSTEM32\ntdll.dll, 11111111-2222-3333-4444-555555555555`,
		},
	})
	if !ok || ev.EventType != model.EventApplicationCrash {
		t.Fatalf("AppError 1000 StringArray not mapped: ok=%v ev=%+v", ok, ev)
	}
	if ev.ProcessName != "corpsync.exe" {
		t.Errorf("ProcessName = %q, want corpsync.exe", ev.ProcessName)
	}
	if ev.ProcessPath != `C:\Program Files\CorpSync\CorpSync.exe` {
		t.Errorf("ProcessPath = %q", ev.ProcessPath)
	}
	if ev.PID != 0xf54 {
		t.Errorf("PID = %d, want %d (0xf54)", ev.PID, 0xf54)
	}
	if ev.Extra["faulting_module"] != "ntdll.dll" || ev.Extra["exception_code"] != "c0000005" {
		t.Errorf("faulting_module=%q exception_code=%q", ev.Extra["faulting_module"], ev.Extra["exception_code"])
	}
}
