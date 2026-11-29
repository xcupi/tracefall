package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

const (
	adcsChannel            = "Microsoft-Windows-CertificationAuthority"
	adcsProvider           = "Microsoft-Windows-CertificationAuthority"
	dnsServerAuditChannel  = "Microsoft-Windows-DNSServer/Audit"
	dnsServerProvider      = "Microsoft-Windows-DNSServer"
	ntfsOperationalChannel = "Microsoft-Windows-Ntfs/Operational"
	ntfsProvider           = "Microsoft-Windows-Ntfs"
)

func TestDefenderDisableEnterpriseMappings(t *testing.T) {
	cases := []struct {
		name    string
		id      int
		action  string
		setting string
	}{
		{"5001 real-time protection disabled", 5001, "realtime_protection_disabled", "Real-Time Protection"},
		{"5010 spyware scanning disabled", 5010, "antispyware_scanning_disabled", "Spyware and Unwanted Software Scanning"},
		{"5012 virus scanning disabled", 5012, "antivirus_scanning_disabled", "Virus Scanning"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := winevent.Input{
				Channel:  avChannel,
				Provider: avProvider,
				EventID:  tc.id,
				Data: map[string]string{
					"Product Name":    "Microsoft Defender Antivirus",
					"Product Version": "4.18.23050.5",
				},
			}
			e, ok := g02Direct(in)
			if !ok {
				t.Fatalf("event %d not mapped", tc.id)
			}
			g02Expect(t, e, model.EventAntimalwareConfigChange, "", "", map[string]string{
				"action":          tc.action,
				"config_category": "protection_disabled",
				"config_setting":  tc.setting,
				"product_name":    "Microsoft Defender Antivirus",
				"product_version": "4.18.23050.5",
				"outcome":         "observed",
			})
			g02Parity(t, in)
			g02Gate(t, in)
		})
	}

	// Distinct disable IDs at the same timestamp must not collapse in dedup.
	e5001, _ := g02Direct(winevent.Input{Channel: avChannel, Provider: avProvider, EventID: 5001, Data: map[string]string{"Product Version": "4.18.1"}})
	e5010, _ := g02Direct(winevent.Input{Channel: avChannel, Provider: avProvider, EventID: 5010, Data: map[string]string{"Product Version": "4.18.1"}})
	e5001.Timestamp, e5001.Host, e5001.EventID, e5001.ArtifactType, e5001.Provider = g02Time, "SRV01", 5001, model.ArtifactWindowsEventLog, avChannel
	e5010.Timestamp, e5010.Host, e5010.EventID, e5010.ArtifactType, e5010.Provider = g02Time, "SRV01", 5010, model.ArtifactWindowsEventLog, avChannel
	if e5001.ComputeDedupHash() == e5010.ComputeDedupHash() {
		t.Error("Defender 5001 and 5010 collapsed to the same dedup hash")
	}
}

func TestADCSMappings(t *testing.T) {
	t.Run("Security 4886 request with explicit SAN and template", func(t *testing.T) {
		in := winevent.Input{
			Channel:  "Security",
			Provider: securityProvider,
			EventID:  4886,
			Data: map[string]string{
				"RequestId":  "101",
				"Requester":  `CORP\alice`,
				"Attributes": "san:upn=administrator@corp.local\nCertificateTemplate:SubCA-Enroll\nccm:wkstn01.corp.local",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("4886 not mapped")
		}
		g02Expect(t, e, model.EventCertificateService, `CORP\alice`, "", map[string]string{
			"action":      "certificate_request_received",
			"outcome":     "observed",
			"request_id":  "101",
			"requester":   `CORP\alice`,
			"template":    "SubCA-Enroll",
			"san_present": "true",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("Security 4887 approved and issued without SAN", func(t *testing.T) {
		in := winevent.Input{
			Channel:  "Security",
			Provider: securityProvider,
			EventID:  4887,
			Data: map[string]string{
				"RequestId":   "102",
				"Requester":   `CORP\bob`,
				"Attributes":  "CertificateTemplate:User",
				"Subject":     "CN=bob, CN=Users, DC=corp, DC=local",
				"Disposition": "Issued",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("4887 not mapped")
		}
		g02Expect(t, e, model.EventCertificateService, `CORP\bob`, "", map[string]string{
			"action":       "certificate_issued",
			"outcome":      "success",
			"request_id":   "102",
			"requester":    `CORP\bob`,
			"template":     "User",
			"subject_name": "CN=bob, CN=Users, DC=corp, DC=local",
			"disposition":  "Issued",
		}, "san_present")
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("CertificationAuthority channel 4888 denied", func(t *testing.T) {
		in := winevent.Input{
			Channel:  adcsChannel,
			Provider: adcsProvider,
			EventID:  4888,
			Data: map[string]string{
				"RequestId":   "103",
				"Requester":   `CORP\mallory`,
				"Attributes":  "san:dns=dc01.corp.local",
				"Disposition": "Denied by Policy Module 0x80094012",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("4888 on CertificationAuthority channel not mapped")
		}
		g02Expect(t, e, model.EventCertificateService, `CORP\mallory`, "", map[string]string{
			"action":      "certificate_denied",
			"outcome":     "failure",
			"request_id":  "103",
			"disposition": "Denied by Policy Module 0x80094012",
			"san_present": "true",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("ADCS dedup keeps distinct request IDs apart and redacts secrets", func(t *testing.T) {
		a := winevent.Input{
			Channel: "Security", Provider: securityProvider, EventID: 4886,
			Data: map[string]string{"RequestId": "201", "Requester": `CORP\alice`, "Attributes": "CertificateTemplate:User"},
		}
		b := winevent.Input{
			Channel: "Security", Provider: securityProvider, EventID: 4886,
			Data: map[string]string{"RequestId": "202", "Requester": `CORP\alice`, "Attributes": "CertificateTemplate:User"},
		}
		g02Distinct(t, a, b)

		sec := winevent.Input{
			Channel: "Security", Provider: securityProvider, EventID: 4886,
			Data: map[string]string{"RequestId": "203", "Requester": `CORP\alice`, "Attributes": "note:--password=FakeSecret123!"},
		}
		e, ok := g02Direct(sec)
		if !ok {
			t.Fatal("4886 not mapped")
		}
		if strings.Contains(e.Extra["attributes"], "FakeSecret123!") {
			t.Errorf("secret leaked into attributes: %q", e.Extra["attributes"])
		}

		// Under-specified ADCS record must stay unmapped.
		if _, ok := g02Direct(winevent.Input{Channel: "Security", Provider: securityProvider, EventID: 4886, Data: map[string]string{}}); ok {
			t.Error("under-specified 4886 should not map")
		}
	})
}

func TestDNSServerAuditMappings(t *testing.T) {
	t.Run("515 resource record added", func(t *testing.T) {
		in := winevent.Input{
			Channel:  dnsServerAuditChannel,
			Provider: dnsServerProvider,
			EventID:  515,
			Data: map[string]string{
				"Zone":  "corp.local",
				"NAME":  "wpad",
				"Type":  "A",
				"RDATA": "203.0.113.55",
				"TTL":   "1200",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("515 not mapped")
		}
		g02Expect(t, e, model.EventDNSServerAudit, "", "", map[string]string{
			"action":      "dns_record_added",
			"outcome":     "success",
			"zone_name":   "corp.local",
			"record_name": "wpad",
			"record_type": "A",
			"record_data": "203.0.113.55",
			"ttl":         "1200",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("541 server setting modified (ServerLevelPluginDll)", func(t *testing.T) {
		in := winevent.Input{
			Channel:  dnsServerAuditChannel,
			Provider: dnsServerProvider,
			EventID:  541,
			Data: map[string]string{
				"Setting":  "ServerLevelPluginDll",
				"OldValue": "",
				"NewValue": `\\203.0.113.99\share\plugin.dll`,
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("541 not mapped")
		}
		g02Expect(t, e, model.EventDNSServerAudit, "", "", map[string]string{
			"action":       "dns_server_setting_modified",
			"outcome":      "success",
			"setting_name": "ServerLevelPluginDll",
			"new_value":    `\\203.0.113.99\share\plugin.dll`,
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("561 zone/server config changed", func(t *testing.T) {
		in := winevent.Input{
			Channel:  dnsServerAuditChannel,
			Provider: dnsServerProvider,
			EventID:  561,
			Data: map[string]string{
				"Zone":         "corp.local",
				"PropertyName": "AllowUpdate",
				"OldValue":     "2",
				"NewValue":     "1",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("561 not mapped")
		}
		g02Expect(t, e, model.EventDNSServerAudit, "", "", map[string]string{
			"action":       "dns_config_changed",
			"outcome":      "success",
			"zone_name":    "corp.local",
			"setting_name": "AllowUpdate",
			"old_value":    "2",
			"new_value":    "1",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("562 zone deleted", func(t *testing.T) {
		in := winevent.Input{
			Channel:  dnsServerAuditChannel,
			Provider: dnsServerProvider,
			EventID:  562,
			Data: map[string]string{
				"Zone":      "legacy.corp.local",
				"ZoneScope": "Default",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("562 not mapped")
		}
		g02Expect(t, e, model.EventDNSServerAudit, "", "", map[string]string{
			"action":     "dns_zone_deleted",
			"outcome":    "success",
			"zone_name":  "legacy.corp.local",
			"zone_scope": "Default",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("DNS dedup keeps distinct settings and records apart", func(t *testing.T) {
		a := winevent.Input{
			Channel: dnsServerAuditChannel, Provider: dnsServerProvider, EventID: 541,
			Data: map[string]string{"Setting": "ServerLevelPluginDll", "NewValue": `C:\a.dll`},
		}
		b := winevent.Input{
			Channel: dnsServerAuditChannel, Provider: dnsServerProvider, EventID: 541,
			Data: map[string]string{"Setting": "ServerLevelPluginDll", "NewValue": `C:\b.dll`},
		}
		g02Distinct(t, a, b)

		r1 := winevent.Input{
			Channel: dnsServerAuditChannel, Provider: dnsServerProvider, EventID: 515,
			Data: map[string]string{"Zone": "corp.local", "NAME": "host1", "Type": "A", "RDATA": "10.0.0.1"},
		}
		r2 := winevent.Input{
			Channel: dnsServerAuditChannel, Provider: dnsServerProvider, EventID: 515,
			Data: map[string]string{"Zone": "corp.local", "NAME": "host2", "Type": "A", "RDATA": "10.0.0.2"},
		}
		g02Distinct(t, r1, r2)
	})
}

func TestEnterpriseEventIDsDoNotCollideAcrossChannels(t *testing.T) {
	// Wrong channel or provider for 515, 541, 561, 562, 4886-4888, 5001, 5010, 5012 must not map.
	nonMatching := []winevent.Input{
		{Channel: "Application", Provider: "CustomApp", EventID: 515, Data: map[string]string{"Zone": "x", "NAME": "y"}},
		{Channel: "System", Provider: "CustomApp", EventID: 541, Data: map[string]string{"Setting": "ServerLevelPluginDll", "NewValue": "a.dll"}},
		{Channel: "Security", Provider: securityProvider, EventID: 541, Data: map[string]string{"Setting": "ServerLevelPluginDll"}},
		{Channel: "Application", Provider: adcsProvider, EventID: 4886, Data: map[string]string{"RequestId": "1", "Requester": "alice"}},
		{Channel: "Security", Provider: adcsProvider, EventID: 4886, Data: map[string]string{"RequestId": "1", "Requester": "alice"}},
		{Channel: "Application", Provider: avProvider, EventID: 5001, Data: map[string]string{"Product Name": "Defender"}},
		{Channel: "System", Provider: "Service Control Manager", EventID: 5010, Data: map[string]string{"Product Name": "Other"}},
		{Channel: "Application", Provider: ntfsProvider, EventID: 4, Data: map[string]string{"DeviceName": `\Device\HarddiskVolumeShadowCopy1`}},
		{Channel: ntfsOperationalChannel, Provider: "OtherProvider", EventID: 4, Data: map[string]string{"DeviceName": `\Device\HarddiskVolumeShadowCopy1`}},
		{Channel: "Application", Provider: securityProvider, EventID: 4799, Data: map[string]string{"TargetUserName": "Administrators"}},
		{Channel: "Security", Provider: "OtherProvider", EventID: 4799, Data: map[string]string{"TargetUserName": "Administrators"}},
	}
	for _, in := range nonMatching {
		if e, ok := g02Direct(in); ok {
			t.Errorf("unexpected collision for channel=%q provider=%q id=%d -> %q", in.Channel, in.Provider, in.EventID, e.EventType)
		}
	}
}

func TestNTFSOperationalMappings(t *testing.T) {
	t.Run("EID 4 shadow copy volume mount", func(t *testing.T) {
		in := winevent.Input{
			Channel:  ntfsOperationalChannel,
			Provider: ntfsProvider,
			EventID:  4,
			Data: map[string]string{
				"DeviceName":          `\Device\HarddiskVolumeShadowCopy1`,
				"VolumeCorrelationId": "{11111111-2222-3333-4444-555555555555}",
				"VolumeId":            "C:",
				"IsBootVolume":        "false",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("NTFS EID 4 not mapped")
		}
		g02Expect(t, e, model.EventServiceMessage, "", "", map[string]string{
			"action":         "ntfs_volume_mounted",
			"device_name":    `\Device\HarddiskVolumeShadowCopy1`,
			"volume_guid":    "{11111111-2222-3333-4444-555555555555}",
			"volume_id":      "C:",
			"is_boot_volume": "false",
			"is_shadow_copy": "true",
			"category":       "ntfs_shadow_copy_mount",
		})
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("EID 9 regular volume open does not tag shadow copy", func(t *testing.T) {
		in := winevent.Input{
			Channel:  ntfsOperationalChannel,
			Provider: ntfsProvider,
			EventID:  9,
			Data: map[string]string{
				"DeviceName":          `\Device\HarddiskVolume2`,
				"VolumeCorrelationId": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
				"VolumeId":            "C:",
				"IsBootVolume":        "true",
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("NTFS EID 9 not mapped")
		}
		g02Expect(t, e, model.EventServiceMessage, "", "", map[string]string{
			"action":         "ntfs_volume_opened",
			"device_name":    `\Device\HarddiskVolume2`,
			"volume_guid":    "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
			"is_boot_volume": "true",
		})
		if e.Extra["is_shadow_copy"] != "" || e.Extra["category"] != "" {
			t.Errorf("regular volume unexpectedly tagged as shadow copy: %+v", e.Extra)
		}
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("EID 500 USN journal activity", func(t *testing.T) {
		in := winevent.Input{
			Channel:  ntfsOperationalChannel,
			Provider: ntfsProvider,
			EventID:  500,
			Data: map[string]string{
				"VolumeName":  "C:",
				"JournalId":   "0x01d9000000000001",
				"ProcessName": `C:\Windows\System32\svchost.exe`,
			},
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("NTFS EID 500 not mapped")
		}
		g02Expect(t, e, model.EventServiceMessage, "", "", map[string]string{
			"action":      "ntfs_usn_journal",
			"volume_name": "C:",
			"journal_id":  "0x01d9000000000001",
		})
		if e.ProcessName != "svchost.exe" {
			t.Errorf("ProcessName = %q, want svchost.exe", e.ProcessName)
		}
		g02Parity(t, in)
		g02Gate(t, in)
	})

	t.Run("NTFS dedup distinguishes simultaneous shadow volumes", func(t *testing.T) {
		a := winevent.Input{
			Channel: ntfsOperationalChannel, Provider: ntfsProvider, EventID: 4,
			Data: map[string]string{"DeviceName": `\Device\HarddiskVolumeShadowCopy1`, "VolumeCorrelationId": "{11111111-1111-1111-1111-111111111111}"},
		}
		b := winevent.Input{
			Channel: ntfsOperationalChannel, Provider: ntfsProvider, EventID: 4,
			Data: map[string]string{"DeviceName": `\Device\HarddiskVolumeShadowCopy2`, "VolumeCorrelationId": "{22222222-2222-2222-2222-222222222222}"},
		}
		g02Distinct(t, a, b)
	})
}

func TestSecurity4799LocalGroupEnumMapping(t *testing.T) {
	in := winevent.Input{
		Channel:  "Security",
		Provider: securityProvider,
		EventID:  4799,
		Data: map[string]string{
			"SubjectUserName":   "DC01$",
			"SubjectDomainName": "CORP",
			"SubjectUserSid":    "S-1-5-18",
			"SubjectLogonId":    "0x3e7",
			"TargetUserName":    "Administrators",
			"TargetSid":         "S-1-5-32-544",
			"TargetDomainName":  "Builtin",
			"CallerProcessId":   "0x1234",
			"CallerProcessName": `C:\Windows\System32\vssvc.exe`,
		},
	}
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("Security 4799 not mapped")
	}
	g02Expect(t, e, model.EventAccountChange, "DC01$", "", map[string]string{
		"action":              "local_group_enumerated",
		"object_type":         "group",
		"object_name":         "Administrators",
		"object_sid":          "S-1-5-32-544",
		"object_domain":       "Builtin",
		"caller_process_id":   "0x1234",
		"caller_process_name": `C:\Windows\System32\vssvc.exe`,
	})
	if e.ProcessName != "vssvc.exe" {
		t.Errorf("ProcessName = %q, want vssvc.exe", e.ProcessName)
	}
	if e.ProcessPath != `C:\Windows\System32\vssvc.exe` {
		t.Errorf("ProcessPath = %q", e.ProcessPath)
	}
	g02Parity(t, in)
	g02Gate(t, in)

	other := in
	other.Data = map[string]string{
		"SubjectUserName":   "DC01$",
		"TargetUserName":    "Backup Operators",
		"TargetSid":         "S-1-5-32-551",
		"CallerProcessId":   "0x1234",
		"CallerProcessName": `C:\Windows\System32\vssvc.exe`,
	}
	g02Distinct(t, in, other)
}

func TestSecurity4768ASREPFields(t *testing.T) {
	in := winevent.Input{
		Channel:  "Security",
		Provider: securityProvider,
		EventID:  4768,
		Data: map[string]string{
			"TargetUserName":       "svc_legacy",
			"TargetDomainName":     "CORP.LOCAL",
			"ServiceName":          "krbtgt",
			"TicketOptions":        "0x40810010",
			"Status":               "0x0",
			"TicketEncryptionType": "0x17",
			"PreAuthType":          "0",
			"IpAddress":            "198.51.100.42",
			"IpPort":               "51422",
		},
	}
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("Security 4768 not mapped")
	}
	if e.EventType != model.EventKerberosTGTRequest {
		t.Fatalf("EventType = %q, want %q", e.EventType, model.EventKerberosTGTRequest)
	}
	if e.User != "svc_legacy" || e.NetworkSource != "198.51.100.42" {
		t.Errorf("user/src = %q/%q", e.User, e.NetworkSource)
	}
	for k, want := range map[string]string{
		"ticket_encryption_type": "0x17",
		"pre_auth_type":          "0",
		"status":                 "0x0",
		"ticket_options":         "0x40810010",
		"service_name":           "krbtgt",
		"target_domain":          "CORP.LOCAL",
		"source_port":            "51422",
	} {
		if got := e.Extra[k]; got != want {
			t.Errorf("extra[%s] = %q, want %q", k, got, want)
		}
	}
	g02Parity(t, in)
}

func TestESENTNTDSMappings(t *testing.T) {
	cases := []struct {
		id     int
		action string
		path   string
	}{
		{325, "esent_ntds_database_created", `C:\Temp\ifm\Active Directory\ntds.dit`},
		{326, "esent_ntds_database_attached", `C:\Temp\ifm\Active Directory\ntds.dit`},
		{327, "esent_ntds_database_detached", `C:\Windows\NTDS\ntds.dit`},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			in := winevent.Input{
				Channel:  "Application",
				Provider: "ESENT",
				EventID:  tc.id,
				Data: map[string]string{
					"Data1": "ntdsutil (4120,G,0)",
					"Data2": "1",
					"Data3": tc.path,
				},
			}
			e, ok := g02Direct(in)
			if !ok {
				t.Fatalf("ESENT %d with ntds.dit not mapped", tc.id)
			}
			g02Expect(t, e, model.EventServiceMessage, "", "", map[string]string{
				"action":   tc.action,
				"category": "esent_ntds_activity",
				"outcome":  "observed",
			})
			if e.FilePath != tc.path {
				t.Errorf("FilePath = %q, want %q", e.FilePath, tc.path)
			}
			if !strings.Contains(e.Extra["message"], "ntds.dit") {
				t.Errorf("message missing ntds.dit: %q", e.Extra["message"])
			}
			g02Parity(t, in)
		})
	}

	t.Run("extracts ntds.dit path from prose description", func(t *testing.T) {
		in := winevent.Input{
			Channel:     "Application",
			Provider:    "ESENT",
			EventID:     327,
			Data:        map[string]string{"Data1": "ntdsutil"},
			Description: `ntdsutil (4120) The database engine detached a database (1, C:\ProgramData\staging\Active Directory\ntds.dit).`,
		}
		e, ok := g02Direct(in)
		if !ok {
			t.Fatal("ESENT 327 with prose description not mapped")
		}
		if e.FilePath != `C:\ProgramData\staging\Active Directory\ntds.dit` {
			t.Errorf("FilePath = %q, want extracted staging path", e.FilePath)
		}
	})

	t.Run("ignores non-NTDS ESENT databases (Windows Search / Windows Update)", func(t *testing.T) {
		for _, db := range []string{
			`C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb`,
			`C:\Windows\SoftwareDistribution\DataStore\DataStore.edb`,
			`C:\Users\alice\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat`,
		} {
			in := winevent.Input{
				Channel:  "Application",
				Provider: "ESENT",
				EventID:  326,
				Data:     map[string]string{"Data1": "SearchIndexer", "Data3": db},
			}
			if e, ok := g02Direct(in); ok {
				t.Errorf("non-NTDS ESENT database %q should not map, got %+v", db, e)
			}
		}
	})

	t.Run("strict provider and channel gating", func(t *testing.T) {
		base := winevent.Input{
			Channel:  "Application",
			Provider: "ESENT",
			EventID:  325,
			Data:     map[string]string{"Data3": `C:\Temp\ntds.dit`},
		}
		for name, bad := range map[string]winevent.Input{
			"wrong provider": {Channel: "Application", Provider: "OtherProvider", EventID: 325, Data: base.Data},
			"wrong channel":  {Channel: "System", Provider: "ESENT", EventID: 325, Data: base.Data},
			"no provider":    {Channel: "Application", EventID: 325, Data: base.Data},
			"no channel":     {Provider: "ESENT", EventID: 325, Data: base.Data},
		} {
			if e, ok := g02Direct(bad); ok {
				t.Errorf("%s: unexpectedly mapped as %q", name, e.EventType)
			}
		}
	})

	t.Run("distinct ESENT events do not collapse in dedup", func(t *testing.T) {
		a := winevent.Input{
			Channel: "Application", Provider: "ESENT", EventID: 325,
			Data: map[string]string{"Data3": `C:\Temp\a\ntds.dit`},
		}
		b := winevent.Input{
			Channel: "Application", Provider: "ESENT", EventID: 325,
			Data: map[string]string{"Data3": `C:\Temp\b\ntds.dit`},
		}
		g02Distinct(t, a, b)
	})
}
