package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

const (
	adcsChannel           = "Microsoft-Windows-CertificationAuthority"
	adcsProvider          = "Microsoft-Windows-CertificationAuthority"
	dnsServerAuditChannel = "Microsoft-Windows-DNSServer/Audit"
	dnsServerProvider     = "Microsoft-Windows-DNSServer"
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
	}
	for _, in := range nonMatching {
		if e, ok := g02Direct(in); ok {
			t.Errorf("unexpected collision for channel=%q provider=%q id=%d -> %q", in.Channel, in.Provider, in.EventID, e.EventType)
		}
	}
}
