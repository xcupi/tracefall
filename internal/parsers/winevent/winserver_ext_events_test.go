package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers/winevent"
)

const (
	winrmProvider    = "Microsoft-Windows-WinRM"
	winrmChannel     = "Microsoft-Windows-WinRM/Operational"
	firewallProvider = "Microsoft-Windows-Windows Firewall With Advanced Security"
	firewallChannel  = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
	ntlmProvider     = "Microsoft-Windows-NTLM"
	ntlmChannel      = "Microsoft-Windows-NTLM/Operational"
	bitsProvider     = "Microsoft-Windows-Bits-Client"
	bitsChannel      = "Microsoft-Windows-Bits-Client/Operational"
	openSSHProvider  = "OpenSSH"
	openSSHChannel   = "OpenSSH/Operational"
)

func TestWinRMOperationalMappings(t *testing.T) {
	t.Run("6 client WSMan session", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  winrmChannel,
				Provider: winrmProvider,
				EventID:  6,
				Data: map[string]string{
					"connection": "DC01.corp.local:5985/wsman?PSVersion=5.1.17763",
					"user":       "CORP\\admin",
				},
			},
			model.EventWinRMSession,
			"CORP\\admin",
			"",
			map[string]string{
				"action":      "wsman_session_created",
				"direction":   "outbound",
				"remote_host": "DC01.corp.local",
				"outcome":     "observed",
			},
		)
	})

	t.Run("91 server WSMan shell", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  winrmChannel,
				Provider: winrmProvider,
				EventID:  91,
				Data: map[string]string{
					"resourceUri": "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
					"shellId":     "11111111-2222-3333-4444-555555555555",
					"user":        "alice",
					"clientIP":    "10.10.1.50",
				},
			},
			model.EventWinRMSession,
			"alice",
			"10.10.1.50",
			map[string]string{
				"action":       "wsman_shell_created",
				"direction":    "inbound",
				"resource_uri": "http://schemas.microsoft.com/powershell/Microsoft.PowerShell",
				"shell_id":     "11111111-2222-3333-4444-555555555555",
			},
		)
	})

	t.Run("169 user authenticated via WinRM", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  winrmChannel,
				Provider: winrmProvider,
				EventID:  169,
				Data: map[string]string{
					"username":                "CORP\\jdoe",
					"authenticationMechanism": "Negotiate",
					"clientIP":                "10.10.1.55",
				},
			},
			model.EventWinRMSession,
			"CORP\\jdoe",
			"10.10.1.55",
			map[string]string{
				"action":         "winrm_user_authenticated",
				"auth_mechanism": "Negotiate",
				"direction":      "inbound",
				"outcome":        "success",
			},
		)
	})
}

func TestWindowsFirewallMappings(t *testing.T) {
	cases := []struct {
		name   string
		id     int
		data   map[string]string
		action string
	}{
		{
			name: "2004 rule added",
			id:   2004,
			data: map[string]string{
				"RuleId":               "{RULE-1}",
				"RuleName":             "Allow Remote Shell",
				"Direction":            "1",
				"Action":               "3",
				"LocalPorts":           "5985",
				"Protocol":             "6",
				"ModifyingUser":        "S-1-5-21-100-500",
				"ModifyingApplication": `C:\Windows\System32\netsh.exe`,
				"ApplicationPath":      `C:\Windows\Temp\agent.exe`,
			},
			action: "firewall_rule_added",
		},
		{
			name: "2005 rule modified",
			id:   2005,
			data: map[string]string{
				"RuleId":        "{RULE-2}",
				"RuleName":      "RDP In",
				"Direction":     "1",
				"Action":        "3",
				"ModifyingUser": "admin",
			},
			action: "firewall_rule_modified",
		},
		{
			name: "2006 rule deleted",
			id:   2006,
			data: map[string]string{
				"RuleId":        "{RULE-3}",
				"RuleName":      "Block Outbound",
				"ModifyingUser": "admin",
			},
			action: "firewall_rule_deleted",
		},
		{
			name: "2033 all rules deleted",
			id:   2033,
			data: map[string]string{
				"ModifyingUser":        "admin",
				"ModifyingApplication": `C:\Windows\System32\netsh.exe`,
			},
			action: "firewall_all_rules_deleted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertServerMapping(t,
				winevent.Input{
					Channel:  firewallChannel,
					Provider: firewallProvider,
					EventID:  tc.id,
					Data:     tc.data,
				},
				model.EventFirewallChange,
				tc.data["ModifyingUser"],
				"",
				map[string]string{
					"action":  tc.action,
					"outcome": "success",
				},
			)
		})
	}
}

func TestNTLMOperationalMappings(t *testing.T) {
	cases := []struct {
		name   string
		id     int
		data   map[string]string
		user   string
		action string
		extra  map[string]string
	}{
		{
			name: "8001 outgoing client",
			id:   8001,
			data: map[string]string{
				"TargetName":   "cifs/filesrv01.corp.local",
				"UserName":     "alice",
				"DomainName":   "CORP",
				"CallerPID":    "1234",
				"ProcessName":  `C:\Windows\System32\cmd.exe`,
				"ClientLUID":   "0x12345",
				"MechanismOID": "1.3.6.1.4.1.311.2.2.10",
			},
			user:   "alice",
			action: "ntlm_outgoing_client_auth",
			extra:  map[string]string{"auth_package": "NTLM", "target_name": "cifs/filesrv01.corp.local", "direction": "outbound"},
		},
		{
			name: "8002 incoming",
			id:   8002,
			data: map[string]string{
				"CallerPID":        "4321",
				"ProcessName":      `C:\Windows\System32\lsass.exe`,
				"ClientLUID":       "0x9999",
				"ClientUserName":   "bob",
				"ClientDomainName": "CORP",
			},
			user:   "bob",
			action: "ntlm_incoming_auth",
			extra:  map[string]string{"auth_package": "NTLM", "direction": "inbound"},
		},
		{
			name: "8003 domain auth",
			id:   8003,
			data: map[string]string{
				"UserName":    "carol",
				"DomainName":  "CORP",
				"Workstation": "WKSTN-09",
				"LogonType":   "3",
			},
			user:   "carol",
			action: "ntlm_domain_auth",
			extra:  map[string]string{"auth_package": "NTLM", "workstation_name": "WKSTN-09"},
		},
		{
			name: "8004 DC secure channel",
			id:   8004,
			data: map[string]string{
				"SChannelName":    "SRV01",
				"SChannelType":    "2",
				"UserName":        "dave",
				"DomainName":      "CORP",
				"WorkstationName": "WKSTN-12",
			},
			user:   "dave",
			action: "ntlm_dc_secure_channel_auth",
			extra:  map[string]string{"auth_package": "NTLM", "schannel_name": "SRV01", "workstation_name": "WKSTN-12"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantExtra := map[string]string{"action": tc.action}
			for k, v := range tc.extra {
				wantExtra[k] = v
			}
			assertServerMapping(t,
				winevent.Input{
					Channel:  ntlmChannel,
					Provider: ntlmProvider,
					EventID:  tc.id,
					Data:     tc.data,
				},
				model.EventNTLMAuth,
				tc.user,
				"",
				wantExtra,
			)
		})
	}
}

func TestBITSClientMappings(t *testing.T) {
	cases := []struct {
		name   string
		id     int
		data   map[string]string
		action string
		extra  map[string]string
	}{
		{
			name: "3 job created",
			id:   3,
			data: map[string]string{
				"jobTitle":    "UpdaterJob",
				"jobId":       "{AAAA-1111}",
				"jobOwner":    "CORP\\alice",
				"processPath": `C:\Windows\System32\bitsadmin.exe`,
				"processId":   "4120",
			},
			action: "bits_job_created",
			extra:  map[string]string{"job_id": "{AAAA-1111}", "job_title": "UpdaterJob"},
		},
		{
			name: "4 job completed",
			id:   4,
			data: map[string]string{
				"jobTitle":         "UpdaterJob",
				"jobId":            "{AAAA-1111}",
				"jobOwner":         "CORP\\alice",
				"fileCount":        "1",
				"bytesTransferred": "4096",
			},
			action: "bits_job_completed",
			extra:  map[string]string{"outcome": "success", "file_count": "1"},
		},
		{
			name: "59 transfer started with URL and local path",
			id:   59,
			data: map[string]string{
				"transferId": "{BBBB-2222}",
				"jobId":      "{AAAA-1111}",
				"jobTitle":   "UpdaterJob",
				"jobOwner":   "CORP\\alice",
				"name":       "https://files.example.test/stage.exe",
				"localName":  `C:\Users\Public\stage.exe`,
				"bytesTotal": "8192",
			},
			action: "bits_transfer_started",
			extra: map[string]string{
				"bits_event_id": "59",
				"transfer_id":   "{BBBB-2222}",
				"remote_url":    "https://files.example.test/stage.exe",
				"local_path":    `C:\Users\Public\stage.exe`,
			},
		},
		{
			name: "60 transfer stopped",
			id:   60,
			data: map[string]string{
				"transferId":       "{BBBB-2222}",
				"jobId":            "{AAAA-1111}",
				"jobOwner":         "CORP\\alice",
				"url":              "http://203.0.113.9/payload.dll",
				"localPath":        `C:\ProgramData\payload.dll`,
				"bytesTransferred": "8192",
			},
			action: "bits_transfer_stopped",
			extra: map[string]string{
				"remote_url": "http://203.0.113.9/payload.dll",
				"local_path": `C:\ProgramData\payload.dll`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := map[string]string{"action": tc.action}
			for k, v := range tc.extra {
				want[k] = v
			}
			assertServerMapping(t,
				winevent.Input{
					Channel:  bitsChannel,
					Provider: bitsProvider,
					EventID:  tc.id,
					Data:     tc.data,
				},
				model.EventBITSTransfer,
				"CORP\\alice",
				"",
				want,
			)
		})
	}
}

func TestOpenSSHOperationalMappingAndSafety(t *testing.T) {
	t.Run("4 accepted publickey", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  openSSHChannel,
				Provider: openSSHProvider,
				EventID:  4,
				Data: map[string]string{
					"process": "sshd",
					"payload": "Accepted publickey for corp\\admin from 10.20.30.40 port 54321 ssh2: ED25519 SHA256:abcdef",
				},
			},
			model.EventLogonSuccess,
			"corp\\admin",
			"10.20.30.40",
			map[string]string{
				"auth_package": "OpenSSH",
				"auth_method":  "publickey",
				"source_port":  "54321",
				"action":       "openssh_logon_succeeded",
				"outcome":      "success",
			},
		)
	})

	t.Run("4 failed password invalid user", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  openSSHChannel,
				Provider: openSSHProvider,
				EventID:  4,
				Data: map[string]string{
					"process": "sshd",
					"payload": "Failed password for invalid user root from 203.0.113.10 port 44321 ssh2",
				},
			},
			model.EventLogonFailure,
			"root",
			"203.0.113.10",
			map[string]string{
				"auth_package": "OpenSSH",
				"auth_method":  "password",
				"source_port":  "44321",
				"invalid_user": "true",
				"action":       "openssh_logon_failed",
				"outcome":      "failure",
			},
		)
	})

	t.Run("malformed and non-auth payloads do not crash or map", func(t *testing.T) {
		for _, payload := range []string{
			"",
			"   ",
			"Server listening on 0.0.0.0 port 22.",
			"Connection closed by authenticating user admin 10.0.0.5 port 55555 [preauth]",
			"Accepted",
			"Failed password for",
			strings.Repeat("A", 10000),
		} {
			ev := model.Event{Extra: map[string]string{}}
			if winevent.Normalize(&ev, winevent.Input{
				Channel:  openSSHChannel,
				Provider: openSSHProvider,
				EventID:  4,
				Data:     map[string]string{"process": "sshd", "payload": payload},
			}) {
				t.Errorf("non-auth/malformed OpenSSH payload %q unexpectedly mapped to %s", payload[:minInt(len(payload), 40)], ev.EventType)
			}
		}
	})
}

func TestDirectoryServiceAndKerberosMappings(t *testing.T) {
	t.Run("Security 4662 directory service access", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  "Security",
				Provider: securityProvider,
				EventID:  4662,
				Data: map[string]string{
					"SubjectUserName":   "eviladmin",
					"SubjectDomainName": "CORP",
					"SubjectUserSid":    "S-1-5-21-1-2-3-1104",
					"SubjectLogonId":    "0x4a2f",
					"ObjectServer":      "DS",
					"ObjectType":        "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
					"ObjectName":        "%{22222222-3333-4444-5555-666666666666}",
					"OperationType":     "Object Access",
					"AccessMask":        "0x100",
					"Properties":        "Control Access {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
				},
			},
			model.EventDirectoryServiceAccess,
			"eviladmin",
			"",
			map[string]string{
				"object_server": "DS",
				"access_mask":   "0x100",
				"properties":    "Control Access {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",
				"action":        "directory_service_object_accessed",
			},
		)
	})

	t.Run("Security 4662 drops benign routine access and keeps sensitive object classes", func(t *testing.T) {
		noisy := model.Event{EventID: 4662, Extra: map[string]string{}}
		if winevent.Normalize(&noisy, winevent.Input{
			Channel:  "Security",
			Provider: securityProvider,
			EventID:  4662,
			Data: map[string]string{
				"SubjectUserName": "svc_monitor",
				"ObjectServer":    "DS",
				"ObjectType":      "user",
				"ObjectName":      "CN=alice,CN=Users,DC=corp,DC=local",
				"AccessMask":      "0x10",
				"Properties":      "{bf9679c0-0de6-11d0-a285-00aa003049e2}",
			},
		}) {
			t.Fatalf("routine non-sensitive 4662 should be dropped, got %+v", noisy)
		}

		for _, cls := range []string{"domainDNS", "pKICertificateTemplate", "groupPolicyContainer"} {
			ev := model.Event{EventID: 4662, Extra: map[string]string{}}
			if !winevent.Normalize(&ev, winevent.Input{
				Channel:  "Security",
				Provider: securityProvider,
				EventID:  4662,
				Data: map[string]string{
					"SubjectUserName": "admin",
					"ObjectServer":    "DS",
					"ObjectType":      cls,
					"ObjectName":      "CN=Target,DC=corp,DC=local",
					"AccessMask":      "0x40000",
				},
			}) {
				t.Errorf("4662 for sensitive class %q was dropped", cls)
			}
		}
	})

	t.Run("Security 5136 directory service modify", func(t *testing.T) {
		assertServerMapping(t,
			winevent.Input{
				Channel:  "Security",
				Provider: securityProvider,
				EventID:  5136,
				Data: map[string]string{
					"SubjectUserName":          "admin",
					"SubjectDomainName":        "CORP",
					"DSName":                   "corp.local",
					"DSType":                   "Active Directory Domain Services",
					"ObjectDN":                 "CN=svc_sql,OU=ServiceAccounts,DC=corp,DC=local",
					"ObjectGUID":               "{99999999-8888-7777-6666-555555555555}",
					"ObjectClass":              "user",
					"AttributeLDAPDisplayName": "servicePrincipalName",
					"AttributeValue":           "MSSQLSvc/sql01.corp.local:1433",
					"OperationType":            "%%14674",
					"OpCorrelationID":          "{CORR-1}",
				},
			},
			model.EventDirectoryServiceModify,
			"admin",
			"",
			map[string]string{
				"object_dn":       "CN=svc_sql,OU=ServiceAccounts,DC=corp,DC=local",
				"attribute_name":  "servicePrincipalName",
				"attribute_value": "MSSQLSvc/sql01.corp.local:1433",
				"action":          "directory_service_object_modified",
			},
		)
	})

	t.Run("Security 4769 preserves service_name, ticket_encryption_type, ticket_options, status", func(t *testing.T) {
		ev := model.Event{EventID: 4769, Extra: map[string]string{}}
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Security",
			Provider: securityProvider,
			EventID:  4769,
			Data: map[string]string{
				"TargetUserName":       "jdoe@CORP.LOCAL",
				"TargetDomainName":     "CORP.LOCAL",
				"ServiceName":          "MSSQLSvc/sql01.corp.local",
				"ServiceSid":           "S-1-5-21-1-2-3-2001",
				"TicketOptions":        "0x40810000",
				"TicketEncryptionType": "0x17",
				"IpAddress":            "10.10.2.30",
				"IpPort":               "51234",
				"Status":               "0x0",
			},
		})
		if !ok {
			t.Fatal("4769 not mapped")
		}
		if ev.EventType != model.EventKerberosServiceTicket {
			t.Fatalf("type = %q, want %q", ev.EventType, model.EventKerberosServiceTicket)
		}
		for k, want := range map[string]string{
			"service_name":           "MSSQLSvc/sql01.corp.local",
			"ticket_encryption_type": "0x17",
			"ticket_options":         "0x40810000",
			"status":                 "0x0",
			"target_domain":          "CORP.LOCAL",
		} {
			if ev.Extra[k] != want {
				t.Errorf("4769 Extra[%s] = %q, want %q", k, ev.Extra[k], want)
			}
		}
	})

	t.Run("Security 4776 preserves workstation_name and status", func(t *testing.T) {
		ev := model.Event{EventID: 4776, Extra: map[string]string{}}
		ok := winevent.Normalize(&ev, winevent.Input{
			Channel:  "Security",
			Provider: securityProvider,
			EventID:  4776,
			Data: map[string]string{
				"TargetUserName": "alice",
				"Workstation":    "WKSTN-04",
				"Status":         "0xc000006a",
				"PackageName":    "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
			},
		})
		if !ok {
			t.Fatal("4776 not mapped")
		}
		if ev.EventType != model.EventNTLMAuth {
			t.Fatalf("type = %q, want %q", ev.EventType, model.EventNTLMAuth)
		}
		if ev.Extra["workstation_name"] != "WKSTN-04" || ev.Extra["status"] != "0xc000006a" {
			t.Errorf("4776 extra mismatch: %v", ev.Extra)
		}
	})
}

func TestSharedEventIDsDoNotCollideAcrossChannels(t *testing.T) {
	// Event ID 3: Sysmon NetworkConnection vs BITS Job Created
	sysmon3 := model.Event{EventID: 3, Extra: map[string]string{}}
	if !winevent.Normalize(&sysmon3, winevent.Input{
		Channel:  "Microsoft-Windows-Sysmon/Operational",
		Provider: "Microsoft-Windows-Sysmon",
		EventID:  3,
		Data:     map[string]string{"Image": `C:\Windows\System32\curl.exe`, "DestinationIp": "198.51.100.1", "DestinationPort": "443"},
	}) || sysmon3.EventType != model.EventNetworkConnection {
		t.Fatalf("Sysmon 3 broken: %+v", sysmon3)
	}

	// Event ID 169: RdpCoreTS vs WinRM
	rdp169 := model.Event{EventID: 169, Extra: map[string]string{}}
	if !winevent.Normalize(&rdp169, winevent.Input{
		Channel:  "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
		Provider: "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS",
		EventID:  169,
		Data:     map[string]string{"MajorType": "1", "MinorType": "3", "ServerName": "SRV-TEST"},
	}) || rdp169.Extra["action"] != "client_os_type" {
		t.Fatalf("RdpCoreTS 169 broken: %+v", rdp169)
	}

	winrm169 := model.Event{EventID: 169, Extra: map[string]string{}}
	if !winevent.Normalize(&winrm169, winevent.Input{
		Channel:  winrmChannel,
		Provider: winrmProvider,
		EventID:  169,
		Data:     map[string]string{"username": "admin", "authenticationMechanism": "Kerberos"},
	}) || winrm169.EventType != model.EventWinRMSession {
		t.Fatalf("WinRM 169 blocked by RdpCoreTS: %+v", winrm169)
	}

	// Event ID 4: BITS vs OpenSSH
	bits4 := model.Event{EventID: 4, Extra: map[string]string{}}
	if !winevent.Normalize(&bits4, winevent.Input{
		Channel:  bitsChannel,
		Provider: bitsProvider,
		EventID:  4,
		Data:     map[string]string{"jobId": "{1}", "jobTitle": "Sync"},
	}) || bits4.EventType != model.EventBITSTransfer {
		t.Fatalf("BITS 4 broken: %+v", bits4)
	}

	ssh4 := model.Event{EventID: 4, Extra: map[string]string{}}
	if !winevent.Normalize(&ssh4, winevent.Input{
		Channel:  openSSHChannel,
		Provider: openSSHProvider,
		EventID:  4,
		Data:     map[string]string{"process": "sshd", "payload": "Accepted password for bob from 10.0.0.2 port 2222 ssh2"},
	}) || ssh4.EventType != model.EventLogonSuccess {
		t.Fatalf("OpenSSH 4 broken: %+v", ssh4)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
