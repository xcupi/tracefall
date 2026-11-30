package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsWave1Rules(t *testing.T) {
	ts := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)

	t.Run("smb-admin-share-lateral-movement positive and anti-FP", func(t *testing.T) {
		r := smbAdminShareLateralMovementRule{}
		events := []model.Event{
			// Positive HIGH: remote user writing PSEXESVC.exe to ADMIN$
			{
				ID: "1", CaseID: "c1", Timestamp: ts, Host: "SRV01", User: "admin",
				EventType: model.EventSMBShareAccess, EventID: 5145, NetworkSource: "10.10.10.99",
				Extra: map[string]string{"share_name": `\\*\ADMIN$`, "relative_target_name": "PSEXESVC.exe"},
			},
			// Positive HIGH: remote user hitting svcctl pipe over IPC$
			{
				ID: "2", CaseID: "c1", Timestamp: ts, Host: "SRV01", User: "admin",
				EventType: model.EventSMBShareAccess, EventID: 5145, NetworkSource: "10.10.10.99",
				Extra: map[string]string{"share_name": `\\*\IPC$`, "relative_target_name": "svcctl"},
			},
			// Anti-FP: machine account accessing IPC$ or ADMIN$
			{
				ID: "3", CaseID: "c1", Timestamp: ts, Host: "SRV01", User: "DC01$",
				EventType: model.EventSMBShareAccess, EventID: 5140, NetworkSource: "10.10.10.5",
				Extra: map[string]string{"share_name": `\\*\ADMIN$`},
			},
			// Anti-FP: loopback access
			{
				ID: "4", CaseID: "c1", Timestamp: ts, Host: "SRV01", User: "admin",
				EventType: model.EventSMBShareAccess, EventID: 5140, NetworkSource: "::1",
				Extra: map[string]string{"share_name": `\\*\C$`},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 2 {
			t.Fatalf("got %d findings, want 2: %+v", len(got), got)
		}
		for _, f := range got {
			if f.Severity != model.SeverityHigh {
				t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
			}
		}
	})

	t.Run("wmi-permanent-subscription-5861 positive and stock SCM ignored", func(t *testing.T) {
		r := wmiPermanentSubscription5861Rule{}
		events := []model.Event{
			// Positive HIGH: malicious 5861 binding
			{
				ID: "1", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType: model.EventWMIActivity, EventID: 5861,
				Extra: map[string]string{
					"namespace": `root\subscription`,
					"consumer":  `CommandLineEventConsumer.Name="Updater"`,
				},
			},
			// Anti-FP: stock SCM Event Log Consumer
			{
				ID: "2", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType: model.EventWMIActivity, EventID: 5861,
				Extra: map[string]string{
					"namespace": `root\cimv2`,
					"consumer":  `NTEventLogEventConsumer.Name="SCM Event Log Consumer"`,
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %d findings (%+v), want 1 HIGH finding", len(got), got)
		}
	})

	t.Run("AD 5136 rules cover Shadow Credentials, RBCD, AdminSDHolder, GPO, sIDHistory, user SPN", func(t *testing.T) {
		shadowEv := model.Event{
			ID: "1", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
			EventType: model.EventDirectoryServiceModify, EventID: 5136,
			Extra: map[string]string{
				"object_dn":      "CN=Administrator,CN=Users,DC=corp,DC=local",
				"attribute_name": "msDS-KeyCredentialLink",
				"operation_type": "%%14674",
			},
		}
		if got := (adShadowCredentials5136Rule{}).Evaluate([]model.Event{shadowEv}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Errorf("shadow credentials findings = %+v", got)
		}

		rbcdEv := model.Event{
			ID: "2", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
			EventType: model.EventDirectoryServiceModify, EventID: 5136,
			Extra: map[string]string{
				"object_dn":      "CN=FILESRV01,CN=Computers,DC=corp,DC=local",
				"attribute_name": "msDS-AllowedToActOnBehalfOfOtherIdentity",
				"operation_type": "%%14674",
			},
		}
		if got := (adRBCDDelegation5136Rule{}).Evaluate([]model.Event{rbcdEv}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Errorf("rbcd findings = %+v", got)
		}

		adminSD := model.Event{
			ID: "3", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
			EventType: model.EventDirectoryServiceModify, EventID: 5136,
			Extra: map[string]string{
				"object_dn":      "CN=AdminSDHolder,CN=System,DC=corp,DC=local",
				"attribute_name": "nTSecurityDescriptor",
				"operation_type": "%%14674",
			},
		}
		if got := (adAdminSDHolderTampering5136Rule{}).Evaluate([]model.Event{adminSD}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Errorf("adminsdholder findings = %+v", got)
		}

		gpoEv := model.Event{
			ID: "4", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
			EventType: model.EventDirectoryServiceModify, EventID: 5136,
			Extra: map[string]string{
				"object_dn":       "OU=Domain Controllers,DC=corp,DC=local",
				"attribute_name":  "gPLink",
				"attribute_value": "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=corp,DC=local;0]",
				"operation_type":  "%%14674",
			},
		}
		if got := (adGPOLinkAbuse5136Rule{}).Evaluate([]model.Event{gpoEv}); len(got) != 1 || got[0].Confidence != model.ConfidenceHigh {
			t.Errorf("gpo link findings = %+v", got)
		}

		sidAndSPN := []model.Event{
			{
				ID: "5", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
				EventType: model.EventDirectoryServiceModify, EventID: 5136,
				Extra: map[string]string{
					"object_dn":       "CN=jdoe,CN=Users,DC=corp,DC=local",
					"object_class":    "user",
					"attribute_name":  "sIDHistory",
					"attribute_value": "S-1-5-21-100-200-300-519",
					"operation_type":  "%%14674",
				},
			},
			{
				ID: "6", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "attacker",
				EventType: model.EventDirectoryServiceModify, EventID: 5136,
				Extra: map[string]string{
					"object_dn":       "CN=jdoe,CN=Users,DC=corp,DC=local",
					"object_class":    "user",
					"attribute_name":  "servicePrincipalName",
					"attribute_value": "HTTP/fake.corp.local",
					"operation_type":  "%%14674",
				},
			},
			// Anti-FP: computer self-updating SPN
			{
				ID: "7", CaseID: "c1", Timestamp: ts, Host: "DC01", User: "WKSTN01$",
				EventType: model.EventDirectoryServiceModify, EventID: 5136,
				Extra: map[string]string{
					"object_dn":       "CN=WKSTN01,CN=Computers,DC=corp,DC=local",
					"object_class":    "computer",
					"attribute_name":  "servicePrincipalName",
					"attribute_value": "TERMSRV/WKSTN01",
					"operation_type":  "%%14674",
				},
			},
		}
		gotSIDSPN := (adSIDHistoryOrSPN5136Rule{}).Evaluate(sidAndSPN)
		if len(gotSIDSPN) != 2 {
			t.Fatalf("got %d sIDHistory/SPN findings, want 2: %+v", len(gotSIDSPN), gotSIDSPN)
		}
		if gotSIDSPN[0].Severity != model.SeverityCritical || gotSIDSPN[1].Severity != model.SeverityHigh {
			t.Errorf("unexpected severities: %q, %q", gotSIDSPN[0].Severity, gotSIDSPN[1].Severity)
		}
	})

	t.Run("registry LSA/WDigest and advanced persistence have zero FP on stock values and no duplicate from registryPersistenceExtended", func(t *testing.T) {
		events := []model.Event{
			// Stock WDigest=0 -> must NOT alert
			{
				ID: "1", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SYSTEM\ControlSet001\Control\SecurityProviders\WDigest\UseLogonCredential`,
				FilePath:     "0",
				Extra: map[string]string{
					"registry_persistence_type": "wdigest",
					"registry_value_name":       "UseLogonCredential",
					"registry_value_data":       "0",
				},
			},
			// Malicious WDigest=1 -> MUST alert once (only registry-lsa-wdigest-tampering)
			{
				ID: "2", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SYSTEM\ControlSet001\Control\SecurityProviders\WDigest\UseLogonCredential`,
				FilePath:     "1",
				Extra: map[string]string{
					"registry_persistence_type": "wdigest",
					"registry_value_name":       "UseLogonCredential",
					"registry_value_data":       "1",
				},
			},
			// Malicious LSA package -> MUST alert once
			{
				ID: "3", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SYSTEM\ControlSet001\Control\Lsa\Security Packages`,
				FilePath:     "kerberos; msv1_0; mimilib",
				Extra: map[string]string{
					"registry_persistence_type": "lsa_package",
					"registry_value_name":       "Security Packages",
					"registry_value_data":       "kerberos; msv1_0; mimilib",
				},
			},
			// Stock NetSh helper -> must NOT alert
			{
				ID: "4", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SOFTWARE\Microsoft\NetSh\ifmon`,
				FilePath:     "ifmon.dll",
				Extra: map[string]string{
					"registry_persistence_type": "netsh_helper",
					"registry_value_name":       "ifmon",
					"registry_value_data":       "ifmon.dll",
				},
			},
			// Malicious NetSh helper -> MUST alert once
			{
				ID: "5", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SOFTWARE\Microsoft\NetSh\evil`,
				FilePath:     `C:\Users\Public\evil_netsh.dll`,
				Extra: map[string]string{
					"registry_persistence_type": "netsh_helper",
					"registry_value_name":       "evil",
					"registry_value_data":       `C:\Users\Public\evil_netsh.dll`,
				},
			},
			// Malicious AppCertDlls -> MUST alert once HIGH
			{
				ID: "6", CaseID: "c1", Timestamp: ts, Host: "WKSTN01",
				EventType:    model.EventRegistryPersistence,
				RegistryPath: `HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCertDlls\Evil`,
				FilePath:     `C:\Windows\System32\evilcert.dll`,
				Extra: map[string]string{
					"registry_persistence_type": "appcert_dlls",
					"registry_value_name":       "Evil",
					"registry_value_data":       `C:\Windows\System32\evilcert.dll`,
				},
			},
		}

		gotLSA := (registryLSAWDigestTamperingRule{}).Evaluate(events)
		if len(gotLSA) != 2 {
			t.Fatalf("got %d LSA/WDigest findings, want 2: %+v", len(gotLSA), gotLSA)
		}
		gotAdv := (registryAdvancedPersistenceRule{}).Evaluate(events)
		if len(gotAdv) != 2 {
			t.Fatalf("got %d advanced persistence findings, want 2: %+v", len(gotAdv), gotAdv)
		}
		// Ensure legacy registryPersistenceExtended emits ZERO duplicates for the 6 Wave 1 kinds.
		gotLegacy := (registryPersistenceExtended{}).Evaluate(events)
		if len(gotLegacy) != 0 {
			t.Fatalf("registryPersistenceExtended emitted %d duplicate findings for Wave 1 kinds: %+v", len(gotLegacy), gotLegacy)
		}
	})
}
