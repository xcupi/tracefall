package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

const (
	testTenantUUID = "00000000-0000-0000-0000-000000000001"
	testSubUUID    = "00000000-0000-0000-0000-000000000002"
)

func TestM365BECHiddenInboxRule(t *testing.T) {
	rule := m365BECHiddenInboxRule{}
	ts := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: benign newsletter folder rule, category-only rule, disabled DeleteMessage, failed op, other event type.
		{
			ID: "bec-neg-newsletter", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts, NetworkSource: "198.51.100.10",
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "New-InboxRule",
				"organization_id": testTenantUUID, "user_id": "alice@example.com", "client_ip": "198.51.100.10",
				"result_status": "Succeeded", "inbox_rule_name": "Weekly Newsletters",
				"inbox_rule_actions": "MoveToFolder=Newsletters; MarkAsRead=True",
			},
		},
		{
			ID: "bec-neg-category", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "Set-InboxRule",
				"organization_id": testTenantUUID, "user_id": "alice@example.com",
				"result_status": "Succeeded", "inbox_rule_name": "Tag Finance",
				"inbox_rule_actions": "ApplyCategory=Finance; DeleteMessage=False; ForwardTo=\"\"",
			},
		},
		{
			ID: "bec-neg-failed", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "New-InboxRule",
				"organization_id": testTenantUUID, "user_id": "bob@example.com",
				"result_status": "Failed", "inbox_rule_actions": "DeleteMessage=True",
			},
		},
		{
			ID: "bec-neg-other-type", CaseID: "case-m365", Host: "wkstn01.example.com",
			EventType: model.EventProcessCreate, Timestamp: ts.Add(15 * time.Second),
			ProcessName: "pwsh.exe", CommandLine: "New-InboxRule -DeleteMessage $true",
		},
		// Positive 1: DeleteMessage.
		{
			ID: "bec-pos-delete", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(20 * time.Second), NetworkSource: "203.0.113.10",
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "New-InboxRule",
				"organization_id": testTenantUUID, "user_id": "cfo@example.com", "client_ip": "203.0.113.10",
				"result_status": "Succeeded", "inbox_rule_name": "...",
				"inbox_rule_actions": "DeleteMessage=True; MarkAsRead=True",
			},
		},
		// Positive 2: MoveToFolder targeting RSS Feeds.
		{
			ID: "bec-pos-rss", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.11",
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "Set-InboxRule",
				"organization_id": testTenantUUID, "user_id": "finance@example.com", "client_ip": "203.0.113.11",
				"result_status": "Succeeded", "inbox_rule_name": "a",
				"inbox_rule_actions": "MoveToFolder: RSS Feeds; MarkAsRead: True",
			},
		},
		// Positive 3: ForwardTo external domain with embedded credential in summary (must be redacted).
		{
			ID: "bec-pos-forward", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(40 * time.Second), NetworkSource: "203.0.113.12",
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "UpdateInboxRules",
				"organization_id": testTenantUUID, "user_id": "ap@example.com", "client_ip": "203.0.113.12",
				"result_status":      "Succeeded",
				"inbox_rule_actions": "ForwardTo=drop@attacker.example.net; MarkAsRead=True",
				"audit_summary":      "webhook https://ops:HiddenRuleSecret99!@attacker.example.net/cb",
			},
		},
		// Positive 4: Enable-InboxRule with RedirectTo and MoveToFolder=Deleted Items.
		{
			ID: "bec-pos-redirect", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(50 * time.Second), NetworkSource: "203.0.113.13",
			Extra: map[string]string{
				"cloud_provider": "m365", "workload": "Exchange", "operation": "Enable-InboxRule",
				"organization_id": testTenantUUID, "user_id": "ceo@example.com", "client_ip": "203.0.113.13",
				"result_status":      "Succeeded",
				"inbox_rule_actions": "RedirectTo=collector@attacker.example.net; MoveToFolder=Deleted Items",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("expected 4 BEC inbox rule findings, got %d: %+v", len(got), got)
	}
	byEv := map[string]model.Finding{}
	for _, f := range got {
		byEv[f.SupportingEvents[0]] = f
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected critical/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1114.003") {
			t.Errorf("%s: expected T1114.003, got %v", f.SupportingEvents[0], f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "HiddenRuleSecret99!") {
			t.Errorf("secret leaked unredacted: %s", f.Description)
		}
	}
	if !strings.Contains(byEv["bec-pos-forward"].Description, "attacker.example.net") {
		t.Errorf("expected external domain highlighted in forward finding: %s", byEv["bec-pos-forward"].Description)
	}
}

func TestM365MailboxDelegationAbuse(t *testing.T) {
	rule := m365MailboxDelegationAbuse{}
	ts := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: failed op, benign ReadPermission, routine Set-Mailbox without GrantSendOnBehalfTo.
		{
			ID: "del-neg-failed", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts,
			Extra: map[string]string{
				"operation": "Add-MailboxPermission", "organization_id": testTenantUUID,
				"user_id": "admin@example.com", "object_id": "ceo@example.com",
				"delegate_user": "attacker@example.com", "access_rights": "FullAccess",
				"result_status": "Failed",
			},
		},
		{
			ID: "del-neg-readperm", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"operation": "Add-MailboxPermission", "organization_id": testTenantUUID,
				"user_id": "admin@example.com", "object_id": "shared@example.com",
				"delegate_user": "auditor@example.com", "access_rights": "ReadPermission",
				"result_status": "Succeeded",
			},
		},
		{
			ID: "del-neg-setmailbox", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"operation": "Set-Mailbox", "organization_id": testTenantUUID,
				"user_id": "admin@example.com", "object_id": "user@example.com",
				"audit_summary": "LitigationHoldEnabled=True", "result_status": "Succeeded",
			},
		},
		// Positives: FullAccess, SendAs, GrantSendOnBehalfTo.
		{
			ID: "del-pos-full", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"operation": "Add-MailboxPermission", "organization_id": testTenantUUID,
				"user_id": "compromised-admin@example.com", "object_id": "cfo@example.com",
				"delegate_user": "svc-sync@example.com", "access_rights": "FullAccess",
				"client_ip": "203.0.113.20", "result_status": "Succeeded",
			},
		},
		{
			ID: "del-pos-sendas", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"operation": "Add-RecipientPermission", "organization_id": testTenantUUID,
				"user_id": "compromised-admin@example.com", "object_id": "ceo@example.com",
				"delegate_user": "svc-sync@example.com", "access_rights": "SendAs",
				"client_ip": "203.0.113.20", "result_status": "Succeeded",
			},
		},
		{
			ID: "del-pos-sobh", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(40 * time.Second),
			Extra: map[string]string{
				"operation": "Set-Mailbox", "organization_id": testTenantUUID,
				"user_id": "compromised-admin@example.com", "object_id": "treasury@example.com",
				"delegate_user": "helper@example.com", "access_rights": "GrantSendOnBehalfTo",
				"result_status": "Succeeded",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 mailbox delegation findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1098.002") {
			t.Errorf("%s: expected T1098.002, got %v", f.SupportingEvents[0], f.Techniques)
		}
	}
}

func TestM365MaliciousOAuthAppConsent(t *testing.T) {
	rule := m365MaliciousOAuthAppConsent{}
	ts := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: benign User.Read / OIDC scopes on both UAL and Entra, failed Entra consent.
		{
			ID: "oauth-neg-ual-benign", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts,
			Extra: map[string]string{
				"operation": "Consent to application", "organization_id": testTenantUUID,
				"user_id": "alice@example.com", "oauth_app_id": "00000000-0000-0000-0000-000000000099",
				"oauth_permissions": "User.Read openid profile email offline_access",
				"result_status":     "Succeeded",
			},
		},
		{
			ID: "oauth-neg-entra-benign", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add delegated permission grant",
				"tenant_id": testTenantUUID, "upn": "alice@example.com",
				"app_display_name": "Calendar Helper", "oauth_permissions": "User.Read openid profile",
				"result": "success",
			},
		},
		{
			ID: "oauth-neg-entra-failed", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Consent to application",
				"tenant_id": testTenantUUID, "upn": "bob@example.com",
				"oauth_permissions": "Mail.ReadWrite", "result": "failure",
			},
		},
		// Positive 1: M365 UAL Mail.Read consent.
		{
			ID: "oauth-pos-ual-mail", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"operation": "Consent to application", "organization_id": testTenantUUID,
				"user_id": "victim@example.com", "oauth_app_id": "00000000-0000-0000-0000-000000000077",
				"oauth_permissions": "User.Read Mail.Read offline_access",
				"client_ip":         "203.0.113.30", "result_status": "Succeeded",
			},
		},
		// Positive 2: Entra ID AppRoleAssignment with RoleManagement.ReadWrite.Directory.
		{
			ID: "oauth-pos-entra-role", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add app role assignment to service principal",
				"tenant_id": testTenantUUID, "upn": "admin@example.com",
				"app_display_name": "RogueSyncApp", "oauth_permissions": "RoleManagement.ReadWrite.Directory Files.Read.All",
				"result": "success",
			},
		},
		// Positive 3: Entra ID Add OAuth2PermissionGrant with full_access_as_app URI.
		{
			ID: "oauth-pos-entra-full", CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(40 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add OAuth2PermissionGrant",
				"tenant_id": testTenantUUID, "upn": "admin@example.com",
				"app_display_name": "LegacyMailer", "oauth_permissions": "https://outlook.office365.com/full_access_as_app",
				"result": "success",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 OAuth consent findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected critical/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1528") || !containsStr(f.Techniques, "T1550.001") {
			t.Errorf("%s: expected T1528 and T1550.001, got %v", f.SupportingEvents[0], f.Techniques)
		}
	}
}

func TestM365SharePointOneDriveMassExfil(t *testing.T) {
	rule := m365SharePointOneDriveMassExfil{}
	ts := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	var events []model.Event

	// Negative 1: 24 distinct files (<25) in 5 minutes -> must NOT fire.
	for i := 0; i < 24; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("sp-neg-24-%d", i), CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(time.Duration(i) * 10 * time.Second),
			Extra: map[string]string{
				"operation": "FileDownloaded", "organization_id": testTenantUUID,
				"user_id": "lowvol@example.com", "source_file_name": fmt.Sprintf("doc-%02d.docx", i),
				"object_id": fmt.Sprintf("https://example.sharepoint.com/docs/doc-%02d.docx", i),
			},
		})
	}

	// Negative 2: 25 distinct files spread 1 per minute (25m span, max 11 in any 10m window) -> must NOT fire.
	for i := 0; i < 25; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("sp-neg-slow-%d", i), CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Extra: map[string]string{
				"operation": "FileDownloaded", "organization_id": testTenantUUID,
				"user_id": "slow@example.com", "source_file_name": fmt.Sprintf("report-%02d.pdf", i),
				"object_id": fmt.Sprintf("https://example.sharepoint.com/reports/report-%02d.pdf", i),
			},
		})
	}

	// Positive 1: 25 distinct files within 6 minutes -> FIRES!
	for i := 0; i < 25; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("sp-pos-dist-%d", i), CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(time.Duration(i) * 12 * time.Second),
			Extra: map[string]string{
				"operation": "FileDownloaded", "organization_id": testTenantUUID,
				"user_id": "exfil-user@example.com", "source_file_name": fmt.Sprintf("secret-%02d.xlsx", i),
				"object_id": fmt.Sprintf("https://example.sharepoint.com/finance/secret-%02d.xlsx", i),
			},
		})
	}

	// Positive 2: 30 FileSyncDownloadedFull events of only 3 distinct files within 4 minutes -> FIRES!
	for i := 0; i < 30; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("sp-pos-cnt-%d", i), CaseID: "case-m365", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(time.Duration(i) * 8 * time.Second),
			Extra: map[string]string{
				"operation": "FileSyncDownloadedFull", "organization_id": testTenantUUID,
				"user_id": "sync-exfil@example.com", "source_file_name": fmt.Sprintf("bundle-%d.zip", i%3),
				"object_id": fmt.Sprintf("https://example.sharepoint.com/sync/bundle-%d.zip", i%3),
			},
		})
	}

	got := rule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 SharePoint/OneDrive mass exfil findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s", f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1213.002") {
			t.Errorf("expected T1213.002, got %v", f.Techniques)
		}
	}
}

func TestEntraPasswordSprayOrMFAFatigue(t *testing.T) {
	rule := entraPasswordSprayOrMFAFatigue{}
	ts := time.Date(2026, 6, 1, 13, 0, 0, 0, time.UTC)

	var events []model.Event

	// Negative 1: Single IP fails across only 4 distinct UPNs (8 total attempts) -> NO spray.
	for i := 0; i < 8; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("spray-neg4-%d", i), CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(time.Duration(i) * 20 * time.Second),
			Extra: map[string]string{
				"category": "SignInLogs", "tenant_id": testTenantUUID,
				"client_ip": "198.51.100.40", "upn": fmt.Sprintf("user%d@example.com", i%4),
				"error_code": "50126",
			},
		})
	}

	// Negative 2: Single UPN experiences only 4 MFA interrupts -> NO MFA fatigue.
	for i := 0; i < 4; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("mfa-neg4-%d", i), CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(time.Duration(i) * 30 * time.Second),
			Extra: map[string]string{
				"category": "SignInLogs", "tenant_id": testTenantUUID,
				"client_ip": "198.51.100.41", "upn": "normal@example.com",
				"error_code": "50074",
			},
		})
	}

	// Positive 1: Password spray across 5 distinct UPNs from 203.0.113.50 within 10 minutes.
	codes := []string{"50126", "50053", "50034", "50126", "50126"}
	for i := 0; i < 5; i++ {
		cat := "SignInLogs"
		if i%2 == 1 {
			cat = "NonInteractiveUserSignInLogs"
		}
		events = append(events, model.Event{
			ID: fmt.Sprintf("spray-pos-%d", i), CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Extra: map[string]string{
				"category": cat, "tenant_id": testTenantUUID,
				"client_ip": "203.0.113.50", "upn": fmt.Sprintf("target%d@example.com", i),
				"error_code": codes[i],
			},
		})
	}

	// Positive 2: MFA fatigue bombing (5 MFA interrupts for exec@example.com within 8 minutes).
	mfaEvents := []struct {
		code   string
		reason string
	}{
		{"50074", "Strong Authentication is required"},
		{"500121", "Authentication failed during strong authentication request"},
		{"50076", "MFA required by policy"},
		{"500121", "User declined MFA prompt"},
		{"50099", "MFA challenge denied by user"},
	}
	for i, me := range mfaEvents {
		events = append(events, model.Event{
			ID: fmt.Sprintf("mfa-pos-%d", i), CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(time.Duration(i) * 90 * time.Second),
			Extra: map[string]string{
				"category": "SignInLogs", "tenant_id": testTenantUUID,
				"client_ip": "203.0.113.51", "upn": "exec@example.com",
				"error_code": me.code, "failure_reason": me.reason,
			},
		})
	}

	got := rule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 Entra auth burst findings (1 spray + 1 MFA fatigue), got %d: %+v", len(got), got)
	}
	var sawSpray, sawMFA bool
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s", f.Severity, f.Confidence)
		}
		if containsStr(f.Techniques, "T1110.003") {
			sawSpray = true
		}
		if containsStr(f.Techniques, "T1621") {
			sawMFA = true
		}
	}
	if !sawSpray || !sawMFA {
		t.Errorf("expected both password spray (T1110.003) and MFA fatigue (T1621), sawSpray=%v sawMFA=%v", sawSpray, sawMFA)
	}
}

func TestEntraPrivilegedRoleAssignment(t *testing.T) {
	rule := entraPrivilegedRoleAssignment{}
	ts := time.Date(2026, 6, 1, 14, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: non-privileged role, failed assignment, SignInLogs category, credential_added=false.
		{
			ID: "role-neg-reader", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts,
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add member to role",
				"tenant_id": testTenantUUID, "upn": "admin@example.com",
				"role_name": "Global Reader", "target_resource": "auditor@example.com", "result": "success",
			},
		},
		{
			ID: "role-neg-failed", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add member to role",
				"tenant_id": testTenantUUID, "upn": "lowpriv@example.com",
				"role_name": "Global Administrator", "result": "failure",
			},
		},
		{
			ID: "role-neg-signin", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"category": "SignInLogs", "operation_name": "Sign-in activity",
				"tenant_id": testTenantUUID, "credential_added": "true",
			},
		},
		// Positive 1: Global Administrator via Add member to role.
		{
			ID: "role-pos-ga", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add member to role",
				"tenant_id": testTenantUUID, "upn": "compromised@example.com",
				"role_name": "Global Administrator", "target_resource": "backdoor@example.com",
				"client_ip": "203.0.113.60", "result": "success",
			},
		},
		// Positive 2: Privileged Role Administrator via Add eligible member to role.
		{
			ID: "role-pos-pim", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add eligible member to role",
				"tenant_id": testTenantUUID, "upn": "compromised@example.com",
				"role_name": "Privileged Role Administrator", "target_resource": "backdoor2@example.com",
				"result": "success",
			},
		},
		// Positive 3: credential_added == "true" on existing service principal.
		{
			ID: "role-pos-cred", CaseID: "case-entra", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(40 * time.Second),
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add service principal credentials",
				"tenant_id": testTenantUUID, "upn": "compromised@example.com",
				"app_display_name": "CorpAutomationSP", "target_resource": "CorpAutomationSP",
				"credential_added": "true", "result": "success",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 Entra privileged role/cred findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected critical/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1098.003") {
			t.Errorf("%s: expected T1098.003, got %v", f.SupportingEvents[0], f.Techniques)
		}
	}
}

func TestAzureVMRunCommandOrExtension(t *testing.T) {
	rule := azureVMRunCommandOrExtension{}
	ts := time.Date(2026, 6, 1, 15, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: failed RunCommand, benign monitoring/AV extensions.
		{
			ID: "vm-neg-failed", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts,
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/runCommand/action",
				"subscription_id": testSubUUID, "result_type": "Failed",
				"caller": "user@example.com", "resource_id": "/subscriptions/" + testSubUUID + "/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-web-01",
			},
		},
		{
			ID: "vm-neg-ama", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/extensions/write",
				"subscription_id": testSubUUID, "result_type": "Succeeded",
				"extension_type": "AzureMonitorLinuxAgent", "caller": "ops@example.com",
			},
		},
		{
			ID: "vm-neg-mde", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/extensions/write",
				"subscription_id": testSubUUID, "result_type": "Succeeded",
				"extension_type": "MDE.Windows", "caller": "secops@example.com",
			},
		},
		// Positive 1: Successful RunCommand.
		{
			ID: "vm-pos-runcmd", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/runCommand/action",
				"subscription_id": testSubUUID, "resource_group": "rg-prod",
				"resource_id": "/subscriptions/" + testSubUUID + "/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-dc-01",
				"caller":      "compromised@example.com", "caller_ip": "203.0.113.70", "result_type": "Succeeded",
			},
		},
		// Positive 2: CustomScriptExtension write.
		{
			ID: "vm-pos-cse", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/extensions/write",
				"subscription_id": testSubUUID, "resource_group": "rg-prod",
				"resource_id":    "/subscriptions/" + testSubUUID + "/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-app-01/extensions/CustomScriptExtension",
				"extension_type": "CustomScriptExtension", "caller": "compromised@example.com",
				"caller_ip": "203.0.113.70", "result_type": "Succeeded",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 Azure VM execution findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1059") {
			t.Errorf("%s: expected T1059, got %v", f.SupportingEvents[0], f.Techniques)
		}
	}
}

func TestAzureDiagnosticLoggingTampering(t *testing.T) {
	rule := azureDiagnosticLoggingTampering{}
	ts := time.Date(2026, 6, 1, 16, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negative: creating/updating diagnostic settings.
		{
			ID: "diag-neg-write", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts,
			Extra: map[string]string{
				"operation_name":  "Microsoft.Insights/diagnosticSettings/write",
				"subscription_id": testSubUUID, "result_type": "Succeeded",
			},
		},
		// Positives: all 5 delete operations.
		{
			ID: "diag-pos-1", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(10 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Insights/diagnosticSettings/delete",
				"subscription_id": testSubUUID, "caller": "attacker@example.com", "result_type": "Succeeded",
			},
		},
		{
			ID: "diag-pos-2", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Insights/activityLogAlerts/delete",
				"subscription_id": testSubUUID, "caller": "attacker@example.com", "result_type": "Succeeded",
			},
		},
		{
			ID: "diag-pos-3", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Insights/logProfiles/delete",
				"subscription_id": testSubUUID, "caller": "attacker@example.com", "result_type": "Succeeded",
			},
		},
		{
			ID: "diag-pos-4", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(40 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.Security/automations/delete",
				"subscription_id": testSubUUID, "caller": "attacker@example.com", "result_type": "Succeeded",
			},
		},
		{
			ID: "diag-pos-5", CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(50 * time.Second),
			Extra: map[string]string{
				"operation_name":  "Microsoft.OperationalInsights/workspaces/delete",
				"subscription_id": testSubUUID, "caller": "attacker@example.com", "result_type": "Succeeded",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 5 {
		t.Fatalf("expected 5 Azure diagnostic tampering findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected critical/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1562.008") {
			t.Errorf("%s: expected T1562.008, got %v", f.SupportingEvents[0], f.Techniques)
		}
	}
}

func TestAzureKeyVaultOrStorageExfil(t *testing.T) {
	rule := azureKeyVaultOrStorageExfil{}
	ts := time.Date(2026, 6, 1, 17, 0, 0, 0, time.UTC)

	var events []model.Event

	// Negative 1: Only 4 Key Vault SecretGet calls in 5 minutes (< 5) -> NO finding.
	for i := 0; i < 4; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("kv-neg4-%d", i), CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Extra: map[string]string{
				"operation_name": "SecretGet", "subscription_id": testSubUUID,
				"caller": "app-svc@example.com", "vault_name": "kv-prod",
				"secret_name": fmt.Sprintf("db-conn-%d", i), "result_type": "Succeeded",
			},
		})
	}

	// Negative 2: Failed Storage listKeys -> NO finding.
	events = append(events, model.Event{
		ID: "st-neg-failed", CaseID: "case-az", Host: testSubUUID,
		EventType: eventAzureActivityEntry, Timestamp: ts,
		Extra: map[string]string{
			"operation_name":  "Microsoft.Storage/storageAccounts/listKeys/action",
			"subscription_id": testSubUUID, "caller": "denied@example.com", "result_type": "Denied",
		},
	})

	// Positive 1: Burst of 5 Key Vault calls within 6 minutes.
	kvOps := []string{"SecretList", "SecretGet", "SecretGet", "KeyList", "KeyGet"}
	for i, op := range kvOps {
		events = append(events, model.Event{
			ID: fmt.Sprintf("kv-pos-%d", i), CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Extra: map[string]string{
				"operation_name": op, "subscription_id": testSubUUID,
				"caller": "harvester@example.com", "vault_name": "kv-secrets-prod",
				"secret_name": fmt.Sprintf("cred-%d", i), "result_type": "Succeeded",
			},
		})
	}

	// Positives 2-4: Storage listKeys, ListAccountSas, ListServiceSas (with SAS secret to verify redaction).
	storageOps := []string{
		"Microsoft.Storage/storageAccounts/listKeys/action",
		"Microsoft.Storage/storageAccounts/ListAccountSas/action",
		"Microsoft.Storage/storageAccounts/ListServiceSas/action",
	}
	for i, op := range storageOps {
		events = append(events, model.Event{
			ID: fmt.Sprintf("st-pos-%d", i), CaseID: "case-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(time.Duration(i+1) * 15 * time.Second),
			Extra: map[string]string{
				"operation_name": op, "subscription_id": testSubUUID,
				"resource_id": "/subscriptions/" + testSubUUID + "/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stcorpdata?sig=TopSecretSasToken99!",
				"caller":      "exfil@example.com", "caller_ip": "203.0.113.80", "result_type": "Succeeded",
			},
		})
	}

	got := rule.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("expected 4 Key Vault/Storage findings (1 KV burst + 3 storage), got %d: %+v", len(got), got)
	}
	var kvCount, stCount int
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s", f.Severity, f.Confidence)
		}
		if strings.Contains(f.Title+" "+f.Description, "TopSecretSasToken99!") {
			t.Errorf("SAS signature leaked unredacted: %s", f.Description)
		}
		if containsStr(f.Techniques, "T1552.005") {
			kvCount++
		}
		if containsStr(f.Techniques, "T1530") {
			stCount++
		}
	}
	if kvCount != 1 || stCount != 3 {
		t.Errorf("expected 1 KV burst and 3 storage findings, got kv=%d st=%d", kvCount, stCount)
	}
}

func TestCloudAzureM365_ZeroTimestamps_InputsEquivalence_AndCatalogBands(t *testing.T) {
	ts := time.Date(2026, 6, 1, 18, 0, 0, 0, time.UTC)

	mixed := []model.Event{
		// 1. Undated BEC hidden inbox rule (with secret to verify redaction).
		{
			ID: "inv-bec", CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventM365UALEntry,
			Extra: map[string]string{
				"operation": "New-InboxRule", "organization_id": testTenantUUID,
				"user_id": "exec@example.com", "result_status": "Succeeded",
				"inbox_rule_actions": "ForwardTo=drop@attacker.example.net; DeleteMessage=True",
				"audit_summary":      "AccountKey=NeverLeakAzureSecret1!",
			},
		},
		// 2. Undated Mailbox delegation abuse.
		{
			ID: "inv-deleg", CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventM365UALEntry,
			Extra: map[string]string{
				"operation": "Add-MailboxPermission", "organization_id": testTenantUUID,
				"user_id": "admin@example.com", "object_id": "cfo@example.com",
				"delegate_user": "evil@example.com", "access_rights": "FullAccess",
				"result_status": "Succeeded",
			},
		},
		// 3. Undated OAuth consent.
		{
			ID: "inv-oauth", CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventAzureEntraEntry,
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Consent to application",
				"tenant_id": testTenantUUID, "upn": "victim@example.com",
				"app_display_name": "MaliciousReader", "oauth_permissions": "Mail.ReadWrite",
				"result": "success",
			},
		},
		// 6. Undated Entra privileged role assignment.
		{
			ID: "inv-role", CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventAzureEntraEntry,
			Extra: map[string]string{
				"category": "AuditLogs", "operation_name": "Add member to role",
				"tenant_id": testTenantUUID, "upn": "admin@example.com",
				"role_name": "Global Administrator", "target_resource": "rogue@example.com",
				"result": "success",
			},
		},
		// 7. Undated Azure VM RunCommand.
		{
			ID: "inv-vm", CaseID: "case-inv-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry,
			Extra: map[string]string{
				"operation_name":  "Microsoft.Compute/virtualMachines/runCommand/action",
				"subscription_id": testSubUUID, "caller": "ops@example.com",
				"resource_id": "/subscriptions/" + testSubUUID + "/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
				"result_type": "Succeeded",
			},
		},
		// 8. Undated Azure diagnostic logging tampering.
		{
			ID: "inv-diag", CaseID: "case-inv-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry,
			Extra: map[string]string{
				"operation_name":  "Microsoft.Insights/diagnosticSettings/delete",
				"subscription_id": testSubUUID, "caller": "ops@example.com",
				"result_type": "Succeeded",
			},
		},
		// 9b. Undated Azure Storage listKeys.
		{
			ID: "inv-st", CaseID: "case-inv-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry,
			Extra: map[string]string{
				"operation_name":  "Microsoft.Storage/storageAccounts/listKeys/action",
				"subscription_id": testSubUUID, "caller": "ops@example.com",
				"resource_id": "/subscriptions/" + testSubUUID + "/storage?sig=NeverLeakAzureSecret1!",
				"result_type": "Succeeded",
			},
		},
		// Unrelated noise event outside all Azure/M365 Inputs().
		{
			ID: "inv-noise", CaseID: "case-inv-az", Host: "wkstn01.example.com",
			EventType: model.EventProcessCreate, Timestamp: ts,
			ProcessName: "cmd.exe", CommandLine: "whoami",
		},
	}

	// 4. Dated SharePoint mass download burst (25 distinct files) + 1 undated download.
	for i := 0; i < 25; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("inv-sp-%d", i), CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventM365UALEntry, Timestamp: ts.Add(time.Duration(i) * 10 * time.Second),
			Extra: map[string]string{
				"operation": "FileDownloaded", "organization_id": testTenantUUID,
				"user_id": "bulk@example.com", "source_file_name": fmt.Sprintf("f-%02d.pdf", i),
				"object_id": fmt.Sprintf("https://example.sharepoint.com/f-%02d.pdf", i),
			},
		})
	}
	mixed = append(mixed, model.Event{
		ID: "inv-sp-undated", CaseID: "case-inv-az", Host: testTenantUUID,
		EventType: eventM365UALEntry,
		Extra: map[string]string{
			"operation": "FileDownloaded", "organization_id": testTenantUUID,
			"user_id": "bulk@example.com", "source_file_name": "undated.pdf",
		},
	})

	// 5. Dated Entra password spray (5 distinct UPNs) + 1 undated sign-in failure.
	for i := 0; i < 5; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("inv-spray-%d", i), CaseID: "case-inv-az", Host: testTenantUUID,
			EventType: eventAzureEntraEntry, Timestamp: ts.Add(time.Duration(i) * 30 * time.Second),
			Extra: map[string]string{
				"category": "SignInLogs", "tenant_id": testTenantUUID,
				"client_ip": "203.0.113.99", "upn": fmt.Sprintf("u%d@example.com", i),
				"error_code": "50126",
			},
		})
	}
	mixed = append(mixed, model.Event{
		ID: "inv-spray-undated", CaseID: "case-inv-az", Host: testTenantUUID,
		EventType: eventAzureEntraEntry,
		Extra: map[string]string{
			"category": "SignInLogs", "tenant_id": testTenantUUID,
			"client_ip": "203.0.113.99", "upn": "u99@example.com",
			"error_code": "50126",
		},
	})

	// 9a. Dated Key Vault burst (5 calls) + 1 undated call.
	for i := 0; i < 5; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("inv-kv-%d", i), CaseID: "case-inv-az", Host: testSubUUID,
			EventType: eventAzureActivityEntry, Timestamp: ts.Add(time.Duration(i) * 20 * time.Second),
			Extra: map[string]string{
				"operation_name": "SecretGet", "subscription_id": testSubUUID,
				"caller": "kv-actor@example.com", "vault_name": "kv-inv",
				"secret_name": fmt.Sprintf("s-%d", i), "result_type": "Succeeded",
			},
		})
	}
	mixed = append(mixed, model.Event{
		ID: "inv-kv-undated", CaseID: "case-inv-az", Host: testSubUUID,
		EventType: eventAzureActivityEntry,
		Extra: map[string]string{
			"operation_name": "SecretGet", "subscription_id": testSubUUID,
			"caller": "kv-actor@example.com", "vault_name": "kv-inv",
			"secret_name": "s-undated", "result_type": "Succeeded",
		},
	})

	sevRank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	src := model.SliceSource(mixed)
	rules := cloudAzureM365Rules()
	if len(rules) != 9 {
		t.Fatalf("expected 9 cloud Azure/M365 rules, got %d", len(rules))
	}

	for _, r := range rules {
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("missing catalog entry for %s", r.ID())
		}

		fullFindings := r.Evaluate(mixed)
		if len(fullFindings) == 0 {
			t.Errorf("expected rule %s to fire on mixed Azure/M365 corpus", r.ID())
		}

		in, ok := r.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("rule %s must implement Inputs()", r.ID())
		}
		filtered, err := src.Load(in.Inputs())
		if err != nil {
			t.Fatal(err)
		}
		typedFindings := r.Evaluate(filtered)
		if mustJSON(t, withoutCreatedAt(fullFindings)) != mustJSON(t, withoutCreatedAt(typedFindings)) {
			t.Errorf("rule %s: findings differ between full event set and Inputs() filter", r.ID())
		}

		for _, f := range fullFindings {
			if strings.Contains(f.Title+" "+f.Description, "0001-01-01") {
				t.Errorf("rule %s printed zero year 0001: %s", r.ID(), f.Description)
			}
			if strings.Contains(f.Title+" "+f.Description, "NeverLeakAzureSecret1!") {
				t.Errorf("rule %s leaked unredacted secret: %s", r.ID(), f.Description)
			}
			if !f.FirstSeen.IsZero() && f.FirstSeen.Year() < 1900 {
				t.Errorf("rule %s produced invalid FirstSeen year %d", r.ID(), f.FirstSeen.Year())
			}
			if sevRank[f.Severity] < sevRank[doc.BaseSeverity] || sevRank[f.Severity] > sevRank[doc.MaxSeverity] {
				t.Errorf("rule %s severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
		}
	}
}
