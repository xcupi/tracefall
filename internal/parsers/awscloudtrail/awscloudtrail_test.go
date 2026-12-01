package awscloudtrail

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestDetect(t *testing.T) {
	p := New()
	if p.Name() != "awscloudtrail@1" {
		t.Fatalf("Name() = %q, want awscloudtrail@1", p.Name())
	}
	if p.ArtifactType() != "aws_cloudtrail" {
		t.Fatalf("ArtifactType() = %q, want aws_cloudtrail", p.ArtifactType())
	}

	positive := []string{
		"cloudtrail.json",
		"logs/aws-cloudtrail-2026.jsonl",
		"logs/cloudtrail_events.ndjson",
		"logs/cloudtrail-export.json.gz",
		"logs/cloudtrail-stream.jsonl.gz",
		"AWSLogs/123456789012/CloudTrail/us-east-1/2026/03/10/123456789012_CloudTrail_us-east-1_20260310T1425Z_abcdef1234567890.json.gz",
		`AWSLogs\123456789012\CloudTrail\eu-west-1\123456789012_CloudTrail_eu-west-1_20260310T1425Z_0001.json`,
	}
	for _, rel := range positive {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negative := []string{
		"eve.json",
		"results/All Linux.Sys.Pslist.json",
		"var/log/mongodb/mongod.json",
		"cloudtrail.csv",
		"cloudtrail.txt",
		"guardduty_findings.json",
		"events.json",
	}
	for _, rel := range negative {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectContentAndConfirmContent(t *testing.T) {
	p := New()

	recordsJSON := []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","principalId":"AIDAEXAMPLE0001","arn":"arn:aws:iam::123456789012:user/analyst","accountId":"123456789012","userName":"analyst"},"eventTime":"2026-03-10T14:22:05Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.10"}]}`)
	ndjsonLine := []byte(`{"eventVersion":"1.08","userIdentity":{"type":"AssumedRole","principalId":"AROAEXAMPLE0001:sess","arn":"arn:aws:sts::123456789012:assumed-role/OpsRole/sess","accountId":"123456789012"},"eventTime":"2026-03-10T14:23:00Z","eventSource":"sts.amazonaws.com","eventName":"GetCallerIdentity","awsRegion":"us-west-2","sourceIPAddress":"203.0.113.25"}` + "\n")

	// Build a larger CloudTrail gzip (> 2 KiB compressed) and truncate header to 512 bytes
	// to verify truncated gzip header sniffing ignores io.ErrUnexpectedEOF safely.
	var bigRecords []map[string]any
	for i := 0; i < 60; i++ {
		bigRecords = append(bigRecords, map[string]any{
			"eventVersion": "1.08",
			"userIdentity": map[string]any{
				"type":        "IAMUser",
				"principalId": fmt.Sprintf("AIDAEXAMPLE%06d", i),
				"arn":         fmt.Sprintf("arn:aws:iam::123456789012:user/user-%03d", i),
				"accountId":   "123456789012",
				"userName":    fmt.Sprintf("user-%03d", i),
			},
			"eventTime":       "2026-03-10T14:22:05Z",
			"eventSource":     "ec2.amazonaws.com",
			"eventName":       "DescribeInstances",
			"awsRegion":       "us-east-1",
			"sourceIPAddress": "198.51.100.11",
			"eventID":         fmt.Sprintf("00000000-0000-0000-0000-%012d", i),
			"userAgent":       fmt.Sprintf("aws-cli/2.15.0 example-padding-%040d", i),
		})
	}
	bigRaw, err := json.Marshal(map[string]any{"Records": bigRecords})
	if err != nil {
		t.Fatal(err)
	}
	bigGZ := gzipBytes(t, bigRaw)
	if len(bigGZ) <= parsers.SniffLength {
		t.Fatalf("expected compressed fixture > %d bytes, got %d", parsers.SniffLength, len(bigGZ))
	}
	truncatedGZHeader := bigGZ[:parsers.SniffLength]

	positives := []struct {
		name string
		data []byte
	}{
		{"records_json", recordsJSON},
		{"ndjson", ndjsonLine},
		{"full_gzip", gzipBytes(t, recordsJSON)},
		{"truncated_512b_gzip", truncatedGZHeader},
	}
	for _, tc := range positives {
		if !p.DetectContent(tc.data) {
			t.Errorf("DetectContent(%s) = false, want true", tc.name)
		}
		if !p.ConfirmContent(tc.data) {
			t.Errorf("ConfirmContent(%s) = false, want true", tc.name)
		}
	}

	negatives := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"plain_text", []byte("not json at all")},
		{"corrupt_gzip", []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff}},
		{"suricata_eve", []byte(`{"timestamp":"2026-03-10T14:22:05.000000+0000","flow_id":123456,"in_iface":"eth0","event_type":"alert","src_ip":"198.51.100.5","dest_ip":"203.0.113.8","alert":{"signature":"ET TEST"}}`)},
		{"docker_json_file", []byte(`{"log":"2026-03-10T14:22:05Z INFO server started\n","stream":"stdout","time":"2026-03-10T14:22:05.123456Z"}`)},
		{"mongodb_json", []byte(`{"t":{"$date":"2026-03-10T14:22:05.000+00:00"},"s":"I","c":"ACCESS","id":20250,"ctx":"conn1","msg":"Successful authentication","attr":{"mechanism":"SCRAM-SHA-256"}}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","type":"UnauthorizedAccess:IAMUser/MaliciousIPCaller","service":{"serviceName":"guardduty","action":{"actionType":"AWS_API_CALL","awsApiCallAction":{"api":"ListBuckets","serviceName":"s3.amazonaws.com"}}},"resource":{"resourceType":"AccessKey"}}`)},
		{"azure_activity", []byte(`{"time":"2026-03-10T14:22:05Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg1","operationName":"Microsoft.Compute/virtualMachines/write","category":"Administrative","identity":{"claims":{"name":"alice@example.com"}}}`)},
		{"gcp_audit", []byte(`{"insertId":"abc123","logName":"projects/example-proj/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey"}}`)},
		{"velociraptor", []byte(`{"ClientId":"C.1234567890abcdef","FlowId":"F.12345","Fqdn":"host01.example.com","Pid":4242,"Name":"bash","CommandLine":"/bin/bash -i"}`)},
		{"non_aws_event_source", []byte(`{"userIdentity":{"type":"User"},"eventSource":"custom.example.com","eventName":"Login"}`)},
		{"cloudtrail_digest", []byte(`{"awsAccountId":"123456789012","digestStartTime":"2026-03-10T13:00:00Z","digestEndTime":"2026-03-10T14:00:00Z","digestS3Bucket":"example-trail-bucket","logFiles":[]}`)},
	}
	for _, tc := range negatives {
		if p.DetectContent(tc.data) {
			t.Errorf("DetectContent(%s) = true, want false", tc.name)
		}
		if p.ConfirmContent(tc.data) {
			t.Errorf("ConfirmContent(%s) = true, want false", tc.name)
		}
	}
}

func TestParse_JSON_Gzip_NDJSON(t *testing.T) {
	dir := t.TempDir()
	p := New()

	records := []map[string]any{
		{
			"eventVersion": "1.08",
			"userIdentity": map[string]any{
				"type":        "IAMUser",
				"principalId": "AIDAEXAMPLE0001",
				"arn":         "arn:aws:iam::123456789012:user/admin-alice",
				"accountId":   "123456789012",
				"accessKeyId": "AKIAIOSFODNN7EXAMPLE",
				"userName":    "admin-alice",
			},
			"eventTime":       "2026-03-10T14:22:05Z",
			"eventSource":     "iam.amazonaws.com",
			"eventName":       "AttachUserPolicy",
			"awsRegion":       "us-east-1",
			"sourceIPAddress": "198.51.100.42",
			"userAgent":       "aws-cli/2.15.0 Python/3.11.6",
			"requestParameters": map[string]any{
				"userName":  "svc-backdoor",
				"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
			},
			"responseElements":   nil,
			"eventID":            "11111111-2222-3333-4444-555555555551",
			"readOnly":           false,
			"recipientAccountId": "123456789012",
		},
		{
			"eventVersion": "1.08",
			"userIdentity": map[string]any{
				"type":        "AssumedRole",
				"principalId": "AROAEXAMPLE0002:ops-session",
				"arn":         "arn:aws:sts::123456789012:assumed-role/OpsRole/ops-session",
				"accountId":   "123456789012",
				"accessKeyId": "ASIAIOSFODNN7EXAMPLE",
				"sessionContext": map[string]any{
					"sessionIssuer": map[string]any{
						"type":     "Role",
						"userName": "OpsRole",
					},
				},
			},
			"eventTime":          "2026-03-10T14:25:10Z",
			"eventSource":        "cloudtrail.amazonaws.com",
			"eventName":          "StopLogging",
			"awsRegion":          "us-west-2",
			"sourceIPAddress":    "203.0.113.77",
			"userAgent":          "Boto3/1.34.0",
			"errorCode":          "AccessDenied",
			"errorMessage":       "User is not authorized to perform: cloudtrail:StopLogging",
			"eventID":            "11111111-2222-3333-4444-555555555552",
			"readOnly":           false,
			"recipientAccountId": "123456789012",
		},
	}

	// 1. Standard {"Records": [...]} JSON
	wrappedBytes, err := json.Marshal(map[string]any{"Records": records})
	if err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "123456789012_CloudTrail_us-east-1_20260310T1425Z_0001.json")
	if err := os.WriteFile(jsonPath, wrappedBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Gzip-compressed .json.gz
	gzPath := filepath.Join(dir, "123456789012_CloudTrail_us-east-1_20260310T1425Z_0001.json.gz")
	if err := os.WriteFile(gzPath, gzipBytes(t, wrappedBytes), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. NDJSON .jsonl
	var ndjsonBuf bytes.Buffer
	for _, r := range records {
		b, merr := json.Marshal(r)
		if merr != nil {
			t.Fatal(merr)
		}
		ndjsonBuf.Write(b)
		ndjsonBuf.WriteByte('\n')
	}
	ndjsonPath := filepath.Join(dir, "cloudtrail-events.jsonl")
	if err := os.WriteFile(ndjsonPath, ndjsonBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"records_json", jsonPath},
		{"gzip_json_gz", gzPath},
		{"ndjson_jsonl", ndjsonPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := p.Parse(tc.path)
			if err != nil {
				t.Fatalf("Parse(%s): %v", tc.name, err)
			}
			if len(res.Events) != 2 || len(res.Raw) != 2 {
				t.Fatalf("got %d events / %d raw, want 2/2", len(res.Events), len(res.Raw))
			}
			if res.Coverage == nil || res.Coverage.RecordsRead != 2 || res.Coverage.Mapped != 2 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 0 {
				t.Fatalf("unexpected coverage: %+v", res.Coverage)
			}

			ev0 := res.Events[0]
			wantTS := time.Date(2026, 3, 10, 14, 22, 5, 0, time.UTC)
			if !ev0.Timestamp.Equal(wantTS) {
				t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS)
			}
			if ev0.Host != "aws:123456789012:us-east-1" {
				t.Errorf("ev0.Host = %q", ev0.Host)
			}
			if ev0.User != "admin-alice" {
				t.Errorf("ev0.User = %q, want admin-alice", ev0.User)
			}
			if ev0.EventType != "aws_cloudtrail_event" || ev0.ArtifactType != "aws_cloudtrail" || ev0.Parser != "awscloudtrail@1" {
				t.Errorf("ev0 identity fields = %q/%q/%q", ev0.EventType, ev0.ArtifactType, ev0.Parser)
			}
			if ev0.NetworkSource != "198.51.100.42" {
				t.Errorf("ev0.NetworkSource = %q", ev0.NetworkSource)
			}
			wantExtra0 := map[string]string{
				"cloud_provider":     "aws",
				"event_source":       "iam.amazonaws.com",
				"event_name":         "AttachUserPolicy",
				"event_id":           "11111111-2222-3333-4444-555555555551",
				"aws_region":         "us-east-1",
				"account_id":         "123456789012",
				"user_identity_type": "IAMUser",
				"user_arn":           "arn:aws:iam::123456789012:user/admin-alice",
				"principal_id":       "AIDAEXAMPLE0001",
				"access_key_id":      "AKIAIOSFODNN7EXAMPLE",
				"user_agent":         "aws-cli/2.15.0 Python/3.11.6",
				"read_only":          "false",
				"target_user":        "svc-backdoor",
				"policy_arn":         "arn:aws:iam::aws:policy/AdministratorAccess",
			}
			for k, want := range wantExtra0 {
				if got := ev0.Extra[k]; got != want {
					t.Errorf("ev0.Extra[%q] = %q, want %q", k, got, want)
				}
			}
			if ev0.Extra["claim_note"] == "" || ev0.Extra["request_params"] == "" {
				t.Errorf("expected claim_note and request_params to be populated")
			}

			ev1 := res.Events[1]
			if ev1.User != "arn:aws:sts::123456789012:assumed-role/OpsRole/ops-session" {
				t.Errorf("ev1.User = %q", ev1.User)
			}
			if ev1.Extra["error_code"] != "AccessDenied" || !strings.Contains(ev1.Extra["error_message"], "StopLogging") {
				t.Errorf("ev1 error fields = %q / %q", ev1.Extra["error_code"], ev1.Extra["error_message"])
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	p := New()

	secrets := []string{
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLESECRETKEY",
		"FwoGZXIvYXdzEEXAMPLE_SESSION_TOKEN_VALUE_99999",
		"Sup3rS3cretP@ssw0rd!",
		"OldP@ssw0rd123!",
		"NewP@ssw0rd456!",
		"SECRET_DB_CONN_VALUE_XYZ",
		"U0VDUkVUX0JJTkFSWV9QQVlMT0FE",
		"FAKE_PRIVATE_KEY_MATERIAL_ABC",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.synthetic.signature",
		"RefreshTokSynthetic987654",
		"MySqlCmdSecretPass99",
		"UrlBasicSecretPass88",
	}

	payload := map[string]any{
		"Records": []map[string]any{
			{
				"eventVersion": "1.08",
				"userIdentity": map[string]any{
					"type":        "IAMUser",
					"principalId": "AIDAEXAMPLE9001",
					"arn":         "arn:aws:iam::123456789012:user/dev-user",
					"accountId":   "123456789012",
					"accessKeyId": "AKIAIOSFODNN7EXAMPLE",
					"userName":    "dev-user",
				},
				"eventTime":       "2026-03-10T15:00:00Z",
				"eventSource":     "sts.amazonaws.com",
				"eventName":       "AssumeRole",
				"awsRegion":       "us-east-1",
				"sourceIPAddress": "198.51.100.50",
				"userAgent":       "custom-client Authorization: Bearer " + secrets[8],
				"requestParameters": map[string]any{
					"roleArn":      "arn:aws:iam::123456789012:role/AdminRole",
					"password":     secrets[2],
					"oldPassword":  secrets[3],
					"newPassword":  secrets[4],
					"secretString": secrets[5],
					"secretBinary": secrets[6],
					"privateKey":   "-----BEGIN PRIVATE KEY-----\n" + secrets[7] + "\n-----END PRIVATE KEY-----",
					"refreshToken": secrets[9],
					"authorization": map[string]any{
						"token": "Bearer " + secrets[8],
					},
				},
				"responseElements": map[string]any{
					"credentials": map[string]any{
						"accessKeyId":     "ASIAIOSFODNN7EXAMPLE",
						"secretAccessKey": secrets[0],
						"sessionToken":    secrets[1],
						"expiration":      "2026-03-10T16:00:00Z",
					},
				},
				"eventID":            "22222222-2222-3333-4444-555555555551",
				"readOnly":           false,
				"recipientAccountId": "123456789012",
			},
			{
				"eventVersion": "1.08",
				"userIdentity": map[string]any{
					"type":        "IAMUser",
					"principalId": "AIDAEXAMPLE9002",
					"arn":         "arn:aws:iam::123456789012:user/ops-user",
					"accountId":   "123456789012",
					"userName":    "ops-user",
				},
				"eventTime":       "2026-03-10T15:01:00Z",
				"eventSource":     "ssm.amazonaws.com",
				"eventName":       "SendCommand",
				"awsRegion":       "us-east-1",
				"sourceIPAddress": "198.51.100.51",
				"requestParameters": map[string]any{
					"documentName": "AWS-RunShellScript",
					"instanceIds":  []string{"i-0123456789abcdef0"},
					"parameters": map[string]any{
						"commands": []string{
							"mysql -u admin -p" + secrets[10] + " -e 'SELECT 1'",
							"curl -H 'Authorization: Bearer " + secrets[8] + "' https://admin:" + secrets[11] + "@api.example.com/v1/export",
						},
					},
				},
				"eventID":            "22222222-2222-3333-4444-555555555552",
				"readOnly":           false,
				"recipientAccountId": "123456789012",
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cloudtrail-secrets.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2/2", len(res.Events), len(res.Raw))
	}

	// Verify ZERO secret leakage across CommandLine, ALL Event.Extra values, and ALL RawEvidence.Raw!
	for idx, ev := range res.Events {
		rawStr := res.Raw[idx].Raw
		for _, sec := range secrets {
			if strings.Contains(ev.CommandLine, sec) {
				t.Errorf("event[%d].CommandLine leaked secret %q: %s", idx, sec, ev.CommandLine)
			}
			if strings.Contains(rawStr, sec) {
				t.Errorf("raw[%d].Raw leaked secret %q: %s", idx, sec, rawStr)
			}
			for k, v := range ev.Extra {
				if strings.Contains(v, sec) {
					t.Errorf("event[%d].Extra[%q] leaked secret %q: %s", idx, k, sec, v)
				}
			}
		}
	}

	// Confirm redaction markers are present and non-secret accessKeyId is preserved.
	if !strings.Contains(res.Raw[0].Raw, "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker in RawEvidence[0], got: %s", res.Raw[0].Raw)
	}
	if !strings.Contains(res.Events[0].Extra["response_summary"], "ASIAIOSFODNN7EXAMPLE") {
		t.Errorf("expected non-secret accessKeyId preserved in response_summary, got: %s", res.Events[0].Extra["response_summary"])
	}
	if !strings.Contains(res.Events[0].Extra["response_summary"], "[REDACTED]") {
		t.Errorf("expected [REDACTED] in response_summary, got: %s", res.Events[0].Extra["response_summary"])
	}
	if !strings.Contains(res.Events[1].Extra["ssm_commands"], "<redacted>") || !strings.Contains(res.Events[1].Extra["ssm_commands"], "[REDACTED]") {
		t.Errorf("expected redacted markers in ssm_commands, got: %s", res.Events[1].Extra["ssm_commands"])
	}
}

func TestRichParameterExtraction(t *testing.T) {
	dir := t.TempDir()
	p := New()

	payload := map[string]any{
		"Records": []map[string]any{
			// 0: SSM SendCommand with instanceIds + commands
			{
				"eventTime":   "2026-03-10T16:00:00Z",
				"eventSource": "ssm.amazonaws.com",
				"eventName":   "SendCommand",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"documentName": "AWS-RunShellScript",
					"instanceIds":  []string{"i-0123456789abcdef0", "i-0fedcba9876543210"},
					"parameters": map[string]any{
						"commands": []string{"uname -a", "id"},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 1: IAM AttachUserPolicy
			{
				"eventTime":   "2026-03-10T16:01:00Z",
				"eventSource": "iam.amazonaws.com",
				"eventName":   "AttachUserPolicy",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"userName":  "target-dev",
					"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
				},
				"recipientAccountId": "123456789012",
			},
			// 2: S3 PutBucketPolicy public Principal "*" without Condition -> public_access=true
			{
				"eventTime":   "2026-03-10T16:02:00Z",
				"eventSource": "s3.amazonaws.com",
				"eventName":   "PutBucketPolicy",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"bucketName": "example-public-bucket",
					"bucketPolicy": map[string]any{
						"Version": "2012-10-17",
						"Statement": []map[string]any{
							{
								"Effect":    "Allow",
								"Principal": "*",
								"Action":    "s3:GetObject",
								"Resource":  "arn:aws:s3:::example-public-bucket/*",
							},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 3: S3 PutBucketPolicy with Principal "*" WITH restrictive Condition -> NOT public_access
			{
				"eventTime":   "2026-03-10T16:03:00Z",
				"eventSource": "s3.amazonaws.com",
				"eventName":   "PutBucketPolicy",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"bucketName": "example-restricted-bucket",
					"bucketPolicy": map[string]any{
						"Version": "2012-10-17",
						"Statement": []map[string]any{
							{
								"Effect":    "Allow",
								"Principal": "*",
								"Action":    "s3:GetObject",
								"Resource":  "arn:aws:s3:::example-restricted-bucket/*",
								"Condition": map[string]any{
									"IpAddress": map[string]any{"aws:SourceIp": "198.51.100.0/24"},
								},
							},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 4: S3 PutBucketAcl with public-read -> public_access=true
			{
				"eventTime":   "2026-03-10T16:04:00Z",
				"eventSource": "s3.amazonaws.com",
				"eventName":   "PutBucketAcl",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"bucketName": "example-acl-bucket",
					"x-amz-acl":  "public-read",
				},
				"recipientAccountId": "123456789012",
			},
			// 5: S3 PutPublicAccessBlock disabling blocks -> public_access=true
			{
				"eventTime":   "2026-03-10T16:05:00Z",
				"eventSource": "s3.amazonaws.com",
				"eventName":   "PutPublicAccessBlock",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"bucketName": "example-pab-bucket",
					"PublicAccessBlockConfiguration": map[string]any{
						"BlockPublicAcls":       false,
						"IgnorePublicAcls":      true,
						"BlockPublicPolicy":     false,
						"RestrictPublicBuckets": true,
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 6: IAM UpdateAssumeRolePolicy with Principal.AWS = "*" -> public_access=true
			{
				"eventTime":   "2026-03-10T16:06:00Z",
				"eventSource": "iam.amazonaws.com",
				"eventName":   "UpdateAssumeRolePolicy",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"roleName":       "WildcardTrustRole",
					"policyDocument": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`,
				},
				"recipientAccountId": "123456789012",
			},
			// 7: EC2 ModifySnapshotAttribute sharing with external account -> external_account=true
			{
				"eventTime":   "2026-03-10T16:07:00Z",
				"eventSource": "ec2.amazonaws.com",
				"eventName":   "ModifySnapshotAttribute",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"snapshotId": "snap-0123456789abcdef0",
					"createVolumePermission": map[string]any{
						"add": map[string]any{
							"items": []map[string]any{
								{"userId": "210987654321"},
							},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 8: EC2 ModifySnapshotAttribute sharing with own account -> NOT external_account
			{
				"eventTime":   "2026-03-10T16:08:00Z",
				"eventSource": "ec2.amazonaws.com",
				"eventName":   "ModifySnapshotAttribute",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"snapshotId": "snap-0123456789abcdef1",
					"createVolumePermission": map[string]any{
						"add": map[string]any{
							"items": []map[string]any{
								{"userId": "123456789012"},
							},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 9: EC2 ModifySnapshotAttribute sharing with group "all" -> external_account=true
			{
				"eventTime":   "2026-03-10T16:09:00Z",
				"eventSource": "ec2.amazonaws.com",
				"eventName":   "ModifySnapshotAttribute",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"snapshotId": "snap-0123456789abcdef2",
					"createVolumePermission": map[string]any{
						"add": map[string]any{
							"items": []map[string]any{
								{"group": "all"},
							},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
			// 10: EC2 RunInstances with GPU instanceType in instancesSet
			{
				"eventTime":   "2026-03-10T16:10:00Z",
				"eventSource": "ec2.amazonaws.com",
				"eventName":   "RunInstances",
				"awsRegion":   "us-east-1",
				"userIdentity": map[string]any{
					"type": "IAMUser", "userName": "operator", "accountId": "123456789012",
				},
				"requestParameters": map[string]any{
					"instancesSet": map[string]any{
						"items": []map[string]any{
							{"imageId": "ami-0123456789abcdef0", "instanceType": "p4d.24xlarge"},
						},
					},
				},
				"recipientAccountId": "123456789012",
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cloudtrail-rich.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 11 {
		t.Fatalf("got %d events, want 11", len(res.Events))
	}

	// 0: SSM SendCommand
	if res.Events[0].Extra["ssm_document"] != "AWS-RunShellScript" ||
		res.Events[0].Extra["ssm_instances"] != "i-0123456789abcdef0,i-0fedcba9876543210" ||
		res.Events[0].Extra["ssm_commands"] != "uname -a; id" ||
		res.Events[0].CommandLine != "uname -a; id" {
		t.Errorf("SSM extraction mismatch: extra=%v cmd=%q", res.Events[0].Extra, res.Events[0].CommandLine)
	}

	// 1: IAM AttachUserPolicy
	if res.Events[1].Extra["target_user"] != "target-dev" ||
		res.Events[1].Extra["policy_arn"] != "arn:aws:iam::aws:policy/AdministratorAccess" {
		t.Errorf("AttachUserPolicy mismatch: %v", res.Events[1].Extra)
	}

	// 2: PutBucketPolicy public
	if res.Events[2].Extra["bucket_name"] != "example-public-bucket" || res.Events[2].Extra["public_access"] != "true" {
		t.Errorf("PutBucketPolicy public mismatch: %v", res.Events[2].Extra)
	}

	// 3: PutBucketPolicy restricted
	if res.Events[3].Extra["public_access"] != "" {
		t.Errorf("PutBucketPolicy restricted should not set public_access, got %q", res.Events[3].Extra["public_access"])
	}

	// 4: PutBucketAcl public-read
	if res.Events[4].Extra["public_access"] != "true" {
		t.Errorf("PutBucketAcl public-read should set public_access=true")
	}

	// 5: PutPublicAccessBlock disabling blocks
	if res.Events[5].Extra["public_access"] != "true" {
		t.Errorf("PutPublicAccessBlock disabling blocks should set public_access=true")
	}

	// 6: UpdateAssumeRolePolicy wildcard trust
	if res.Events[6].Extra["target_user"] != "WildcardTrustRole" || res.Events[6].Extra["public_access"] != "true" {
		t.Errorf("UpdateAssumeRolePolicy mismatch: %v", res.Events[6].Extra)
	}

	// 7: ModifySnapshotAttribute external account
	if res.Events[7].Extra["snapshot_id"] != "snap-0123456789abcdef0" || res.Events[7].Extra["external_account"] != "true" {
		t.Errorf("ModifySnapshotAttribute external mismatch: %v", res.Events[7].Extra)
	}

	// 8: ModifySnapshotAttribute same account
	if res.Events[8].Extra["external_account"] != "" {
		t.Errorf("ModifySnapshotAttribute same account should not set external_account, got %q", res.Events[8].Extra["external_account"])
	}

	// 9: ModifySnapshotAttribute group all
	if res.Events[9].Extra["external_account"] != "true" {
		t.Errorf("ModifySnapshotAttribute group=all should set external_account=true")
	}

	// 10: RunInstances GPU type
	if res.Events[10].Extra["instance_type"] != "p4d.24xlarge" {
		t.Errorf("RunInstances instance_type = %q, want p4d.24xlarge", res.Events[10].Extra["instance_type"])
	}
}

func TestStreamingCoverageParityAndInvariants(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// Build 300 records (> batchEvents=256) including 2 undated records and 3 unmapped records.
	const totalMapped = 300
	const totalUndated = 2
	const totalUnmapped = 3

	records := make([]map[string]any, 0, totalMapped+totalUnmapped)
	for i := 0; i < totalMapped; i++ {
		rec := map[string]any{
			"eventVersion": "1.08",
			"userIdentity": map[string]any{
				"type":        "IAMUser",
				"principalId": fmt.Sprintf("AIDAEXAMPLE%06d", i),
				"accountId":   "123456789012",
				"userName":    "stream-user",
			},
			"eventSource":        "s3.amazonaws.com",
			"eventName":          "GetObject",
			"awsRegion":          "us-east-1",
			"sourceIPAddress":    "198.51.100.99",
			"eventID":            fmt.Sprintf("33333333-0000-0000-0000-%012d", i),
			"readOnly":           true,
			"recipientAccountId": "123456789012",
		}
		if i >= totalUndated {
			rec["eventTime"] = "2026-03-10T17:00:00Z"
		}
		records = append(records, rec)
	}
	for i := 0; i < totalUnmapped; i++ {
		records = append(records, map[string]any{"unrelated": i})
	}

	raw, err := json.Marshal(map[string]any{"Records": records})
	if err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(dir, "123456789012_CloudTrail_us-east-1_20260310T1700Z_stream.json.gz")
	if err := os.WriteFile(gzPath, gzipBytes(t, raw), 0o600); err != nil {
		t.Fatal(err)
	}

	var received, undated, batches int
	cov, err := p.ParseStream(context.Background(), gzPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		batches++
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch %d: events(%d) != raw(%d)", batches, len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("batch %d[%d]: source ref mismatch %q vs %q", batches, i, ev.SourceReference, batch.Raw[i].SourceReference)
			}
			if ev.Timestamp.IsZero() {
				undated++
			}
		}
		received += len(batch.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if cov == nil {
		t.Fatal("ParseStream returned nil coverage")
	}
	if batches < 2 {
		t.Errorf("expected multiple batches for %d events, got %d", totalMapped, batches)
	}

	// Verify exact isolate_stream.go invariants.
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
	if emitted != received || emitted < cov.Mapped || cov.Mapped+cov.Unmapped != cov.RecordsRead || cov.Undated != undated {
		t.Fatalf("isolate_stream invariant violation: cov=%+v received=%d undated=%d", cov, received, undated)
	}
	if cov.RecordsFailed != 0 || cov.ChunksFailed != 0 || cov.LimitReached {
		t.Fatalf("unexpected failure/limit flags on clean stream: %+v", cov)
	}
	if cov.Mapped != totalMapped || cov.Unmapped != totalUnmapped || cov.RecordsRead != totalMapped+totalUnmapped || cov.Undated != totalUndated {
		t.Fatalf("unexpected counts: %+v", cov)
	}

	// Verify sink error stops streaming immediately and propagates.
	sinkErr := errors.New("stop early")
	sinkCalls := 0
	_, err = p.ParseStream(context.Background(), gzPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		sinkCalls++
		return sinkErr
	})
	if !errors.Is(err, sinkErr) {
		t.Fatalf("expected sink error propagation, got %v", err)
	}
	if sinkCalls != 1 {
		t.Errorf("expected sink to be called once before stopping, got %d", sinkCalls)
	}

	// Verify empty 0-byte file succeeds with zeroed coverage.
	emptyPath := filepath.Join(dir, "cloudtrail-empty.json")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCov, err := p.ParseStream(context.Background(), emptyPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		t.Fatal("sink should not be called on empty file")
		return nil
	})
	if err != nil || emptyCov == nil || emptyCov.RecordsRead != 0 || emptyCov.Mapped != 0 {
		t.Fatalf("empty file: cov=%+v err=%v", emptyCov, err)
	}
}

func TestActorFallbackPriority(t *testing.T) {
	dir := t.TempDir()
	p := New()

	payload := map[string]any{
		"Records": []map[string]any{
			{
				"eventTime":   "2026-03-10T18:00:00Z",
				"eventSource": "iam.amazonaws.com",
				"eventName":   "ListRoles",
				"userIdentity": map[string]any{
					"type":        "AssumedRole",
					"principalId": "AROAEXAMPLE0010:sess",
					"sessionContext": map[string]any{
						"sessionIssuer": map[string]any{
							"userName": "SessionIssuerRole",
						},
					},
				},
			},
			{
				"eventTime":   "2026-03-10T18:01:00Z",
				"eventSource": "iam.amazonaws.com",
				"eventName":   "GetAccountSummary",
				"userIdentity": map[string]any{
					"type":        "Root",
					"principalId": "123456789012",
				},
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cloudtrail-actors.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Events[0].User != "SessionIssuerRole" {
		t.Errorf("ev0.User = %q, want SessionIssuerRole", res.Events[0].User)
	}
	if res.Events[1].User != "123456789012" {
		t.Errorf("ev1.User = %q, want 123456789012", res.Events[1].User)
	}
	_ = model.Event{}
}
