package gcpaudit

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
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

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestMetadata(t *testing.T) {
	p := New()
	if got := p.Name(); got != "gcpaudit@1" {
		t.Fatalf("Name() = %q, want %q", got, "gcpaudit@1")
	}
	if got := p.ArtifactType(); got != artifactGCPCloudAudit {
		t.Fatalf("ArtifactType() = %q, want %q", got, artifactGCPCloudAudit)
	}
}

func TestDetectFilenames(t *testing.T) {
	p := New()
	positives := []string{
		"cloud/cloudaudit_activity_2026.json",
		"logs/gcp_audit_20260615.jsonl",
		"logs/gcp-audit-export.ndjson",
		"net/gcp_vpc_flows.json.gz",
		"net/gcp-vpc-20260615.jsonl.gz",
		"net/vpc_flows_prod.ndjson.gz",
		"exports/gcp_logs.json",
		`C:\evidence\gcp\CloudAudit_2026.JSON.GZ`,
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"cloud/cloudaudit.csv",
		"cloud/gcp_audit.txt",
		"aws/cloudtrail_2026.json",
		"azure/activitylog.json",
		"ids/suricata_eve.json",
		"m365/ual_export.json",
		"gws/admin_reports.json",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	auditSingle := []byte(`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey"},"resource":{"type":"service_account","labels":{"project_id":"proj-synthetic-001"}},"timestamp":"2026-06-15T12:00:00Z"}`)
	auditEntries := []byte(`{"entries":[{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"logging.googleapis.com","methodName":"google.logging.v2.ConfigServiceV2.DeleteSink"},"timestamp":"2026-06-15T12:01:00Z"}]}`)
	auditArray := []byte("\xef\xbb\xbf" + `[{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"storage.googleapis.com","methodName":"storage.setIamPermissions"},"timestamp":"2026-06-15T12:02:00Z"}]`)
	vpcFlow := []byte(`{"resource":{"type":"gce_subnetwork","labels":{"project_id":"proj-synthetic-001","subnetwork_name":"subnet-app-01"}},"jsonPayload":{"connection":{"src_ip":"192.0.2.10","src_port":51234,"dest_ip":"198.51.100.50","dest_port":443,"protocol":6},"packets_sent":"12","bytes_sent":"1024","reporter":"SRC"},"timestamp":"2026-06-15T12:03:00Z"}`)

	// Build a large gzip payload whose first 512 bytes are truncated mid-stream.
	var bigAudit bytes.Buffer
	bigAudit.WriteString(`{"entries":[`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			bigAudit.WriteByte(',')
		}
		bigAudit.Write(auditSingle)
	}
	bigAudit.WriteString(`]}`)
	gzAuditFull := gzipBytes(t, bigAudit.Bytes())
	gzAuditTrunc := gzAuditFull
	if len(gzAuditTrunc) > parsers.SniffLength {
		gzAuditTrunc = gzAuditTrunc[:parsers.SniffLength]
	}

	gzVPCFull := gzipBytes(t, vpcFlow)
	gzVPCTrunc := gzVPCFull
	if len(gzVPCTrunc) > parsers.SniffLength {
		gzVPCTrunc = gzVPCTrunc[:parsers.SniffLength]
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"audit_single", auditSingle},
		{"audit_entries", auditEntries},
		{"audit_array_bom", auditArray},
		{"vpc_flow", vpcFlow},
		{"gzip_audit_full", gzAuditFull},
		{"gzip_audit_truncated_512", gzAuditTrunc},
		{"gzip_vpc_full", gzVPCFull},
		{"gzip_vpc_truncated_512", gzVPCTrunc},
	}
	for _, tc := range positives {
		if !p.DetectContent(tc.data) {
			t.Errorf("%s: DetectContent = false, want true", tc.name)
		}
		if !p.ConfirmContent(tc.data) {
			t.Errorf("%s: ConfirmContent = false, want true", tc.name)
		}
	}

	negatives := []struct {
		name string
		data []byte
	}{
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-06-15T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}]}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/def","type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration","severity":8.0}`)},
		{"m365_ual", []byte(`{"CreationTime":"2026-06-15T10:00:00Z","Id":"00000000-0000-0000-0000-000000000099","Operation":"New-InboxRule","Workload":"Exchange","UserId":"alice@example.com"}`)},
		{"entra_id", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","resourceId":"/tenants/00000000-0000-0000-0000-000000000001/providers/Microsoft.aadiam","tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","operationName":"Sign-in activity"}]}`)},
		{"azure_activity", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-01","operationName":"Microsoft.Compute/virtualMachines/runCommand/action","category":"Administrative"}]}`)},
		{"google_workspace", []byte(`{"kind":"admin#reports#activity","id":{"time":"2026-06-15T10:00:00.000Z","uniqueQualifier":"12345","applicationName":"admin","customerId":"C00000001"},"actor":{"email":"admin@example.com"},"events":[{"type":"USER_SETTINGS","name":"GRANT_ADMIN_PRIVILEGE"}]}`)},
		{"docker_log", []byte(`{"log":"service started\n","stream":"stdout","time":"2026-06-15T10:00:00.123456Z"}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-06-15T10:00:00.000000+0000","flow_id":12345,"event_type":"flow","src_ip":"192.0.2.10","src_port":51234,"dest_ip":"198.51.100.20","dest_port":443}`)},
		{"velociraptor", []byte(`{"Fqdn":"host.example.com","ClientId":"C.0000000000000001","Artifact":"Linux.Sys.Pslist"}`)},
		{"binary_nul", []byte("{\"protoPayload\":{\"@type\":\"type.googleapis.com/google.cloud.audit.AuditLog\",\x00\"serviceName\":\"iam.googleapis.com\",\"methodName\":\"x\"}}")},
		{"plain_text", []byte("not json at all")},
		{"short_input", []byte("{}")},
	}
	for _, tc := range negatives {
		if p.DetectContent(tc.data) {
			t.Errorf("%s: DetectContent = true, want false", tc.name)
		}
		if p.ConfirmContent(tc.data) {
			t.Errorf("%s: ConfirmContent = true, want false", tc.name)
		}
	}
}

func TestParseFormats(t *testing.T) {
	p := New()

	rec1 := `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"logging.googleapis.com","methodName":"google.logging.v2.ConfigServiceV2.DeleteSink","resourceName":"projects/proj-synthetic-001/sinks/siem-export","authenticationInfo":{"principalEmail":"ops@example.com"},"requestMetadata":{"callerIp":"198.51.100.12","callerSuppliedUserAgent":"gcloud/470.0.0"},"status":{"code":0}},"resource":{"type":"logging_sink","labels":{"project_id":"proj-synthetic-001"}},"timestamp":"2026-06-15T12:00:00.500000Z","logName":"projects/proj-synthetic-001/logs/cloudaudit.googleapis.com%2Factivity"}`
	rec2 := `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"secretmanager.googleapis.com","methodName":"google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion","resourceName":"projects/proj-synthetic-001/secrets/db-cred/versions/1","authenticationInfo":{"principalEmail":"svc-app@proj-synthetic-001.iam.gserviceaccount.com"},"requestMetadata":{"callerIp":"203.0.113.45"}},"receiveTimestamp":"2026-06-15T12:05:00Z","logName":"projects/proj-synthetic-001/logs/cloudaudit.googleapis.com%2Fdata_access"}`

	cases := []struct {
		name string
		file string
		data []byte
	}{
		{"json_array", "cloudaudit_array.json", []byte("[" + rec1 + "," + rec2 + "]")},
		{"entries_wrapper", "gcp_audit_entries.json", []byte(`{"entries":[` + rec1 + `,` + rec2 + `],"nextPageToken":"tok-001"}`)},
		{"ndjson", "gcp-audit.jsonl", []byte(rec1 + "\n" + rec2 + "\n")},
		{"gzip_entries", "cloudaudit.json.gz", gzipBytes(t, []byte(`{"entries":[`+rec1+`,`+rec2+`]}`))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempFile(t, tc.file, tc.data)
			res, err := p.Parse(path)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if len(res.Events) != 2 || len(res.Raw) != 2 {
				t.Fatalf("got %d events / %d raw, want 2/2", len(res.Events), len(res.Raw))
			}

			ev0 := res.Events[0]
			if ev0.EventType != eventGCPAuditEntry {
				t.Errorf("ev0.EventType = %q, want %q", ev0.EventType, eventGCPAuditEntry)
			}
			if ev0.ArtifactType != artifactGCPCloudAudit {
				t.Errorf("ev0.ArtifactType = %q, want %q", ev0.ArtifactType, artifactGCPCloudAudit)
			}
			if ev0.Parser != "gcpaudit@1" {
				t.Errorf("ev0.Parser = %q, want gcpaudit@1", ev0.Parser)
			}
			if ev0.Host != "gcp:proj-synthetic-001" {
				t.Errorf("ev0.Host = %q, want gcp:proj-synthetic-001", ev0.Host)
			}
			if ev0.User != "ops@example.com" {
				t.Errorf("ev0.User = %q, want ops@example.com", ev0.User)
			}
			if ev0.NetworkSource != "198.51.100.12" {
				t.Errorf("ev0.NetworkSource = %q, want 198.51.100.12", ev0.NetworkSource)
			}
			wantTS0 := time.Date(2026, 6, 15, 12, 0, 0, 500000000, time.UTC)
			if !ev0.Timestamp.Equal(wantTS0) {
				t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
			}
			if ev0.Extra["cloud_provider"] != "gcp" ||
				ev0.Extra["service_name"] != "logging.googleapis.com" ||
				ev0.Extra["method_name"] != "google.logging.v2.ConfigServiceV2.DeleteSink" ||
				ev0.Extra["project_id"] != "proj-synthetic-001" ||
				ev0.Extra["resource_name"] != "projects/proj-synthetic-001/sinks/siem-export" ||
				ev0.Extra["resource_type"] != "logging_sink" ||
				ev0.Extra["principal_email"] != "ops@example.com" ||
				ev0.Extra["caller_ip"] != "198.51.100.12" ||
				ev0.Extra["user_agent"] != "gcloud/470.0.0" ||
				ev0.Extra["status_code"] != "0" ||
				ev0.Extra["claim_note"] == "" {
				t.Errorf("unexpected ev0.Extra = %#v", ev0.Extra)
			}

			// Second record verifies logName project extraction and receiveTimestamp fallback.
			ev1 := res.Events[1]
			if ev1.Host != "gcp:proj-synthetic-001" {
				t.Errorf("ev1.Host = %q, want gcp:proj-synthetic-001", ev1.Host)
			}
			if ev1.Extra["project_id"] != "proj-synthetic-001" {
				t.Errorf("ev1.Extra[project_id] = %q, want proj-synthetic-001", ev1.Extra["project_id"])
			}
			if ev1.Extra["secret_resource"] != "projects/proj-synthetic-001/secrets/db-cred/versions/1" {
				t.Errorf("ev1.Extra[secret_resource] = %q", ev1.Extra["secret_resource"])
			}
			wantTS1 := time.Date(2026, 6, 15, 12, 5, 0, 0, time.UTC)
			if !ev1.Timestamp.Equal(wantTS1) {
				t.Errorf("ev1.Timestamp = %v, want %v", ev1.Timestamp, wantTS1)
			}
		})
	}
}

func TestParseCloudAuditForensicScenariosAndRedaction(t *testing.T) {
	p := New()

	// Synthetic secret values that MUST NEVER appear in Event.Extra or RawEvidence.
	const (
		syntheticPrivKeyData = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tU1lOVEhFVElDX0tFWV9NQVRFUklBTF8wMDE="
		syntheticSecretVal   = "SYNTH_SUPER_SECRET_VALUE_999"
		syntheticPayloadData = "U1lOVEhfU0VDUkVUX1BBWUxPQURfREFUQV8wMDI="
		syntheticPassword    = "SynthPass!2026#Test"
		syntheticAccessTok   = "ya29.synthetic_access_token_abcdef123456"
		syntheticRefreshTok  = "1//synthetic_refresh_token_xyz987654"
		syntheticIDTok       = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMtdXNlciJ9.synthetic_sig_value_0001"
		syntheticBearerTok   = "synthetic_bearer_tok_888777"
		syntheticPEMBody     = "SYNTHETIC_PEM_PRIVATE_BODY_XYZ"
	)

	payload := `[
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "cloudresourcemanager.googleapis.com",
	      "methodName": "SetIamPolicy",
	      "resourceName": "projects/proj-synthetic-001",
	      "authenticationInfo": {"principalEmail": "attacker@example.com"},
	      "requestMetadata": {"callerIp": "198.51.100.77", "callerSuppliedUserAgent": "python-requests/2.31.0"},
	      "serviceData": {
	        "@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
	        "policyDelta": {
	          "bindingDeltas": [
	            {"action": "ADD", "role": "roles/owner", "member": "user:backdoor@example.com"},
	            {"action": "ADD", "role": "roles/storage.objectViewer", "member": "allUsers"},
	            {"action": "REMOVE", "role": "roles/viewer", "member": "user:former@example.com"}
	          ],
	          "auditConfigDeltas": [
	            {"action": "REMOVE", "service": "allServices", "logType": "DATA_READ"}
	          ]
	        }
	      },
	      "request": {
	        "resource": "proj-synthetic-001"
	      }
	    },
	    "resource": {"type": "project", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:00:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "iam.googleapis.com",
	      "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
	      "resourceName": "projects/proj-synthetic-001/serviceAccounts/svc-prod@proj-synthetic-001.iam.gserviceaccount.com",
	      "authenticationInfo": {"principalEmail": "admin@example.com"},
	      "requestMetadata": {
	        "callerIp": "203.0.113.10",
	        "callerSuppliedUserAgent": "gcloud/470.0.0 Bearer ` + syntheticBearerTok + `"
	      },
	      "request": {
	        "name": "projects/proj-synthetic-001/serviceAccounts/svc-prod@proj-synthetic-001.iam.gserviceaccount.com",
	        "privateKeyData": "` + syntheticPrivKeyData + `",
	        "secret": "` + syntheticSecretVal + `",
	        "password": "` + syntheticPassword + `",
	        "accessToken": "` + syntheticAccessTok + `",
	        "refreshToken": "` + syntheticRefreshTok + `",
	        "idToken": "` + syntheticIDTok + `",
	        "authorization": "Bearer ` + syntheticBearerTok + `",
	        "payload": {"data": "` + syntheticPayloadData + `"},
	        "note": "inline jwt ` + syntheticIDTok + ` and pem -----BEGIN PRIVATE KEY-----\n` + syntheticPEMBody + `\n-----END PRIVATE KEY-----"
	      },
	      "response": {
	        "name": "projects/proj-synthetic-001/serviceAccounts/svc-prod@proj-synthetic-001.iam.gserviceaccount.com/keys/key-001",
	        "privateKeyData": "` + syntheticPrivKeyData + `"
	      }
	    },
	    "resource": {"type": "service_account", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:05:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "storage.googleapis.com",
	      "methodName": "storage.setIamPermissions",
	      "resourceName": "projects/_/buckets/synth-bucket-001",
	      "authenticationInfo": {"principalEmail": "ops@example.com"},
	      "requestMetadata": {"callerIp": "192.0.2.50"},
	      "request": {
	        "updateMask": "bindings,auditConfigs",
	        "policy": {
	          "bindings": [
	            {"role": "roles/storage.objectViewer", "members": ["allAuthenticatedUsers", "user:reader@example.com"]}
	          ],
	          "auditConfigs": []
	        }
	      }
	    },
	    "resource": {"type": "gcs_bucket", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:10:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "compute.googleapis.com",
	      "methodName": "v1.compute.instances.setMetadata",
	      "resourceName": "projects/proj-synthetic-001/zones/us-central1-a/instances/vm-web-01",
	      "authenticationInfo": {"principalEmail": "admin@example.com"},
	      "requestMetadata": {"callerIp": "198.51.100.25"},
	      "request": {
	        "metadata": {
	          "items": [
	            {"key": "ssh-keys", "value": "ubuntu:ssh-rsa AAAAB3NzaC1syntheticKey user@example.com"},
	            {"key": "startup-script", "value": "#!/bin/bash\necho hello"}
	          ]
	        }
	      }
	    },
	    "resource": {"type": "gce_instance", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:15:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "compute.googleapis.com",
	      "methodName": "v1.compute.projects.setCommonInstanceMetadata",
	      "resourceName": "projects/proj-synthetic-001",
	      "authenticationInfo": {"principalEmail": "admin@example.com"},
	      "requestMetadata": {"callerIp": "198.51.100.26"},
	      "status": {"code": 7, "message": "Permission denied"},
	      "request": {
	        "items": [
	          {"key": "ssh-keys", "value": "root:ssh-ed25519 AAAAC3synthetic"},
	          {"key": "enable-oslogin", "value": "FALSE"}
	        ]
	      }
	    },
	    "resource": {"type": "gce_project", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:20:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "secretmanager.googleapis.com",
	      "methodName": "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
	      "resourceName": "projects/proj-synthetic-001/secrets/api-signing-key/versions/latest",
	      "authenticationInfo": {"principalEmail": "svc-worker@proj-synthetic-001.iam.gserviceaccount.com"},
	      "requestMetadata": {"callerIp": "192.0.2.99"},
	      "response": {
	        "name": "projects/proj-synthetic-001/secrets/api-signing-key/versions/3",
	        "payload": {"data": "` + syntheticPayloadData + `"}
	      }
	    },
	    "resource": {"type": "audited_resource", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:25:00Z"
	  },
	  {
	    "protoPayload": {
	      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
	      "serviceName": "logging.googleapis.com",
	      "methodName": "google.logging.v2.ConfigServiceV2.DeleteSink",
	      "resourceName": "projects/proj-synthetic-001/sinks/central-audit-sink",
	      "authenticationInfo": {"principalEmail": "attacker@example.com"},
	      "requestMetadata": {"callerIp": "203.0.113.88"}
	    },
	    "resource": {"type": "logging_sink", "labels": {"project_id": "proj-synthetic-001"}},
	    "timestamp": "2026-06-15T13:30:00Z"
	  }
	]`

	path := writeTempFile(t, "cloudaudit_scenarios.json", []byte(payload))
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 7 || len(res.Raw) != 7 {
		t.Fatalf("got %d events / %d raw, want 7/7", len(res.Events), len(res.Raw))
	}

	// Event 0: SetIamPolicy with bindingDeltas + auditConfigDeltas REMOVE
	ev0 := res.Events[0]
	if ev0.Extra["iam_roles_added"] != "roles/owner,roles/storage.objectViewer" {
		t.Errorf("ev0 iam_roles_added = %q", ev0.Extra["iam_roles_added"])
	}
	if ev0.Extra["iam_members_added"] != "user:backdoor@example.com,allUsers" {
		t.Errorf("ev0 iam_members_added = %q", ev0.Extra["iam_members_added"])
	}
	if ev0.Extra["public_access"] != "true" {
		t.Errorf("ev0 public_access = %q, want true", ev0.Extra["public_access"])
	}
	if ev0.Extra["audit_config_removed"] != "true" {
		t.Errorf("ev0 audit_config_removed = %q, want true", ev0.Extra["audit_config_removed"])
	}

	// Event 1: CreateServiceAccountKey — verify zero secret leakage in BOTH Event.Extra and RawEvidence!
	ev1 := res.Events[1]
	raw1 := res.Raw[1].Raw
	secrets := []string{
		syntheticPrivKeyData,
		syntheticSecretVal,
		syntheticPayloadData,
		syntheticPassword,
		syntheticAccessTok,
		syntheticRefreshTok,
		syntheticIDTok,
		syntheticBearerTok,
		syntheticPEMBody,
	}
	for _, sec := range secrets {
		if strings.Contains(raw1, sec) {
			t.Errorf("SECRET LEAKED in RawEvidence[1]: %q found in %s", sec, raw1)
		}
		for k, v := range ev1.Extra {
			if strings.Contains(v, sec) {
				t.Errorf("SECRET LEAKED in Event[1].Extra[%q]: %q found in %s", k, sec, v)
			}
		}
	}
	if !strings.Contains(ev1.Extra["request_summary"], "[REDACTED]") {
		t.Errorf("ev1 request_summary should contain [REDACTED], got %q", ev1.Extra["request_summary"])
	}
	if len(ev1.Extra["request_summary"]) > maxRequestSummaryLen {
		t.Errorf("ev1 request_summary len = %d > %d", len(ev1.Extra["request_summary"]), maxRequestSummaryLen)
	}

	// Event 2: storage.setIamPermissions with request.policy.bindings + updateMask auditConfigs empty
	ev2 := res.Events[2]
	if ev2.Extra["iam_roles_added"] != "roles/storage.objectViewer" {
		t.Errorf("ev2 iam_roles_added = %q", ev2.Extra["iam_roles_added"])
	}
	if ev2.Extra["iam_members_added"] != "allAuthenticatedUsers,user:reader@example.com" {
		t.Errorf("ev2 iam_members_added = %q", ev2.Extra["iam_members_added"])
	}
	if ev2.Extra["public_access"] != "true" {
		t.Errorf("ev2 public_access = %q, want true", ev2.Extra["public_access"])
	}
	if ev2.Extra["audit_config_removed"] != "true" {
		t.Errorf("ev2 audit_config_removed = %q, want true", ev2.Extra["audit_config_removed"])
	}

	// Event 3: compute instances.setMetadata
	ev3 := res.Events[3]
	if ev3.Extra["metadata_keys"] != "ssh-keys,startup-script" {
		t.Errorf("ev3 metadata_keys = %q, want ssh-keys,startup-script", ev3.Extra["metadata_keys"])
	}

	// Event 4: compute projects.setCommonInstanceMetadata + error status
	ev4 := res.Events[4]
	if ev4.Extra["metadata_keys"] != "ssh-keys,enable-oslogin" {
		t.Errorf("ev4 metadata_keys = %q, want ssh-keys,enable-oslogin", ev4.Extra["metadata_keys"])
	}
	if ev4.Extra["status_code"] != "7" || ev4.Extra["status_message"] != "Permission denied" {
		t.Errorf("ev4 status = (%q, %q), want (7, Permission denied)", ev4.Extra["status_code"], ev4.Extra["status_message"])
	}

	// Event 5: AccessSecretVersion — verify secret_resource and payload.data redaction
	ev5 := res.Events[5]
	if ev5.Extra["secret_resource"] != "projects/proj-synthetic-001/secrets/api-signing-key/versions/latest" {
		t.Errorf("ev5 secret_resource = %q", ev5.Extra["secret_resource"])
	}
	if strings.Contains(res.Raw[5].Raw, syntheticPayloadData) {
		t.Errorf("SECRET LEAKED in RawEvidence[5]: payload.data was not redacted: %s", res.Raw[5].Raw)
	}

	// Event 6: DeleteSink
	ev6 := res.Events[6]
	if ev6.Extra["service_name"] != "logging.googleapis.com" ||
		ev6.Extra["method_name"] != "google.logging.v2.ConfigServiceV2.DeleteSink" ||
		ev6.Extra["resource_name"] != "projects/proj-synthetic-001/sinks/central-audit-sink" {
		t.Errorf("ev6 unexpected fields: %#v", ev6.Extra)
	}
}

func TestParseVPCFlowLogs(t *testing.T) {
	p := New()

	ndjson := strings.Join([]string{
		`{"resource":{"type":"gce_subnetwork","labels":{"project_id":"proj-synthetic-001","subnetwork_name":"subnet-web-01","location":"us-central1-a"}},"jsonPayload":{"connection":{"src_ip":"192.0.2.10","src_port":51234,"dest_ip":"198.51.100.50","dest_port":443,"protocol":6},"src_vpc":{"project_id":"proj-synthetic-001","vpc_name":"vpc-prod","subnetwork_name":"subnet-web-01"},"packets_sent":"24","bytes_sent":"18432","reporter":"SRC","start_time":"2026-06-15T14:00:00.100000Z"},"timestamp":"2026-06-15T14:00:05Z"}`,
		`{"resource":{"type":"gce_subnetwork","labels":{"project_id":"proj-synthetic-001","subnetwork_name":"subnet-dns-01"}},"jsonPayload":{"connection":{"src_ip":"192.0.2.15","src_port":54001,"dest_ip":"203.0.113.53","dest_port":53,"protocol":17},"dest_vpc":{"project_id":"proj-synthetic-001","vpc_name":"vpc-shared","subnetwork_name":"subnet-dns-01"},"packets_sent":"2","bytes_sent":"180","reporter":"DEST"},"timestamp":"2026-06-15T14:01:00Z"}`,
		`{"resource":{"type":"gce_subnetwork","labels":{"project_id":"proj-synthetic-001","subnetwork_name":"subnet-mgmt-01"}},"jsonPayload":{"connection":{"src_ip":"2001:db8::10","src_port":0,"dest_ip":"2001:db8::20","dest_port":0,"protocol":1},"src_vpc":{"vpc_name":"vpc-mgmt"},"packets_sent":"4","bytes_sent":"336","reporter":"SRC"},"timestamp":"2026-06-15T14:02:00Z"}`,
	}, "\n")

	path := writeTempFile(t, "gcp_vpc_flows.jsonl.gz", gzipBytes(t, []byte(ndjson)))
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3/3", len(res.Events), len(res.Raw))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventNetworkConnection {
		t.Errorf("ev0.EventType = %q, want %q", ev0.EventType, model.EventNetworkConnection)
	}
	if ev0.ArtifactType != artifactGCPCloudAudit || ev0.Parser != "gcpaudit@1" {
		t.Errorf("ev0 provenance = (%q, %q)", ev0.ArtifactType, ev0.Parser)
	}
	if ev0.Host != "gcp:proj-synthetic-001" {
		t.Errorf("ev0.Host = %q, want gcp:proj-synthetic-001", ev0.Host)
	}
	if ev0.NetworkSource != "192.0.2.10:51234" || ev0.NetworkDest != "198.51.100.50:443" || ev0.NetworkDestPort != 443 {
		t.Errorf("ev0 endpoints = (%q -> %q, port %d)", ev0.NetworkSource, ev0.NetworkDest, ev0.NetworkDestPort)
	}
	wantTS0 := time.Date(2026, 6, 15, 14, 0, 0, 100000000, time.UTC)
	if !ev0.Timestamp.Equal(wantTS0) {
		t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
	}
	if ev0.Extra["cloud_provider"] != "gcp" ||
		ev0.Extra["project_id"] != "proj-synthetic-001" ||
		ev0.Extra["subnetwork_name"] != "subnet-web-01" ||
		ev0.Extra["vpc_name"] != "vpc-prod" ||
		ev0.Extra["protocol"] != "TCP" ||
		ev0.Extra["packets"] != "24" ||
		ev0.Extra["bytes"] != "18432" ||
		ev0.Extra["reporter"] != "SRC" ||
		ev0.Extra["claim_note"] == "" {
		t.Errorf("ev0.Extra unexpected: %#v", ev0.Extra)
	}

	ev1 := res.Events[1]
	if ev1.Extra["protocol"] != "UDP" || ev1.Extra["vpc_name"] != "vpc-shared" || ev1.Extra["reporter"] != "DEST" {
		t.Errorf("ev1.Extra unexpected: %#v", ev1.Extra)
	}
	if ev1.NetworkDestPort != 53 {
		t.Errorf("ev1.NetworkDestPort = %d, want 53", ev1.NetworkDestPort)
	}

	ev2 := res.Events[2]
	if ev2.Extra["protocol"] != "ICMP" {
		t.Errorf("ev2.Extra[protocol] = %q, want ICMP", ev2.Extra["protocol"])
	}
	if ev2.NetworkSource != "[2001:db8::10]:0" || ev2.NetworkDest != "[2001:db8::20]:0" {
		t.Errorf("ev2 IPv6 endpoints = (%q, %q)", ev2.NetworkSource, ev2.NetworkDest)
	}
}

func TestStreamingCoverageInvariants(t *testing.T) {
	p := New()

	// 5 total records: 2 Cloud Audit (1 dated, 1 undated), 1 VPC Flow (dated), 2 unmapped.
	mixedNDJSON := strings.Join([]string{
		`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"SetIamPolicy"},"resource":{"type":"project","labels":{"project_id":"proj-synthetic-001"}},"timestamp":"2026-06-15T15:00:00Z"}`,
		`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"CreateRole"},"resource":{"type":"project","labels":{"project_id":"proj-synthetic-001"}}}`,
		`{"resource":{"type":"gce_subnetwork","labels":{"project_id":"proj-synthetic-001","subnetwork_name":"subnet-01"}},"jsonPayload":{"connection":{"src_ip":"192.0.2.1","src_port":12345,"dest_ip":"198.51.100.1","dest_port":443,"protocol":6},"packets_sent":"5","bytes_sent":"512","reporter":"SRC"},"timestamp":"2026-06-15T15:01:00Z"}`,
		`{"textPayload":"plain container stdout line","resource":{"type":"k8s_container"},"timestamp":"2026-06-15T15:02:00Z"}`,
		`{}`,
	}, "\n")

	path := writeTempFile(t, "gcp_mixed.jsonl", []byte(mixedNDJSON))

	received := 0
	undated := 0
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Errorf("batch event/raw mismatch: %d vs %d", len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Errorf("source ref mismatch at %d: %q vs %q", i, ev.SourceReference, batch.Raw[i].SourceReference)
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
	if cov == nil || cov.EmittedEvents == nil {
		t.Fatalf("expected non-nil coverage and EmittedEvents")
	}

	emitted := *cov.EmittedEvents
	if emitted != received {
		t.Errorf("emitted (%d) != received (%d)", emitted, received)
	}
	if emitted < cov.Mapped {
		t.Errorf("emitted (%d) < cov.Mapped (%d)", emitted, cov.Mapped)
	}
	if cov.Mapped+cov.Unmapped != cov.RecordsRead {
		t.Errorf("Mapped (%d) + Unmapped (%d) != RecordsRead (%d)", cov.Mapped, cov.Unmapped, cov.RecordsRead)
	}
	if cov.Undated != undated {
		t.Errorf("cov.Undated (%d) != undated (%d)", cov.Undated, undated)
	}
	if cov.RecordsRead != 5 || cov.Mapped != 3 || cov.Unmapped != 2 || cov.Undated != 1 {
		t.Errorf("unexpected coverage counts: %+v", *cov)
	}
}

func TestStreamEdgeCases(t *testing.T) {
	p := New()

	// Empty file.
	emptyPath := writeTempFile(t, "gcp_empty.json", nil)
	cov, err := p.ParseStream(context.Background(), emptyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("sink should not be called on empty file")
		return nil
	})
	if err != nil {
		t.Fatalf("empty file error: %v", err)
	}
	if cov == nil || cov.EmittedEvents == nil || *cov.EmittedEvents != 0 || cov.RecordsRead != 0 {
		t.Fatalf("unexpected empty coverage: %+v", cov)
	}

	// Sink error propagation.
	var lines bytes.Buffer
	for i := 0; i < 300; i++ {
		lines.WriteString(`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"ListRoles"},"resource":{"type":"project","labels":{"project_id":"proj-synthetic-001"}},"timestamp":"2026-06-15T16:00:00Z"}` + "\n")
	}
	manyPath := writeTempFile(t, "gcp_many.jsonl", lines.Bytes())
	sinkErr := errors.New("stop now")
	cov, err = p.ParseStream(context.Background(), manyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return sinkErr
	})
	if !errors.Is(err, sinkErr) {
		t.Fatalf("got err %v, want %v", err, sinkErr)
	}
	if cov == nil || cov.RecordsRead == 300 {
		t.Fatalf("expected early stop on sink error, got RecordsRead=%v", cov)
	}

	// Context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.ParseStream(ctx, manyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got err %v, want context.Canceled", err)
	}

	// Corrupt JSON.
	badPath := writeTempFile(t, "gcp_bad.json", []byte(`{"entries":[{"protoPayload":`))
	cov, err = p.ParseStream(context.Background(), badPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
	if cov == nil || cov.RecordsFailed == 0 {
		t.Fatalf("expected RecordsFailed > 0, got %+v", cov)
	}
}
