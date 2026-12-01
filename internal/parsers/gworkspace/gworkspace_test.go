package gworkspace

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

// assertStreamInvariants checks the exact coverage invariants enforced by
// internal/ingest/isolate_stream.go.
func assertStreamInvariants(t *testing.T, cov *model.ParseCoverage, events []model.Event, raw []model.RawEvidence) {
	t.Helper()
	if cov == nil {
		t.Fatal("coverage is nil")
	}
	if len(events) != len(raw) {
		t.Fatalf("events (%d) != raw (%d)", len(events), len(raw))
	}
	undated := 0
	seenRefs := make(map[string]struct{}, len(events))
	for i, e := range events {
		if e.SourceReference == "" {
			t.Errorf("event[%d] has empty SourceReference", i)
		}
		if e.SourceReference != raw[i].SourceReference {
			t.Errorf("event[%d] SourceReference %q != raw[%d] %q", i, e.SourceReference, i, raw[i].SourceReference)
		}
		if _, dup := seenRefs[e.SourceReference]; dup {
			t.Errorf("duplicate SourceReference %q", e.SourceReference)
		}
		seenRefs[e.SourceReference] = struct{}{}
		if e.Timestamp.IsZero() {
			undated++
		}
	}
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
	if emitted != len(events) ||
		(emitted > 0 && cov.Mapped == 0) ||
		emitted < cov.Mapped ||
		cov.RecordsRead < 0 ||
		cov.Mapped < 0 ||
		cov.Unmapped < 0 ||
		cov.Mapped > cov.RecordsRead ||
		cov.Unmapped != cov.RecordsRead-cov.Mapped ||
		cov.Undated != undated {
		t.Fatalf("stream coverage invariant violated: cov=%+v emitted=%d received=%d undated=%d", cov, emitted, len(events), undated)
	}
}

func TestDetectFilenames(t *testing.T) {
	p := New()
	if p.Name() != "gworkspace@1" {
		t.Fatalf("Name() = %q, want gworkspace@1", p.Name())
	}
	if p.ArtifactType() != model.ArtifactGoogleWorkspace {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), model.ArtifactGoogleWorkspace)
	}

	pos := []string{
		"cloud/google_workspace_audit.json",
		"cloud/gws_login_2026.jsonl",
		"cloud/gsuite_admin.ndjson",
		"exports/reports_activity_20260615.json.gz",
		"exports/drive_audit_export.jsonl.gz",
		"exports/token_audit.json",
		"exports/admin_audit_logs.ndjson.gz",
	}
	for _, rel := range pos {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	neg := []string{
		"cloud/workspace_audit.csv",
		"cloud/gws_notes.txt",
		"aws/cloudtrail.json",
		"gcp/cloudaudit.json",
		"azure/activitylog.json",
		"ids/eve.json",
		"m365/ual.json",
	}
	for _, rel := range neg {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	itemsDoc := []byte(`{"kind":"admin#reports#activities","etag":"\"abc\"","items":[{"kind":"admin#reports#activity","id":{"time":"2026-06-15T12:00:00.000Z","uniqueQualifier":"1001","applicationName":"drive","customerId":"C00synthetic1"},"actor":{"email":"alice@example.com","profileId":"100001"},"ipAddress":"198.51.100.10","events":[{"type":"access","name":"download"}]}]}`)
	ndjsonDoc := []byte(`{"kind":"admin#reports#activity","id":{"time":"2026-06-15T12:05:00Z","applicationName":"token","customerId":"C00synthetic1"},"actor":{"email":"bob@example.com"},"ipAddress":"203.0.113.5","events":[{"type":"authorize","name":"authorize"}]}` + "\n")
	arrayDoc := []byte(`[{"kind":"admin#reports#activity","id":{"time":"2026-06-15T12:10:00Z","applicationName":"admin","customerId":"C00synthetic1"},"actor":{"email":"admin@example.com"},"events":[{"type":"DELEGATED_ADMIN_SETTINGS","name":"GRANT_ADMIN_PRIVILEGE"}]}]`)
	bomDoc := append([]byte{0xef, 0xbb, 0xbf}, ndjsonDoc...)
	gzDoc := gzipBytes(t, itemsDoc)
	truncatedGZ := gzDoc
	if len(truncatedGZ) > parsers.SniffLength {
		truncatedGZ = truncatedGZ[:parsers.SniffLength]
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"items_wrapper", itemsDoc},
		{"ndjson", ndjsonDoc},
		{"json_array", arrayDoc},
		{"utf8_bom", bomDoc},
		{"gzip_full", gzDoc},
		{"gzip_truncated_512", truncatedGZ},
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
		{"gcp_cloud_audit", []byte(`{"insertId":"abc123","logName":"projects/proj-synth/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey","authenticationInfo":{"principalEmail":"admin@example.com"}},"timestamp":"2026-06-15T12:00:00Z"}`)},
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-06-15T12:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}]}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/def","type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","severity":8.0}`)},
		{"m365_ual", []byte(`{"RecordType":1,"CreationTime":"2026-06-15T12:00:00Z","Operation":"New-InboxRule","Workload":"Exchange","OrganizationId":"00000000-0000-0000-0000-000000000001","UserId":"alice@example.com"}`)},
		{"entra_id", []byte(`{"records":[{"time":"2026-06-15T12:00:00Z","resourceId":"/tenants/00000000-0000-0000-0000-000000000001/providers/Microsoft.aadiam","category":"SignInLogs","operationName":"Sign-in activity","properties":{"userPrincipalName":"alice@example.com"}}]}`)},
		{"azure_activity", []byte(`{"records":[{"time":"2026-06-15T12:00:00Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-synth/providers/Microsoft.Compute/virtualMachines/vm-01","operationName":"Microsoft.Compute/virtualMachines/runCommand/action","category":"Administrative"}]}`)},
		{"docker_log", []byte(`{"log":"server started\n","stream":"stdout","time":"2026-06-15T12:00:00.000000Z"}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-06-15T12:00:00.000000+0000","flow_id":99999,"event_type":"alert","src_ip":"198.51.100.10","dest_ip":"203.0.113.20"}`)},
		{"velociraptor", []byte(`{"Fqdn":"host.example.com","ClientId":"C.0000000000000001","Artifact":"Linux.Sys.Pslist"}`)},
		{"missing_kind", []byte(`{"id":{"applicationName":"drive"},"actor":{"email":"alice@example.com"}}`)},
		{"missing_actor", []byte(`{"kind":"admin#reports#activity","id":{"applicationName":"drive"}}`)},
		{"binary_nul", []byte("{\"kind\":\"admin#reports#activity\",\"applicationName\":\"drive\",\x00\"actor\":{}}")},
		{"plain_text", []byte("not json at all")},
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

func TestParseItemsOAuthDriveAdminLogin(t *testing.T) {
	payload := `{
  "kind": "admin#reports#activities",
  "etag": "\"etag-synth-1\"",
  "items": [
    {
      "kind": "admin#reports#activity",
      "id": {
        "time": "2026-06-15T14:00:00.123Z",
        "uniqueQualifier": "-1000000000000000001",
        "applicationName": "token",
        "customerId": "C00synthetic1"
      },
      "actor": {
        "callerType": "USER",
        "email": "alice@example.com",
        "profileId": "100000000000000000001"
      },
      "ownerDomain": "example.com",
      "ipAddress": "198.51.100.25",
      "events": [
        {
          "type": "auth",
          "name": "authorize",
          "parameters": [
            {"name": "client_id", "value": "1234567890-synth.apps.googleusercontent.com"},
            {"name": "app_name", "value": "Synthetic Mail Sync"},
            {"name": "scope", "multiValue": ["https://mail.google.com/", "https://www.googleapis.com/auth/drive.readonly"]}
          ]
        }
      ]
    },
    {
      "kind": "admin#reports#activity",
      "id": {
        "time": "2026-06-15T14:05:00Z",
        "uniqueQualifier": "-1000000000000000002",
        "applicationName": "drive",
        "customerId": "C00synthetic1"
      },
      "actor": {
        "email": "alice@example.com",
        "profileId": "100000000000000000001"
      },
      "ipAddress": "198.51.100.25",
      "events": [
        {
          "type": "acl_change",
          "name": "change_document_visibility",
          "parameters": [
            {"name": "doc_id", "value": "1AbCdEfGhIjKlMnOpQrStUvWxYz"},
            {"name": "doc_title", "value": "Finance Forecast 2026.xlsx"},
            {"name": "visibility", "value": "people_with_link"},
            {"name": "visibility_change", "value": "external"},
            {"name": "target_user", "value": "contractor@external.example.net"}
          ]
        },
        {
          "type": "access",
          "name": "download",
          "parameters": [
            {"name": "doc_id", "value": "1AbCdEfGhIjKlMnOpQrStUvWxYz"},
            {"name": "doc_title", "value": "Finance Forecast 2026.xlsx"},
            {"name": "visibility_change", "value": "shared_externally"}
          ]
        }
      ]
    },
    {
      "kind": "admin#reports#activity",
      "id": {
        "time": "2026-06-15T14:10:00Z",
        "uniqueQualifier": "-1000000000000000003",
        "applicationName": "admin",
        "customerId": "C00synthetic1"
      },
      "actor": {
        "email": "superadmin@example.com"
      },
      "ipAddress": "203.0.113.42",
      "events": [
        {
          "type": "DELEGATED_ADMIN_SETTINGS",
          "name": "GRANT_ADMIN_PRIVILEGE",
          "parameters": [
            {"name": "USER_EMAIL", "value": "bob@example.com"},
            {"name": "ROLE_NAME", "value": "_SEED_ADMIN_ROLE"}
          ]
        }
      ]
    },
    {
      "kind": "admin#reports#activity",
      "id": {
        "time": "2026-06-15T14:15:00Z",
        "uniqueQualifier": "-1000000000000000004",
        "applicationName": "login",
        "customerId": "C00synthetic1"
      },
      "actor": {
        "email": "alice@example.com"
      },
      "ipAddress": "203.0.113.99",
      "events": [
        {
          "type": "login",
          "name": "login_failure",
          "parameters": [
            {"name": "login_type", "value": "google_password"},
            {"name": "is_suspicious", "boolValue": true},
            {"name": "login_challenge_status", "intValue": "2"}
          ]
        }
      ]
    }
  ]
}`

	path := writeTempFile(t, "reports_activity.json", []byte(payload))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)

	if res.Coverage.RecordsRead != 4 || res.Coverage.Mapped != 4 || res.Coverage.Unmapped != 0 {
		t.Fatalf("unexpected coverage counts: %+v", res.Coverage)
	}
	if res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != 5 {
		t.Fatalf("EmittedEvents = %v, want 5", res.Coverage.EmittedEvents)
	}
	if len(res.Events) != 5 {
		t.Fatalf("len(Events) = %d, want 5", len(res.Events))
	}

	checkExtra := func(ev model.Event, k, want string) {
		t.Helper()
		if got := ev.Extra[k]; got != want {
			t.Errorf("event %s Extra[%q] = %q, want %q", ev.SourceReference, k, got, want)
		}
	}

	// Event 0: OAuth token authorize
	ev0 := res.Events[0]
	wantTS0, _ := time.Parse(time.RFC3339Nano, "2026-06-15T14:00:00.123Z")
	if !ev0.Timestamp.Equal(wantTS0) {
		t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
	}
	if ev0.Host != "gworkspace:C00synthetic1" || ev0.User != "alice@example.com" || ev0.NetworkSource != "198.51.100.25" {
		t.Errorf("ev0 identity mismatch: host=%q user=%q src=%q", ev0.Host, ev0.User, ev0.NetworkSource)
	}
	if ev0.EventType != model.EventGWorkspaceEntry || ev0.ArtifactType != model.ArtifactGoogleWorkspace || ev0.Parser != "gworkspace@1" {
		t.Errorf("ev0 type/parser mismatch: %+v", ev0)
	}
	checkExtra(ev0, "cloud_provider", "google_workspace")
	checkExtra(ev0, "application_name", "token")
	checkExtra(ev0, "event_name", "authorize")
	checkExtra(ev0, "event_type", "auth")
	checkExtra(ev0, "actor_email", "alice@example.com")
	checkExtra(ev0, "caller_ip", "198.51.100.25")
	checkExtra(ev0, "customer_id", "C00synthetic1")
	checkExtra(ev0, "app_name", "Synthetic Mail Sync")
	checkExtra(ev0, "client_id", "1234567890-synth.apps.googleusercontent.com")
	checkExtra(ev0, "oauth_scopes", "https://mail.google.com/,https://www.googleapis.com/auth/drive.readonly")
	if ev0.Extra["claim_note"] == "" {
		t.Error("ev0.Extra[claim_note] is empty")
	}

	// Event 1 & 2: Drive activity expanded into 2 sub-events
	ev1 := res.Events[1]
	checkExtra(ev1, "application_name", "drive")
	checkExtra(ev1, "event_name", "change_document_visibility")
	checkExtra(ev1, "event_type", "acl_change")
	checkExtra(ev1, "doc_id", "1AbCdEfGhIjKlMnOpQrStUvWxYz")
	checkExtra(ev1, "doc_title", "Finance Forecast 2026.xlsx")
	checkExtra(ev1, "visibility", "people_with_link")
	checkExtra(ev1, "target_user", "contractor@external.example.net")

	ev2 := res.Events[2]
	checkExtra(ev2, "application_name", "drive")
	checkExtra(ev2, "event_name", "download")
	checkExtra(ev2, "doc_title", "Finance Forecast 2026.xlsx")
	checkExtra(ev2, "visibility", "shared_externally")

	// Event 3: Admin GRANT_ADMIN_PRIVILEGE with USER_EMAIL mapped to target_user
	ev3 := res.Events[3]
	checkExtra(ev3, "application_name", "admin")
	checkExtra(ev3, "event_name", "GRANT_ADMIN_PRIVILEGE")
	checkExtra(ev3, "target_user", "bob@example.com")
	if !strings.Contains(ev3.Extra["params_summary"], "ROLE_NAME=_SEED_ADMIN_ROLE") {
		t.Errorf("ev3 params_summary missing ROLE_NAME: %q", ev3.Extra["params_summary"])
	}

	// Event 4: Login failure with boolValue & intValue in params_summary
	ev4 := res.Events[4]
	checkExtra(ev4, "application_name", "login")
	checkExtra(ev4, "event_name", "login_failure")
	if !strings.Contains(ev4.Extra["params_summary"], "is_suspicious=true") {
		t.Errorf("ev4 params_summary missing is_suspicious=true: %q", ev4.Extra["params_summary"])
	}
	if !strings.Contains(ev4.Extra["params_summary"], "login_challenge_status=2") {
		t.Errorf("ev4 params_summary missing login_challenge_status=2: %q", ev4.Extra["params_summary"])
	}
}

func TestParseNDJSONAndGzipAndMultiEventCoverageInvariants(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"kind":"admin#reports#activity","id":{"time":"2026-06-15T15:00:00Z","applicationName":"drive","customerId":"C00synthetic1"},"actor":{"email":"carol@example.com"},"ipAddress":"198.51.100.77","events":[{"type":"access","name":"view","parameters":[{"name":"doc_id","value":"d1"}]},{"type":"access","name":"download","parameters":[{"name":"doc_id","value":"d1"}]},{"type":"acl_change","name":"change_user_access","parameters":[{"name":"doc_id","value":"d1"},{"name":"target_user","value":"outsider@external.example.net"}]}]}`,
		`{"kind":"admin#reports#activity","id":{"applicationName":"gmail"},"actor":{"email":"dave@example.com"},"ipAddress":"203.0.113.10","events":[{"type":"mail_delegation","name":"add_delegate","parameters":[{"name":"target_user","value":"delegate@example.com"}]}]}`,
		`{"kind":"admin#reports#activity","id":{"time":"2026-06-15T15:05:00Z","applicationName":"groups","customerId":"C00synthetic1"},"actor":{"email":"eve@example.com"},"events":[]}`,
	}, "\n") + "\n"

	plainPath := writeTempFile(t, "gws_audit.ndjson", []byte(ndjson))
	gzPath := writeTempFile(t, "gws_audit.jsonl.gz", gzipBytes(t, []byte(ndjson)))

	for _, tc := range []struct {
		name string
		path string
	}{
		{"ndjson", plainPath},
		{"gzip_ndjson", gzPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := New().Parse(tc.path)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)

			if res.Coverage.RecordsRead != 3 {
				t.Errorf("RecordsRead = %d, want 3", res.Coverage.RecordsRead)
			}
			if res.Coverage.Mapped != 2 {
				t.Errorf("Mapped = %d, want 2", res.Coverage.Mapped)
			}
			if res.Coverage.Unmapped != 1 {
				t.Errorf("Unmapped = %d, want 1", res.Coverage.Unmapped)
			}
			if res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != 4 {
				t.Errorf("EmittedEvents = %v, want 4", res.Coverage.EmittedEvents)
			}
			if res.Coverage.Undated != 1 {
				t.Errorf("Undated = %d, want 1", res.Coverage.Undated)
			}
			// Record 2 has no customerId -> host defaults to "gworkspace"
			if res.Events[3].Host != "gworkspace" {
				t.Errorf("undated gmail event Host = %q, want gworkspace", res.Events[3].Host)
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	secrets := []string{
		"ya29.a0SyntheticOAuthAccessToken99999",
		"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8",
		"SuperSecretPasswordValue777!",
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SyntheticSignature999",
		"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk",
		"BearerTokenSecretValue555",
	}

	payload := `{
  "kind": "admin#reports#activities",
  "items": [
    {
      "kind": "admin#reports#activity",
      "id": {
        "time": "2026-06-15T16:00:00Z",
        "applicationName": "token",
        "customerId": "C00synthetic1"
      },
      "actor": {
        "email": "alice@example.com"
      },
      "ipAddress": "198.51.100.88",
      "access_token": "ya29.a0SyntheticOAuthAccessToken99999",
      "events": [
        {
          "type": "auth",
          "name": "authorize",
          "parameters": [
            {"name": "app_name", "value": "SyncApp Bearer BearerTokenSecretValue555"},
            {"name": "client_secret", "value": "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8"},
            {"name": "password", "value": "SuperSecretPasswordValue777!"},
            {"name": "doc_title", "value": "token=ya29.a0SyntheticOAuthAccessToken99999 jwt=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SyntheticSignature999"},
            {"name": "notes", "value": "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk\n-----END PRIVATE KEY-----"}
          ]
        }
      ]
    }
  ]
}`

	path := writeTempFile(t, "token_audit.json", []byte(payload))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	raw := res.Raw[0].Raw

	for _, secret := range secrets {
		if strings.Contains(raw, secret) {
			t.Errorf("RawEvidence leaked secret %q: %s", secret, raw)
		}
		if strings.Contains(ev.User, secret) || strings.Contains(ev.CommandLine, secret) {
			t.Errorf("Event fields leaked secret %q", secret)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, secret) {
				t.Errorf("Extra[%q] leaked secret %q: %q", k, secret, v)
			}
		}
	}

	if !strings.Contains(ev.Extra["params_summary"], "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker in params_summary, got: %q", ev.Extra["params_summary"])
	}
	if !strings.Contains(raw, "[REDACTED]") {
		t.Errorf("expected [REDACTED] marker in RawEvidence, got: %s", raw)
	}
}

func TestStreamingErrorsAndEdgeCases(t *testing.T) {
	t.Run("empty_file", func(t *testing.T) {
		p := writeTempFile(t, "workspace_empty.json", nil)
		res, err := New().Parse(p)
		if err != nil {
			t.Fatalf("Parse empty file error: %v", err)
		}
		assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)
		if len(res.Events) != 0 {
			t.Fatalf("got %d events, want 0", len(res.Events))
		}
	})

	t.Run("empty_items_wrapper", func(t *testing.T) {
		p := writeTempFile(t, "workspace_empty_items.json", []byte(`{"kind":"admin#reports#activities","items":[]}`))
		res, err := New().Parse(p)
		if err != nil {
			t.Fatalf("Parse empty items error: %v", err)
		}
		assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)
		if res.Coverage.RecordsRead != 0 {
			t.Fatalf("RecordsRead = %d, want 0", res.Coverage.RecordsRead)
		}
	})

	t.Run("json_array", func(t *testing.T) {
		data := `[{"kind":"admin#reports#activity","id":{"time":"2026-06-15T17:00:00Z","applicationName":"saml","customerId":"C00synthetic1"},"actor":{"email":"frank@example.com"},"events":[{"type":"login","name":"login_success"}]}]`
		p := writeTempFile(t, "workspace_array.json", []byte(data))
		res, err := New().Parse(p)
		if err != nil {
			t.Fatalf("Parse json array error: %v", err)
		}
		assertStreamInvariants(t, res.Coverage, res.Events, res.Raw)
		if len(res.Events) != 1 || res.Events[0].Extra["application_name"] != "saml" {
			t.Fatalf("unexpected array result: %+v", res.Events)
		}
	})

	t.Run("sink_error_propagates", func(t *testing.T) {
		line := `{"kind":"admin#reports#activity","id":{"time":"2026-06-15T17:00:00Z","applicationName":"drive","customerId":"C00synthetic1"},"actor":{"email":"alice@example.com"},"events":[{"type":"access","name":"download"}]}` + "\n"
		var b strings.Builder
		for i := 0; i < 300; i++ {
			b.WriteString(line)
		}
		p := writeTempFile(t, "drive_audit.ndjson", []byte(b.String()))
		wantErr := errors.New("sink failed")
		_, err := New().ParseStream(context.Background(), p, parsers.ParseContext{}, func(parsers.ParseResult) error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
	})

	t.Run("context_cancelled", func(t *testing.T) {
		line := `{"kind":"admin#reports#activity","id":{"time":"2026-06-15T17:00:00Z","applicationName":"drive","customerId":"C00synthetic1"},"actor":{"email":"alice@example.com"},"events":[{"type":"access","name":"download"}]}` + "\n"
		p := writeTempFile(t, "drive_audit.ndjson", []byte(line))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := New().ParseStream(ctx, p, parsers.ParseContext{}, func(parsers.ParseResult) error {
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("corrupt_gzip", func(t *testing.T) {
		p := writeTempFile(t, "drive_audit.json.gz", []byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef})
		cov, err := New().ParseStream(context.Background(), p, parsers.ParseContext{}, func(parsers.ParseResult) error {
			return nil
		})
		if err == nil {
			t.Fatal("expected error for corrupt gzip")
		}
		if cov == nil || cov.RecordsFailed == 0 {
			t.Fatalf("expected RecordsFailed > 0, got %+v", cov)
		}
	})
}
