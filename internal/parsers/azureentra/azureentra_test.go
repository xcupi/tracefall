package azureentra

import (
	"bytes"
	"compress/gzip"
	"context"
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

func TestDetectFilenames(t *testing.T) {
	p := New()
	pos := []string{
		"logs/SignInLogs_20260615.json",
		"export/entra_auditlog.jsonl",
		"azure/azuread_signins.ndjson",
		"cloud/aad_signinlogs.json.gz",
		"cloud/entra_events.jsonl.gz",
	}
	for _, rel := range pos {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	neg := []string{
		"logs/signinlogs.csv",
		"logs/entra.txt",
		"aws/cloudtrail_2026.json",
		"azure/activitylog.json",
		"network/eve.json",
	}
	for _, rel := range neg {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	monitorSignIn := []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","operationName":"Sign-in activity","properties":{"userPrincipalName":"alice@contoso.example.com"}}]}`)
	monitorNonInteractive := []byte(`{"time":"2026-06-15T10:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"NonInteractiveUserSignInLogs","operationName":"Sign-in activity"}`)
	monitorSP := []byte(`{"time":"2026-06-15T10:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"ServicePrincipalSignInLogs","operationName":"Sign-in activity"}`)
	monitorMI := []byte(`{"time":"2026-06-15T10:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"ManagedIdentitySignInLogs","operationName":"Sign-in activity"}`)
	monitorAudit := []byte(`{"records":[{"time":"2026-06-15T10:05:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"AuditLogs","operationName":"Add member to role"}]}`)
	graphSignIn := []byte(`{"value":[{"id":"evt-1","tenantId":"00000000-0000-0000-0000-000000000001","createdDateTime":"2026-06-15T10:00:00Z","userPrincipalName":"alice@contoso.example.com","conditionalAccessStatus":"success"}]}`)
	graphAudit := []byte(`{"value":[{"id":"dir-1","tenantId":"00000000-0000-0000-0000-000000000001","activityDateTime":"2026-06-15T10:05:00Z","activityDisplayName":"Add member to role","initiatedBy":{"user":{"userPrincipalName":"admin@contoso.example.com"}}}]}`)

	gzSignIn := gzipBytes(t, monitorSignIn)
	truncatedGZ := gzSignIn
	if len(truncatedGZ) > parsers.SniffLength {
		truncatedGZ = truncatedGZ[:parsers.SniffLength]
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"monitor_signin", monitorSignIn},
		{"monitor_noninteractive", monitorNonInteractive},
		{"monitor_sp", monitorSP},
		{"monitor_mi", monitorMI},
		{"monitor_audit", monitorAudit},
		{"graph_signin", graphSignIn},
		{"graph_audit", graphAudit},
		{"gzip_signin", gzSignIn},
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
		{"azure_arm_activity", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-1","category":"Administrative","operationName":"Microsoft.Compute/virtualMachines/runCommand/action"}]}`)},
		{"azure_nsg_flow", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","category":"NetworkSecurityGroupFlowEvent","resourceId":"/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG1"}]}`)},
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-06-15T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}]}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/def","type":"UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B","severity":8.0}`)},
		{"m365_ual", []byte(`{"CreationTime":"2026-06-15T10:00:00Z","Id":"00000000-0000-0000-0000-000000000099","Operation":"New-InboxRule","OrganizationId":"00000000-0000-0000-0000-000000000001","RecordType":1,"Workload":"Exchange","UserId":"alice@contoso.example.com"}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-06-15T10:00:00.000000+0000","flow_id":12345,"event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20"}`)},
		{"docker_log", []byte(`{"log":"hello world\n","stream":"stdout","time":"2026-06-15T10:00:00.123456Z"}`)},
		{"velociraptor", []byte(`{"Fqdn":"host.example.com","ClientId":"C.0000000000000001","Artifact":"Windows.System.Pslist"}`)},
		{"binary_nul", []byte("{\"tenantId\":\"123\",\x00\"category\":\"SignInLogs\"}")},
		{"plain_text", []byte("not a json file at all")},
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

func TestParseAzureMonitorSignInAndAudit(t *testing.T) {
	payload := `{
  "records": [
    {
      "time": "2026-06-15T10:15:30.123Z",
      "resourceId": "/tenants/00000000-0000-0000-0000-000000000001/providers/Microsoft.aadiam",
      "operationName": "Sign-in activity",
      "category": "SignInLogs",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "resultType": "0",
      "callerIpAddress": "198.51.100.10",
      "properties": {
        "createdDateTime": "2026-06-15T10:15:30Z",
        "userPrincipalName": "alice@contoso.example.com",
        "userId": "00000000-0000-0000-0000-000000000101",
        "appDisplayName": "Microsoft 365 Portal",
        "appId": "00000000-0000-0000-0000-00000000a001",
        "ipAddress": "198.51.100.10",
        "location": {"countryOrRegion": "US"},
        "status": {"errorCode": 0, "failureReason": "Other."},
        "conditionalAccessStatus": "success"
      }
    },
    {
      "time": "2026-06-15T10:16:00Z",
      "operationName": "Sign-in activity",
      "category": "NonInteractiveUserSignInLogs",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "resultType": "50074",
      "properties": {
        "createdDateTime": "2026-06-15T10:16:00Z",
        "userPrincipalName": "bob@contoso.example.com",
        "userId": "00000000-0000-0000-0000-000000000102",
        "appDisplayName": "Azure CLI",
        "appId": "00000000-0000-0000-0000-00000000a002",
        "ipAddress": "203.0.113.45",
        "location": {"countryOrRegion": "DE"},
        "status": {"errorCode": 50074, "failureReason": "Strong Authentication is required."},
        "conditionalAccessStatus": "failure"
      }
    },
    {
      "time": "2026-06-15T10:20:00Z",
      "operationName": "Add member to role",
      "category": "AuditLogs",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "resultType": "Success",
      "properties": {
        "activityDateTime": "2026-06-15T10:20:00Z",
        "activityDisplayName": "Add member to role",
        "result": "success",
        "initiatedBy": {
          "user": {
            "id": "00000000-0000-0000-0000-000000000101",
            "userPrincipalName": "alice@contoso.example.com",
            "ipAddress": "198.51.100.10"
          }
        },
        "targetResources": [
          {
            "displayName": "Backdoor Account",
            "userPrincipalName": "backdoor@contoso.example.com",
            "modifiedProperties": [
              {"displayName": "Role.DisplayName", "oldValue": null, "newValue": "\"Global Administrator\""}
            ]
          }
        ]
      }
    },
    {
      "time": "2026-06-15T10:25:00Z",
      "operationName": "Consent to application",
      "category": "AuditLogs",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "properties": {
        "activityDateTime": "2026-06-15T10:25:00Z",
        "activityDisplayName": "Consent to application",
        "result": "success",
        "initiatedBy": {
          "user": {
            "id": "00000000-0000-0000-0000-000000000101",
            "userPrincipalName": "alice@contoso.example.com"
          }
        },
        "targetResources": [
          {
            "displayName": "Rogue OAuth App",
            "modifiedProperties": [
              {"displayName": "ConsentAction.Permissions", "newValue": "\"Mail.Read Files.Read.All offline_access\""}
            ]
          }
        ]
      }
    },
    {
      "time": "2026-06-15T10:30:00Z",
      "operationName": "Add service principal credentials",
      "category": "AuditLogs",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "properties": {
        "activityDateTime": "2026-06-15T10:30:00Z",
        "activityDisplayName": "Add service principal credentials",
        "result": "success",
        "initiatedBy": {
          "user": {
            "id": "00000000-0000-0000-0000-000000000101",
            "userPrincipalName": "alice@contoso.example.com"
          }
        },
        "targetResources": [
          {
            "displayName": "Automation SP",
            "modifiedProperties": [
              {"displayName": "KeyDescription", "newValue": "[KeyIdentifier=00000000-0000-0000-0000-000000000999,KeyType=Password]"}
            ]
          }
        ]
      }
    }
  ]
}`

	path := writeTempFile(t, "entra_monitor.json", []byte(payload))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 5 || len(res.Raw) != 5 {
		t.Fatalf("got %d events / %d raw, want 5 / 5", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 5 || res.Coverage.Mapped != 5 || res.Coverage.Unmapped != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// 1. Interactive Sign-In success (error_code "0" preserved)
	ev0 := res.Events[0]
	if ev0.EventType != model.EventAzureEntraEntry || ev0.ArtifactType != model.ArtifactAzureEntra || ev0.Parser != "azureentra@1" {
		t.Fatalf("ev0 header fields mismatch: %+v", ev0)
	}
	wantTS := time.Date(2026, 6, 15, 10, 15, 30, 0, time.UTC)
	if !ev0.Timestamp.Equal(wantTS) {
		t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS)
	}
	if ev0.User != "alice@contoso.example.com" || ev0.NetworkSource != "198.51.100.10" {
		t.Errorf("ev0 user/ip = %q / %q", ev0.User, ev0.NetworkSource)
	}
	checkExtra := func(ev model.Event, k, want string) {
		t.Helper()
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	checkExtra(ev0, "cloud_provider", "azure")
	checkExtra(ev0, "category", "SignInLogs")
	checkExtra(ev0, "operation_name", "Sign-in activity")
	checkExtra(ev0, "tenant_id", "00000000-0000-0000-0000-000000000001")
	checkExtra(ev0, "upn", "alice@contoso.example.com")
	checkExtra(ev0, "user_id", "00000000-0000-0000-0000-000000000101")
	checkExtra(ev0, "app_display_name", "Microsoft 365 Portal")
	checkExtra(ev0, "app_id", "00000000-0000-0000-0000-00000000a001")
	checkExtra(ev0, "client_ip", "198.51.100.10")
	checkExtra(ev0, "location_country", "US")
	checkExtra(ev0, "error_code", "0")
	checkExtra(ev0, "conditional_access_status", "success")
	if ev0.Extra["claim_note"] == "" {
		t.Error("ev0 missing claim_note")
	}

	// 2. Non-Interactive MFA failure
	ev1 := res.Events[1]
	checkExtra(ev1, "category", "NonInteractiveUserSignInLogs")
	checkExtra(ev1, "error_code", "50074")
	checkExtra(ev1, "failure_reason", "Strong Authentication is required.")
	checkExtra(ev1, "conditional_access_status", "failure")
	checkExtra(ev1, "location_country", "DE")

	// 3. AuditLogs privileged role assignment
	ev2 := res.Events[2]
	checkExtra(ev2, "category", "AuditLogs")
	checkExtra(ev2, "operation_name", "Add member to role")
	checkExtra(ev2, "upn", "alice@contoso.example.com")
	checkExtra(ev2, "target_resource", "Backdoor Account")
	checkExtra(ev2, "role_name", "Global Administrator")
	checkExtra(ev2, "result", "success")

	// 4. AuditLogs OAuth consent
	ev3 := res.Events[3]
	checkExtra(ev3, "target_resource", "Rogue OAuth App")
	if !strings.Contains(ev3.Extra["oauth_permissions"], "Mail.Read") {
		t.Errorf("ev3 oauth_permissions = %q, want Mail.Read", ev3.Extra["oauth_permissions"])
	}

	// 5. AuditLogs credential added
	ev4 := res.Events[4]
	checkExtra(ev4, "operation_name", "Add service principal credentials")
	checkExtra(ev4, "target_resource", "Automation SP")
	checkExtra(ev4, "credential_added", "true")
}

func TestParseGraphAPIAndFormats(t *testing.T) {
	graphValue := `{
  "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#auditLogs/directoryAudits",
  "value": [
    {
      "id": "dir-100",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "category": "ApplicationManagement",
      "activityDateTime": "2026-06-15T11:00:00Z",
      "activityDisplayName": "Update application – Certificates and secrets management",
      "result": "success",
      "initiatedBy": {
        "user": {
          "id": "00000000-0000-0000-0000-000000000105",
          "userPrincipalName": "devops@contoso.example.com",
          "ipAddress": "192.0.2.88"
        }
      },
      "targetResources": [
        {
          "displayName": "Prod Payroll App",
          "modifiedProperties": [
            {"displayName": "AppKeyCredentials", "newValue": "[{\"DisplayName\":\"BackdoorCert\"}]"}
          ]
        }
      ]
    },
    {
      "id": "signin-101",
      "tenantId": "00000000-0000-0000-0000-000000000001",
      "createdDateTime": "2026-06-15T11:01:00Z",
      "userPrincipalName": "charlie@contoso.example.com",
      "userId": "00000000-0000-0000-0000-000000000106",
      "appDisplayName": "Exchange Online",
      "appId": "00000000-0000-0000-0000-00000000a009",
      "ipAddress": "198.51.100.77",
      "location": {"countryOrRegion": "GB"},
      "status": {"errorCode": 500121, "failureReason": "Authentication failed during strong authentication request."},
      "conditionalAccessStatus": "failure",
      "isInteractive": true
    }
  ]
}`
	path := writeTempFile(t, "entra_graph.json", []byte(graphValue))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse Graph value failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Events[0].Extra["category"] != "AuditLogs" || res.Events[0].Extra["credential_added"] != "true" {
		t.Errorf("Graph Audit event mismatch: %+v", res.Events[0].Extra)
	}
	if res.Events[1].Extra["category"] != "SignInLogs" || res.Events[1].Extra["error_code"] != "500121" || res.Events[1].Extra["result"] != "failure" {
		t.Errorf("Graph SignIn event mismatch: %+v", res.Events[1].Extra)
	}

	// Test NDJSON with UTF-8 BOM and JSON array
	ndjson := "\xef\xbb\xbf" +
		`{"tenantId":"00000000-0000-0000-0000-000000000001","category":"ServicePrincipalSignInLogs","time":"2026-06-15T12:00:00Z","properties":{"servicePrincipalName":"sp-backup","servicePrincipalId":"00000000-0000-0000-0000-000000000555","ipAddress":"203.0.113.10","status":{"errorCode":0}}}` + "\n" +
		`{"tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","time":"2026-06-15T12:05:00Z","properties":{"userPrincipalName":"dana@contoso.example.com","ipAddress":"203.0.113.11","status":{"errorCode":50126,"failureReason":"Invalid username or password"}}}` + "\n"
	ndPath := writeTempFile(t, "entra_signins.ndjson", []byte(ndjson))
	ndRes, err := New().Parse(ndPath)
	if err != nil {
		t.Fatalf("Parse NDJSON failed: %v", err)
	}
	if len(ndRes.Events) != 2 {
		t.Fatalf("NDJSON events = %d, want 2", len(ndRes.Events))
	}
	if ndRes.Events[0].Extra["category"] != "ServicePrincipalSignInLogs" {
		t.Errorf("ndRes[0] category = %q", ndRes.Events[0].Extra["category"])
	}
	if ndRes.Events[1].Extra["error_code"] != "50126" {
		t.Errorf("ndRes[1] error_code = %q", ndRes.Events[1].Extra["error_code"])
	}
}

func TestGzipAndSecretRedaction(t *testing.T) {
	const (
		secretVal = "MySuperSecretClientKey9988"
		jwtVal    = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAxMDEifQ.SignaturePayloadABC123456789"
		bearerVal = "tok_live_999888777666"
		sasSigVal = "XyZ987654321SecretSig"
		cliPwdVal = "Hunter2Pass99!"
	)
	rawJSON := `{"records":[{"time":"2026-06-15T14:00:00Z","tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","operationName":"Sign-in activity","properties":{"userPrincipalName":"alice@contoso.example.com","ipAddress":"198.51.100.10","clientSecret":"` + secretVal + `","accessToken":"` + jwtVal + `","status":{"errorCode":50126,"failureReason":"Auth failed Bearer ` + bearerVal + ` jwt=` + jwtVal + ` url=https://acct.blob.example.com/c?sv=2022&sig=` + sasSigVal + ` cmd=mysql -u root -p` + cliPwdVal + `"}}}]}`

	gzPath := writeTempFile(t, "entra_signinlogs.json.gz", gzipBytes(t, []byte(rawJSON)))
	res, err := New().Parse(gzPath)
	if err != nil {
		t.Fatalf("Parse gzip failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}

	forbidden := []string{secretVal, jwtVal, bearerVal, sasSigVal, cliPwdVal}
	for _, secret := range forbidden {
		if strings.Contains(res.Raw[0].Raw, secret) {
			t.Errorf("RawEvidence leaked secret %q: %s", secret, res.Raw[0].Raw)
		}
		for k, v := range res.Events[0].Extra {
			if strings.Contains(v, secret) {
				t.Errorf("Extra[%q] leaked secret %q: %s", k, secret, v)
			}
		}
	}
}

func TestStreamingCoverageInvariants(t *testing.T) {
	// Include 2 dated valid records, 1 undated valid record, and 1 empty unmapped object.
	data := `[
  {"tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","time":"2026-06-15T15:00:00Z","properties":{"userPrincipalName":"u1@example.com","status":{"errorCode":0}}},
  {},
  {"tenantId":"00000000-0000-0000-0000-000000000001","category":"AuditLogs","operationName":"Update user"},
  {"tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","time":"2026-06-15T15:05:00Z","properties":{"userPrincipalName":"u2@example.com","status":{"errorCode":50126}}}
]`
	path := writeTempFile(t, "entra_stream.json", []byte(data))

	var received, undated int
	cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch event/raw mismatch: %d vs %d", len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("source ref mismatch at %d: %q vs %q", i, ev.SourceReference, batch.Raw[i].SourceReference)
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
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
	if emitted != received || cov.RecordsRead != 4 || cov.Mapped != 3 || cov.Unmapped != 1 || cov.Unmapped != cov.RecordsRead-cov.Mapped || cov.Undated != undated || undated != 1 {
		t.Fatalf("coverage invariant violated: cov=%+v received=%d undated=%d", cov, received, undated)
	}

	// Verify context cancellation stops parsing cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, cerr := New().ParseStream(ctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil }); cerr == nil {
		t.Fatal("expected error on cancelled context, got nil")
	}
}

func TestAzureADSignInJSONArrayWithoutTenantID(t *testing.T) {
	p := New()
	if !p.Detect("cloud/azure_ad_signin_log.json") {
		t.Fatal("Detect(azure_ad_signin_log.json) = false, want true")
	}
	payload := `[
  {
    "id": "signin-0001",
    "createdDateTime": "2026-06-15T12:00:00Z",
    "userPrincipalName": "jdoe@example.org",
    "appDisplayName": "Microsoft Office 365 Portal",
    "ipAddress": "198.51.100.42",
    "conditionalAccessStatus": "success",
    "status": {"errorCode": 0, "failureReason": "Other."}
  },
  {
    "id": "signin-0002",
    "createdDateTime": "2026-06-15T12:05:00Z",
    "userPrincipalName": "jdoe@example.org",
    "appDisplayName": "Azure Portal",
    "ipAddress": "203.0.113.88",
    "conditionalAccessStatus": "failure",
    "status": {"errorCode": 50074, "failureReason": "Strong Authentication is required."}
  }
]`
	if !p.DetectContent([]byte(payload)) || !p.ConfirmContent([]byte(payload)) {
		t.Fatal("expected DetectContent and ConfirmContent true for JSON array Graph sign-in export")
	}
	fp := writeTempFile(t, "azure_ad_signin_log.json", []byte(payload))
	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Events[0].User != "jdoe@example.org" || res.Events[0].NetworkSource != "198.51.100.42" || res.Events[0].Extra["result"] != "success" {
		t.Fatalf("unexpected ev0: %+v", res.Events[0])
	}
	if res.Events[1].Extra["error_code"] != "50074" || res.Events[1].Extra["result"] != "failure" {
		t.Fatalf("unexpected ev1: %+v", res.Events[1])
	}
}
