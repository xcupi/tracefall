package azureactivity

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
		"cloud/activitylog_2026.json",
		"cloud/azure_activity_log.jsonl",
		"net/nsgflow_20260615.json.gz",
		"net/nsg_flow_prod.ndjson",
		"vault/keyvault_audit.json",
		"azure/azure_diag.jsonl.gz",
	}
	for _, rel := range pos {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	neg := []string{
		"cloud/activitylog.csv",
		"cloud/azure.txt",
		"aws/cloudtrail.json",
		"ids/eve.json",
		"entra/signinlogs.json",
	}
	for _, rel := range neg {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	armActivity := []byte(`{"records":[{"time":"2026-06-15T13:00:00Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-01","operationName":"Microsoft.Compute/virtualMachines/runCommand/action","category":"Administrative"}]}`)
	armPortal := []byte(`{"value":[{"id":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-01/events/1","operationName":{"value":"Microsoft.Compute/virtualMachines/extensions/write"},"category":{"value":"Administrative"}}]}`)
	keyVault := []byte(`{"records":[{"time":"2026-06-15T13:05:00Z","resourceId":"/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PROD","operationName":"SecretGet","category":"AuditEvent"}]}`)
	nsgFlow := []byte(`{"records":[{"time":"2026-06-15T12:00:00Z","category":"NetworkSecurityGroupFlowEvent","resourceId":"/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-WEB","properties":{"Version":2,"flows":[]}}]}`)

	gzNSG := gzipBytes(t, nsgFlow)
	truncatedGZ := gzNSG
	if len(truncatedGZ) > parsers.SniffLength {
		truncatedGZ = truncatedGZ[:parsers.SniffLength]
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"arm_activity", armActivity},
		{"arm_portal", armPortal},
		{"keyvault", keyVault},
		{"nsg_flow", nsgFlow},
		{"gzip_nsg", gzNSG},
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
		{"entra_signin", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","resourceId":"/tenants/00000000-0000-0000-0000-000000000001/providers/Microsoft.aadiam","tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","operationName":"Sign-in activity"}]}`)},
		{"m365_ual", []byte(`{"CreationTime":"2026-06-15T10:00:00Z","Id":"00000000-0000-0000-0000-000000000099","Operation":"New-InboxRule","Workload":"Exchange","UserId":"alice@contoso.example.com"}`)},
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-06-15T10:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"RunInstances"}]}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:111122223333:detector/abc/finding/def","type":"Recon:EC2/PortProbeUnprotectedPort","severity":5.0}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-06-15T10:00:00.000000+0000","flow_id":12345,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20"}`)},
		{"docker_log", []byte(`{"log":"starting server\n","stream":"stdout","time":"2026-06-15T10:00:00.123456Z"}`)},
		{"velociraptor", []byte(`{"Fqdn":"host.example.com","ClientId":"C.0000000000000001","Artifact":"Linux.Sys.Pslist"}`)},
		{"binary_nul", []byte("{\"resourceId\":\"/subscriptions/00000000-0000-0000-0000-000000000001\",\x00\"operationName\":\"x\"}")},
		{"plain_text", []byte("plain non-json text")},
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

func TestParseNSGFlowLogsV1AndV2(t *testing.T) {
	payload := `{
  "records": [
    {
      "time": "2026-06-15T12:00:00.0000000Z",
      "systemId": "00000000-0000-0000-0000-000000000002",
      "macAddress": "000D3A000001",
      "category": "NetworkSecurityGroupFlowEvent",
      "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-WEB",
      "operationName": "NetworkSecurityGroupFlowEvents",
      "properties": {
        "Version": 2,
        "flows": [
          {
            "rule": "DefaultRule_AllowInternetOutBound",
            "flows": [
              {
                "mac": "000D3A000001",
                "flowTuples": [
                  "1781524800,192.0.2.10,198.51.100.50,51234,443,T,O,A,B,12,1500,10,8400",
                  "1781524805,192.0.2.10,203.0.113.20,53001,53,U,O,A,E,2,140,2,260"
                ]
              }
            ]
          },
          {
            "rule": "UserRule_DenySSH",
            "flows": [
              {
                "mac": "000D3A000001",
                "flowTuples": [
                  "1781524810,203.0.113.77,192.0.2.10,49152,22,T,I,D"
                ]
              }
            ]
          }
        ]
      }
    }
  ]
}`

	path := writeTempFile(t, "nsg_flow.json", []byte(payload))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse NSG Flow failed: %v", err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3 / 3", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 1 || res.Coverage.Mapped != 1 || res.Coverage.Unmapped != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}
	if res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != 3 {
		t.Fatalf("EmittedEvents = %v, want 3", res.Coverage.EmittedEvents)
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventNetworkConnection || ev0.ArtifactType != model.ArtifactAzureActivity || ev0.Parser != "azureactivity@1" {
		t.Fatalf("ev0 header mismatch: %+v", ev0)
	}
	if !ev0.Timestamp.Equal(time.Unix(1781524800, 0).UTC()) {
		t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, time.Unix(1781524800, 0).UTC())
	}
	if ev0.NetworkSource != "192.0.2.10:51234" || ev0.NetworkDest != "198.51.100.50:443" || ev0.NetworkDestPort != 443 {
		t.Errorf("ev0 network endpoints = %q -> %q (port %d)", ev0.NetworkSource, ev0.NetworkDest, ev0.NetworkDestPort)
	}
	checkExtra := func(ev model.Event, k, want string) {
		t.Helper()
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	checkExtra(ev0, "cloud_provider", "azure")
	checkExtra(ev0, "nsg_rule", "DefaultRule_AllowInternetOutBound")
	checkExtra(ev0, "flow_direction", "outbound")
	checkExtra(ev0, "action", "ALLOW")
	checkExtra(ev0, "protocol", "TCP")
	checkExtra(ev0, "packets", "22")
	checkExtra(ev0, "bytes", "9900")
	checkExtra(ev0, "resource_id", "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-WEB")
	if ev0.Extra["claim_note"] == "" {
		t.Error("ev0 missing claim_note")
	}

	// Tuple 2: UDP
	ev1 := res.Events[1]
	checkExtra(ev1, "protocol", "UDP")
	checkExtra(ev1, "packets", "4")
	checkExtra(ev1, "bytes", "400")

	// Tuple 3: v1 inbound DENY SSH
	ev2 := res.Events[2]
	if ev2.NetworkSource != "203.0.113.77:49152" || ev2.NetworkDest != "192.0.2.10:22" || ev2.NetworkDestPort != 22 {
		t.Errorf("ev2 network endpoints = %q -> %q", ev2.NetworkSource, ev2.NetworkDest)
	}
	checkExtra(ev2, "nsg_rule", "UserRule_DenySSH")
	checkExtra(ev2, "flow_direction", "inbound")
	checkExtra(ev2, "action", "DENY")
	checkExtra(ev2, "protocol", "TCP")
}

func TestParseARMActivityAndKeyVaultAudit(t *testing.T) {
	payload := `{
  "value": [
    {
      "time": "2026-06-15T13:00:00Z",
      "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-app-01",
      "operationName": "Microsoft.Compute/virtualMachines/runCommand/action",
      "category": "Administrative",
      "resultType": "Success",
      "resultSignature": "Succeeded.OK",
      "callerIpAddress": "198.51.100.30",
      "level": "Informational",
      "identity": {
        "claims": {
          "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "operator@contoso.example.com"
        }
      },
      "properties": {
        "requestbody": "{\"commandId\":\"RunShellScript\",\"script\":[\"id\",\"uname -a\"]}"
      }
    },
    {
      "eventTimestamp": "2026-06-15T13:10:00Z",
      "id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-app-01/extensions/CustomScriptForLinux/events/001",
      "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-app-01/extensions/CustomScriptForLinux",
      "caller": "deployer@contoso.example.com",
      "category": {"value": "Administrative", "localizedValue": "Administrative"},
      "operationName": {"value": "Microsoft.Compute/virtualMachines/extensions/write", "localizedValue": "Create or Update VM Extension"},
      "status": {"value": "Succeeded"},
      "subStatus": {"value": "Created"},
      "level": "Informational",
      "httpRequest": {"clientIpAddress": "198.51.100.31"},
      "properties": {
        "requestbody": "{\"properties\":{\"publisher\":\"Microsoft.Azure.Extensions\",\"type\":\"CustomScriptForLinux\",\"settings\":{\"commandToExecute\":\"whoami\"}}}"
      }
    },
    {
      "time": "2026-06-15T13:15:00Z",
      "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PROD-01",
      "operationName": "SecretGet",
      "category": "AuditEvent",
      "resultType": "Success",
      "resultSignature": "OK",
      "callerIpAddress": "198.51.100.32",
      "level": "Informational",
      "identity": {
        "claim": {
          "upn": "svc-reader@contoso.example.com",
          "appid": "00000000-0000-0000-0000-00000000a010"
        }
      },
      "properties": {
        "id": "https://kv-prod-01.vault.azure.net/secrets/db-master-key/0123456789abcdef0123456789abcdef",
        "httpStatusCode": 200
      }
    },
    {
      "time": "2026-06-15T13:20:00Z",
      "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/microsoft.insights/diagnosticSettings/diag-main",
      "operationName": "Microsoft.Insights/diagnosticSettings/delete",
      "category": "Security",
      "resultType": "Success",
      "level": "Warning",
      "caller": "attacker@contoso.example.com",
      "callerIpAddress": "203.0.113.99"
    }
  ]
}`

	path := writeTempFile(t, "azure_activity.json", []byte(payload))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse ARM Activity failed: %v", err)
	}
	if len(res.Events) != 4 || len(res.Raw) != 4 {
		t.Fatalf("got %d events / %d raw, want 4 / 4", len(res.Events), len(res.Raw))
	}

	checkExtra := func(ev model.Event, k, want string) {
		t.Helper()
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}

	// 1. VM RunCommand
	ev0 := res.Events[0]
	if ev0.EventType != model.EventAzureActivityEntry || ev0.ArtifactType != model.ArtifactAzureActivity {
		t.Fatalf("ev0 header mismatch: %+v", ev0)
	}
	checkExtra(ev0, "cloud_provider", "azure")
	checkExtra(ev0, "category", "Administrative")
	checkExtra(ev0, "operation_name", "Microsoft.Compute/virtualMachines/runCommand/action")
	checkExtra(ev0, "subscription_id", "00000000-0000-0000-0000-000000000001")
	checkExtra(ev0, "resource_group", "rg-prod")
	checkExtra(ev0, "caller", "operator@contoso.example.com")
	checkExtra(ev0, "caller_ip", "198.51.100.30")
	checkExtra(ev0, "result_type", "Success")
	checkExtra(ev0, "status", "Succeeded.OK")
	checkExtra(ev0, "level", "Informational")
	if ev0.CommandLine != "id; uname -a" {
		t.Errorf("ev0.CommandLine = %q, want %q", ev0.CommandLine, "id; uname -a")
	}

	// 2. ARM Portal Extension write (normalized object fields + extension_type)
	ev1 := res.Events[1]
	checkExtra(ev1, "category", "Administrative")
	checkExtra(ev1, "operation_name", "Microsoft.Compute/virtualMachines/extensions/write")
	checkExtra(ev1, "caller", "deployer@contoso.example.com")
	checkExtra(ev1, "caller_ip", "198.51.100.31")
	checkExtra(ev1, "result_type", "Succeeded")
	checkExtra(ev1, "status", "Created")
	checkExtra(ev1, "extension_type", "CustomScriptForLinux")

	// 3. Key Vault AuditEvent
	ev2 := res.Events[2]
	checkExtra(ev2, "category", "KeyVaultAudit")
	checkExtra(ev2, "operation_name", "SecretGet")
	checkExtra(ev2, "vault_name", "KV-PROD-01")
	checkExtra(ev2, "secret_name", "db-master-key")
	checkExtra(ev2, "caller", "svc-reader@contoso.example.com")
	checkExtra(ev2, "caller_ip", "198.51.100.32")
	checkExtra(ev2, "status", "OK")

	// 4. Diagnostic settings delete
	ev3 := res.Events[3]
	checkExtra(ev3, "category", "Security")
	checkExtra(ev3, "operation_name", "Microsoft.Insights/diagnosticSettings/delete")
	checkExtra(ev3, "level", "Warning")
	checkExtra(ev3, "caller", "attacker@contoso.example.com")
}

func TestGzipAndSecretRedaction(t *testing.T) {
	const (
		sasSig    = "SuperSecretSAS99887766"
		acctKey   = "StorageKeySecretBase64AAA=="
		jwtTok    = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhcHBpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSJ9.SecretSignatureValue999"
		bearerTok = "azure_bearer_secret_445566"
		protPass  = "NestedProtectedPass77!"
		cliPass   = "CmdLineSecretPass88!"
	)
	ndjson := "\xef\xbb\xbf" +
		`{"time":"2026-06-15T14:00:00Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-01","operationName":"Microsoft.Compute/virtualMachines/extensions/write","category":"Administrative","caller":"admin@contoso.example.com","properties":{"requestbody":"{\"properties\":{\"type\":\"CustomScriptExtension\",\"settings\":{\"commandToExecute\":\"curl -H 'Authorization: Bearer ` + bearerTok + `' 'https://st.blob.example.com/p.sh?sv=2022-11-02&sig=` + sasSig + `' && mysql -u root -p` + cliPass + `\"},\"protectedSettings\":{\"password\":\"` + protPass + `\"}}}","sasToken":"?sv=2022&sig=` + sasSig + `","connectionString":"DefaultEndpointsProtocol=https;AccountName=st;AccountKey=` + acctKey + `","accessToken":"` + jwtTok + `"}}` + "\n"

	gzPath := writeTempFile(t, "azure_activity.jsonl.gz", gzipBytes(t, []byte(ndjson)))
	res, err := New().Parse(gzPath)
	if err != nil {
		t.Fatalf("Parse gzip NDJSON failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}
	if res.Events[0].Extra["extension_type"] != "CustomScriptExtension" {
		t.Errorf("extension_type = %q, want CustomScriptExtension", res.Events[0].Extra["extension_type"])
	}

	forbidden := []string{sasSig, acctKey, jwtTok, bearerTok, protPass, cliPass}
	for _, secret := range forbidden {
		if strings.Contains(res.Raw[0].Raw, secret) {
			t.Errorf("RawEvidence leaked secret %q: %s", secret, res.Raw[0].Raw)
		}
		if strings.Contains(res.Events[0].CommandLine, secret) {
			t.Errorf("CommandLine leaked secret %q: %s", secret, res.Events[0].CommandLine)
		}
		for k, v := range res.Events[0].Extra {
			if strings.Contains(v, secret) {
				t.Errorf("Extra[%q] leaked secret %q: %s", k, secret, v)
			}
		}
	}
}

func TestStreamingCoverageInvariantsMixed(t *testing.T) {
	// 1 NSG Flow record expanding to 2 events + 1 dated Activity record + 1 undated Activity record + 1 empty unmapped record.
	data := `[
  {
    "time": "2026-06-15T12:00:00Z",
    "category": "NetworkSecurityGroupFlowEvent",
    "resourceId": "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000001/RESOURCEGROUPS/RG-PROD/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-1",
    "properties": {
      "Version": 2,
      "flows": [{"rule": "AllowHTTPS", "flows": [{"mac": "000D3A000001", "flowTuples": [
        "1781524800,192.0.2.10,198.51.100.50,51000,443,T,O,A,B,5,500,4,1200",
        "1781524801,192.0.2.11,198.51.100.51,51001,443,T,O,A,B,6,600,5,1300"
      ]}]}]
    }
  },
  {},
  {
    "time": "2026-06-15T13:00:00Z",
    "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-1",
    "operationName": "Microsoft.Compute/virtualMachines/start/action",
    "category": "Administrative"
  },
  {
    "resourceId": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm-1",
    "operationName": "Microsoft.Compute/virtualMachines/deallocate/action",
    "category": "Administrative"
  }
]`
	path := writeTempFile(t, "azure_mixed.json", []byte(data))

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
	if cov == nil || cov.EmittedEvents == nil {
		t.Fatalf("expected non-nil coverage and EmittedEvents: %+v", cov)
	}
	emitted := *cov.EmittedEvents
	// Verify every isolate_stream.go invariant verbatim:
	if emitted != received || (emitted > 0 && cov.Mapped == 0) || emitted < cov.Mapped ||
		cov.RecordsRead < 0 || cov.Mapped < 0 || cov.Unmapped < 0 ||
		cov.Mapped > cov.RecordsRead || cov.Unmapped != cov.RecordsRead-cov.Mapped || cov.Undated != undated {
		t.Fatalf("isolate_stream invariant violated: cov=%+v emitted=%d received=%d undated=%d", cov, emitted, received, undated)
	}
	if cov.RecordsRead != 4 || cov.Mapped != 3 || cov.Unmapped != 1 || emitted != 4 || undated != 1 {
		t.Fatalf("unexpected totals: read=%d mapped=%d unmapped=%d emitted=%d undated=%d", cov.RecordsRead, cov.Mapped, cov.Unmapped, emitted, undated)
	}

	// Verify context cancellation stops parsing cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, cerr := New().ParseStream(ctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil }); cerr == nil {
		t.Fatal("expected error on cancelled context, got nil")
	}
}
