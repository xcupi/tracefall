package cloudjson

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"tracefall/internal/model"
)

func writeFixture(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectAndNonCollision(t *testing.T) {
	p := New()
	if p.Name() != ParserName || p.ArtifactType() != ArtifactTypeCloudJSONTelemetry {
		t.Fatalf("unexpected identity: %s / %s", p.Name(), p.ArtifactType())
	}

	posNames := []string{
		"logs/okta_system_log.json",
		"edr/defender_alerts.json",
		"cloud/sharepoint_audit.ndjson",
		"net/dns_resolver_queries.jsonl",
		"net/netflow_export.json",
		"host/sysmon_events.json",
	}
	for _, n := range posNames {
		if !p.Detect(n) {
			t.Errorf("Detect(%q) = false, want true", n)
		}
	}

	// Ensure content sniffing declines specialized formats owned by other parsers.
	negContent := map[string]string{
		"suricata":   `{"timestamp":"2026-05-01T10:00:00Z","flow_id":999,"event_type":"alert","src_ip":"192.0.2.1","dest_ip":"198.51.100.2"}`,
		"cloudtrail": `{"eventVersion":"1.08","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}`,
		"guardduty":  `{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:111122223333:detector/a/finding/b","severity":8.0}`,
		"entra":      `{"tenantId":"00000000-0000-0000-0000-000000000001","category":"SignInLogs","userPrincipalName":"alice@example.org"}`,
		"m365_ual":   `{"OrganizationId":"00000000-0000-0000-0000-000000000001","RecordType":1,"Operation":"New-InboxRule","UserId":"alice@example.org"}`,
		"nfdump":     `{"src4_addr":"192.0.2.1","dst4_addr":"198.51.100.2","in_bytes":1024}`,
		"veloci":     `{"ClientId":"C.0000000000000001","Artifact":"Windows.System.Pslist","Fqdn":"host1.example.local"}`,
		"plaintext":  `not json at all`,
	}
	for name, body := range negContent {
		if p.DetectContent([]byte(body)) || p.ConfirmContent([]byte(body)) {
			t.Errorf("specialized format %q was unexpectedly claimed by cloudjson", name)
		}
	}
}

func TestParseOktaSystemLogJSONArray(t *testing.T) {
	payload := `[
  {
    "uuid": "okta-evt-001",
    "published": "2026-05-01T10:15:00.000Z",
    "eventType": "user.authentication.auth_via_mfa",
    "displayMessage": "Authentication of user via MFA",
    "severity": "WARN",
    "actor": {"id": "00u123", "type": "User", "alternateId": "jdoe@example.org", "displayName": "Jane Doe"},
    "client": {
      "ipAddress": "198.51.100.25",
      "device": "Computer",
      "userAgent": {"rawUserAgent": "Mozilla/5.0", "os": "Windows 10", "browser": "CHROME"},
      "geographicalContext": {"country": "United States", "city": "Austin"}
    },
    "outcome": {"result": "FAILURE", "reason": "VERIFICATION_ERROR"},
    "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH", "threatSuspected": "true"}}
  },
  {
    "uuid": "okta-evt-002",
    "published": "2026-05-01T10:16:30.000Z",
    "eventType": "user.authentication.auth_via_mfa",
    "displayMessage": "Authentication of user via MFA",
    "severity": "INFO",
    "actor": {"id": "00u123", "type": "User", "alternateId": "jdoe@example.org", "displayName": "Jane Doe"},
    "client": {"ipAddress": "198.51.100.25"},
    "outcome": {"result": "SUCCESS"},
    "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH"}}
  }
]`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for Okta JSON array")
	}
	res, err := p.Parse(writeFixture(t, "okta_system_log.json", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Events[0].EventType != model.EventLogonFailure || res.Events[0].User != "jdoe@example.org" || res.Events[0].NetworkSource != "198.51.100.25" {
		t.Fatalf("unexpected ev0: %+v", res.Events[0])
	}
	if res.Events[0].Extra["mfa_event"] != "true" || res.Events[0].Extra["mfa_outcome"] != "failure" || res.Events[0].Extra["debug_factor"] != "OKTA_VERIFY_PUSH" {
		t.Fatalf("unexpected ev0 extras: %+v", res.Events[0].Extra)
	}
	if res.Events[1].EventType != model.EventLogonSuccess || res.Events[1].Extra["mfa_outcome"] != "success" {
		t.Fatalf("unexpected ev1: %+v", res.Events[1])
	}
}

func TestParseWindowsSecurityAndSysmonNDJSON(t *testing.T) {
	payload := `{"EventID":1,"TimeCreated":"2026-05-01T11:00:00Z","Computer":"WS01.example.local","Channel":"Microsoft-Windows-Sysmon/Operational","Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami","ParentImage":"C:\\Windows\\explorer.exe","ProcessId":"4100","ParentProcessId":"1200","User":"CORP\\jdoe","Hashes":"SHA256=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789,MD5=0123456789abcdef0123456789abcdef"}
{"event_id":4625,"timestamp":"2026-05-01T11:01:00Z","host":"DC01.example.local","TargetUserName":"admin","IpAddress":"192.0.2.50","LogonType":"3","Status":"0xc000006d"}
{"EventID":7045,"TimeCreated":"2026-05-01T11:02:00Z","Computer":"SRV01.example.local","ServiceName":"DiagHelper","ServiceFileName":"C:\\ProgramData\\helper.exe","AccountName":"LocalSystem"}
`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for Windows Sysmon/Security NDJSON")
	}
	res, err := p.Parse(writeFixture(t, "sysmon_events.ndjson", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}
	if res.Events[0].EventType != model.EventProcessCreate || res.Events[0].ProcessName != "cmd.exe" || res.Events[0].ParentProcessName != "explorer.exe" || res.Events[0].Extra["sha256"] == "" {
		t.Fatalf("unexpected ev0: %+v", res.Events[0])
	}
	if res.Events[1].EventType != model.EventLogonFailure || res.Events[1].NetworkSource != "192.0.2.50" || res.Events[1].User != "admin" {
		t.Fatalf("unexpected ev1: %+v", res.Events[1])
	}
	if res.Events[2].EventType != model.EventServiceInstall || res.Events[2].Extra["service_name"] != "DiagHelper" || res.Events[2].FilePath != `C:\ProgramData\helper.exe` {
		t.Fatalf("unexpected ev2: %+v", res.Events[2])
	}
}

func TestParseDefenderAlertsJSON(t *testing.T) {
	payload := `[
  {
    "AlertId": "da-2026-0001",
    "title": "Suspicious credential dumping tool detected",
    "severity": "High",
    "category": "CredentialAccess",
    "machineName": "WS02.example.local",
    "alertCreationTime": "2026-05-01T12:00:00Z",
    "fileName": "dump_tool.exe",
    "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
    "mitreTechniques": ["T1003.001"],
    "evidence": [
      {"entityType": "Process", "processCommandLine": "dump_tool.exe -ma lsass.exe", "accountName": "CORP\\operator"}
    ]
  }
]`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for Defender Alerts JSON")
	}
	res, err := p.Parse(writeFixture(t, "defender_alerts.json", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventAntimalwareDetection || ev.Host != "WS02.example.local" || ev.User != `CORP\operator` {
		t.Fatalf("unexpected Defender event: %+v", ev)
	}
	if ev.Extra["alert_id"] != "da-2026-0001" || ev.Extra["severity"] != "High" || ev.Extra["sha256"] == "" || ev.Extra["mitre_techniques"] != "T1003.001" {
		t.Fatalf("unexpected Defender extras: %+v", ev.Extra)
	}
}

func TestParseSharePointAuditJSON(t *testing.T) {
	payload := `[
  {
    "CreationTime": "2026-05-01T13:10:00Z",
    "Operation": "FileDownloaded",
    "UserId": "jdoe@example.org",
    "ClientIP": "203.0.113.19",
    "ObjectId": "https://tenant.sharepoint.example/sites/finance/Shared Documents/Q2_Budget.xlsx",
    "SourceFileName": "Q2_Budget.xlsx",
    "SiteUrl": "https://tenant.sharepoint.example/sites/finance/"
  }
]`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for SharePoint Audit JSON")
	}
	res, err := p.Parse(writeFixture(t, "sharepoint_audit.json", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventM365UALEntry || ev.User != "jdoe@example.org" || ev.NetworkSource != "203.0.113.19" || ev.FilePath != "Q2_Budget.xlsx" {
		t.Fatalf("unexpected SharePoint event: %+v", ev)
	}
	if ev.Extra["operation"] != "FileDownloaded" || ev.Extra["site_url"] != "https://tenant.sharepoint.example/sites/finance/" {
		t.Fatalf("unexpected SharePoint extras: %+v", ev.Extra)
	}
}

func TestParseDNSResolverJSONWithCovertChannelMetadata(t *testing.T) {
	payload := `[
  {
    "timestamp": "2026-05-01T14:00:00Z",
    "query": "www.example.org",
    "qtype": "A",
    "client_ip": "10.0.0.15",
    "rcode": "NOERROR",
    "response": ["93.184.216.34"]
  },
  {
    "timestamp": "2026-05-01T14:00:05Z",
    "qname": "4a7f9c2e8b1d60a3f5c8e2149d0b7a6e.tunnel.example.net",
    "qtype": "TXT",
    "src_ip": "10.0.0.15",
    "rcode": "NOERROR",
    "response": "ok"
  }
]`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for DNS Resolver JSON")
	}
	res, err := p.Parse(writeFixture(t, "dns_resolver_queries.json", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	benign := res.Events[0]
	if benign.EventType != model.EventDNSQuery || benign.Extra["is_hex_encoded_label"] != "false" || benign.Extra["covert_dns_suspect"] != "false" {
		t.Fatalf("unexpected benign DNS event: %+v", benign.Extra)
	}

	covert := res.Events[1]
	if covert.EventType != model.EventDNSQuery || covert.NetworkSource != "10.0.0.15" || covert.Extra["qtype"] != "TXT" {
		t.Fatalf("unexpected covert DNS event: %+v", covert)
	}
	if covert.Extra["is_hex_encoded_label"] != "true" || covert.Extra["high_entropy_subdomain"] != "true" || covert.Extra["covert_dns_suspect"] != "true" {
		t.Fatalf("expected covert DNS flags true, got: %+v", covert.Extra)
	}
	ent, err := strconv.ParseFloat(covert.Extra["subdomain_entropy"], 64)
	if err != nil || ent < 3.4 {
		t.Fatalf("expected high subdomain entropy >= 3.4, got %q (err=%v)", covert.Extra["subdomain_entropy"], err)
	}
}

func TestParseNetFlowJSON(t *testing.T) {
	payload := `{"timestamp":"2026-05-01T15:00:00Z","src_ip":"10.0.0.22","dst_ip":"198.51.100.77","src_port":51432,"dst_port":443,"protocol":6,"bytes":4501200,"packets":3120}
{"timestamp":"2026-05-01T15:01:00Z","src_ip":"10.0.0.22","dst_ip":"198.51.100.77","src_port":51433,"dst_port":53,"protocol":"UDP","bytes":4096,"packets":32}
`
	p := New()
	if !p.DetectContent([]byte(payload)) {
		t.Fatal("DetectContent failed for NetFlow JSON")
	}
	res, err := p.Parse(writeFixture(t, "netflow_export.jsonl", payload))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	ev0 := res.Events[0]
	if ev0.EventType != model.EventNetworkConnection || ev0.NetworkSource != "10.0.0.22" || ev0.NetworkDest != "198.51.100.77" || ev0.NetworkDestPort != 443 {
		t.Fatalf("unexpected ev0: %+v", ev0)
	}
	if ev0.Extra["protocol"] != "TCP" || ev0.Extra["bytes"] != "4501200" || ev0.Extra["packets"] != "3120" {
		t.Fatalf("unexpected ev0 extras: %+v", ev0.Extra)
	}
	if res.Events[1].Extra["protocol"] != "UDP" || res.Events[1].NetworkDestPort != 53 {
		t.Fatalf("unexpected ev1: %+v", res.Events[1])
	}
}
