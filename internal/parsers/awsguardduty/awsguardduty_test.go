package awsguardduty

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

const sampleSingleFinding = `{
  "schemaVersion": "2.0",
  "accountId": "123456789012",
  "region": "us-east-1",
  "partition": "aws",
  "id": "gd-finding-0001",
  "arn": "arn:aws:guardduty:us-east-1:123456789012:detector/00112233445566778899aabbccddeeff/finding/gd-finding-0001",
  "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
  "resource": {
    "resourceType": "AccessKey",
    "accessKeyDetails": {
      "accessKeyId": "ASIAEXAMPLE000000001",
      "principalId": "AROAEXAMPLE000000001:i-0123456789abcdef0",
      "userType": "AssumedRole",
      "userName": "ec2-app-role"
    },
    "instanceDetails": {
      "instanceId": "i-0123456789abcdef0",
      "instanceType": "m5.large"
    }
  },
  "service": {
    "serviceName": "guardduty",
    "detectorId": "00112233445566778899aabbccddeeff",
    "action": {
      "actionType": "AWS_API_CALL",
      "awsApiCallAction": {
        "api": "ListBuckets",
        "serviceName": "s3.amazonaws.com",
        "callerType": "Remote IP",
        "remoteIpDetails": {
          "ipAddressV4": "198.51.100.42"
        }
      }
    },
    "eventFirstSeen": "2026-01-15T10:00:00.000Z",
    "eventLastSeen": "2026-01-15T10:15:30.000Z",
    "count": 4
  },
  "severity": 8.0,
  "createdAt": "2026-01-15T10:05:00.000Z",
  "updatedAt": "2026-01-15T10:16:00.000Z",
  "title": "Instance credentials used from outside AWS",
  "description": "Credentials for i-0123456789abcdef0 were invoked from 198.51.100.42 against https://admin:SuperSecret123@s3.example.com/bucket."
}`

func TestDetect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"aws/guardduty.json",
		"aws/guardduty-findings-us-east-1.jsonl",
		"exports/guardduty_export.ndjson",
		"s3/guardduty_20260115.json.gz",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	wantFalse := []string{
		"aws/cloudtrail.json",
		"network/eve.json",
		"aws/guardduty.txt",
		"aws/guardduty.csv",
	}
	for _, rel := range wantFalse {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestConfirmAndDetectContent(t *testing.T) {
	p := New()

	wrapper := []byte(`{"Findings":[` + sampleSingleFinding + `]}`)
	arr := []byte(`[` + sampleSingleFinding + `]`)
	gzFull := gzipBytes(t, []byte(sampleSingleFinding))
	// Compress a multi-finding NDJSON stream (> 512 bytes compressed) and slice to
	// SniffLength to verify truncated gzip prefix sniffing works as in ingest.Discover.
	compactLine := `{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","id":"gd-0001","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/00112233/finding/gd-0001","type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","severity":8.0,"createdAt":"2026-01-15T10:00:00Z","title":"Test finding","description":"Synthetic finding record for gzip prefix sniffing test"}` + "\n"
	var multiPayload bytes.Buffer
	for i := 0; i < 20; i++ {
		multiPayload.WriteString(strings.ReplaceAll(compactLine, "gd-0001", "gd-"+string(rune('a'+i))+"0001"))
	}
	gzMulti := gzipBytes(t, multiPayload.Bytes())
	gzTrunc := gzMulti
	if len(gzTrunc) > parsers.SniffLength {
		gzTrunc = gzTrunc[:parsers.SniffLength]
	}

	for name, sample := range map[string][]byte{
		"single":         []byte(sampleSingleFinding),
		"wrapper":        wrapper,
		"array":          arr,
		"gzip_full":      gzFull,
		"gzip_truncated": gzTrunc,
	} {
		if !p.ConfirmContent(sample) {
			t.Errorf("ConfirmContent(%s) = false, want true", name)
		}
		if !p.DetectContent(sample) {
			t.Errorf("DetectContent(%s) = false, want true", name)
		}
	}

	negatives := map[string][]byte{
		"cloudtrail":   []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","accountId":"123456789012"},"eventTime":"2026-01-15T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.10"}]}`),
		"suricata":     []byte(`{"timestamp":"2026-01-15T10:00:00.000000+0000","flow_id":999,"event_type":"alert","src_ip":"192.0.2.10","dest_ip":"198.51.100.20","alert":{"signature":"ET MALWARE","severity":1}}`),
		"docker":       []byte(`{"log":"starting service\n","stream":"stdout","time":"2026-01-15T10:00:00.000000000Z"}`),
		"velociraptor": []byte(`{"ClientId":"C.1234567890abcdef","FlowId":"F.100","Fqdn":"host01.example.com","Name":"bash"}`),
		"plain_text":   []byte("version account-id interface-id srcaddr dstaddr\n"),
	}
	for name, sample := range negatives {
		if p.ConfirmContent(sample) {
			t.Errorf("ConfirmContent(%s) = true, want false", name)
		}
		if p.DetectContent(sample) {
			t.Errorf("DetectContent(%s) = true, want false", name)
		}
	}
}

func TestParseSingleObject(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guardduty_finding.json")
	if err := os.WriteFile(path, []byte(sampleSingleFinding), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "aws/guardduty_finding.json"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	if ev.EventType != model.EventAWSGuardDutyFinding {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventAWSGuardDutyFinding)
	}
	if ev.ArtifactType != model.ArtifactAWSGuardDuty {
		t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, model.ArtifactAWSGuardDuty)
	}
	if ev.Parser != "awsguardduty@1" {
		t.Errorf("Parser = %q, want awsguardduty@1", ev.Parser)
	}
	wantTS := time.Date(2026, 1, 15, 10, 15, 30, 0, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v (service.eventLastSeen)", ev.Timestamp, wantTS)
	}
	if ev.Host != "i-0123456789abcdef0" {
		t.Errorf("Host = %q, want i-0123456789abcdef0", ev.Host)
	}
	if ev.User != "ec2-app-role" {
		t.Errorf("User = %q, want ec2-app-role", ev.User)
	}
	if ev.NetworkSource != "198.51.100.42" {
		t.Errorf("NetworkSource = %q, want 198.51.100.42", ev.NetworkSource)
	}

	wantExtra := map[string]string{
		"cloud_provider": "aws",
		"finding_id":     "gd-finding-0001",
		"finding_arn":    "arn:aws:guardduty:us-east-1:123456789012:detector/00112233445566778899aabbccddeeff/finding/gd-finding-0001",
		"finding_type":   "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
		"severity_score": "8.0",
		"severity_band":  "critical",
		"aws_region":     "us-east-1",
		"account_id":     "123456789012",
		"title":          "Instance credentials used from outside AWS",
		"resource_type":  "AccessKey",
		"instance_id":    "i-0123456789abcdef0",
		"principal":      "AROAEXAMPLE000000001:i-0123456789abcdef0",
		"remote_ip":      "198.51.100.42",
		"action_type":    "AWS_API_CALL",
	}
	for k, want := range wantExtra {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if ev.Extra["claim_note"] == "" {
		t.Error("expected non-empty claim_note")
	}
	// Verify cmdsem.Redact scrubbed password-like flag in description and raw evidence.
	if strings.Contains(ev.Extra["description"], "SuperSecret123") {
		t.Errorf("description was not redacted: %q", ev.Extra["description"])
	}
	if strings.Contains(res.Raw[0].Raw, "SuperSecret123") {
		t.Errorf("raw evidence was not redacted: %q", res.Raw[0].Raw)
	}
	if ev.SourceReference != res.Raw[0].SourceReference || ev.SourceReference == "" {
		t.Errorf("source ref mismatch: %q vs %q", ev.SourceReference, res.Raw[0].SourceReference)
	}
}

func TestParseFindingsWrapperAndSeverityBands(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guardduty_findings.json")
	content := `{
  "Findings": [
    {
      "schemaVersion": "2.0",
      "accountId": "123456789012",
      "region": "us-east-1",
      "id": "f-crit",
      "arn": "arn:aws:guardduty:us-east-1:123456789012:detector/det01/finding/f-crit",
      "type": "Backdoor:EC2/C&CActivity.B!DNS",
      "severity": 8.5,
      "createdAt": "2026-01-15T11:00:00Z",
      "updatedAt": "2026-01-15T11:05:00Z",
      "resource": { "resourceType": "Instance", "instanceDetails": { "instanceId": "i-0aaa1111222233334" } },
      "service": { "action": { "actionType": "NETWORK_CONNECTION", "networkConnectionAction": { "remoteIpDetails": { "ipAddressV4": "203.0.113.70" } } } }
    },
    {
      "schemaVersion": "2.0",
      "accountId": "123456789012",
      "region": "us-west-2",
      "id": "f-high",
      "arn": "arn:aws:guardduty:us-west-2:123456789012:detector/det01/finding/f-high",
      "type": "CryptoCurrency:EC2/BitcoinTool.B",
      "severity": 7.0,
      "createdAt": "2026-01-15T12:00:00Z",
      "resource": { "resourceType": "AccessKey", "accessKeyDetails": { "principalId": "AIDAEXAMPLE000000002" } },
      "service": { "action": { "actionType": "PORT_PROBE", "portProbeAction": { "portProbeDetails": [{ "remoteIpDetails": { "ipAddressV4": "192.0.2.99" } }] } } }
    },
    {
      "schemaVersion": "2.0",
      "accountId": "123456789012",
      "region": "eu-west-1",
      "id": "f-med",
      "arn": "arn:aws:guardduty:eu-west-1:123456789012:detector/det01/finding/f-med",
      "type": "Recon:IAMUser/UserPermissions",
      "severity": 5.0,
      "updatedAt": "2026-01-15T13:00:00Z",
      "resource": { "resourceType": "AccessKey" },
      "service": { "action": { "actionType": "AWS_API_CALL" } }
    },
    {
      "schemaVersion": "2.0",
      "accountId": "123456789012",
      "region": "ap-southeast-1",
      "id": "f-low",
      "arn": "arn:aws:guardduty:ap-southeast-1:123456789012:detector/det01/finding/f-low",
      "type": "Recon:EC2/PortProbeUnprotectedPort",
      "severity": 2.0,
      "createdAt": "2026-01-15T14:00:00Z",
      "resource": { "resourceType": "Instance" },
      "service": { "action": { "actionType": "PORT_PROBE" } }
    }
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}

	wantBands := []string{"critical", "high", "medium", "low"}
	for i, want := range wantBands {
		if got := res.Events[i].Extra["severity_band"]; got != want {
			t.Errorf("event[%d] severity_band = %q, want %q", i, got, want)
		}
	}
	// Verify fallbacks and action-specific remote IP extraction.
	if res.Events[0].NetworkSource != "203.0.113.70" {
		t.Errorf("event[0] NetworkSource = %q, want 203.0.113.70", res.Events[0].NetworkSource)
	}
	if !res.Events[0].Timestamp.Equal(time.Date(2026, 1, 15, 11, 5, 0, 0, time.UTC)) {
		t.Errorf("event[0] Timestamp = %v, want updatedAt fallback", res.Events[0].Timestamp)
	}
	if res.Events[1].Host != "123456789012" {
		t.Errorf("event[1] Host = %q, want accountId fallback 123456789012", res.Events[1].Host)
	}
	if res.Events[1].User != "AIDAEXAMPLE000000002" {
		t.Errorf("event[1] User = %q, want principalId fallback", res.Events[1].User)
	}
	if res.Events[1].NetworkSource != "192.0.2.99" {
		t.Errorf("event[1] NetworkSource = %q, want 192.0.2.99", res.Events[1].NetworkSource)
	}
}

func TestParseJSONArrayAndNDJSONAndGzip(t *testing.T) {
	line1 := `{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","id":"nd-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/nd-1","type":"Stealth:IAMUser/CloudTrailLoggingDisabled","severity":8.0,"createdAt":"2026-01-15T15:00:00Z","resource":{"resourceType":"AccessKey","accessKeyDetails":{"userName":"audit-admin"}},"service":{"action":{"actionType":"AWS_API_CALL","awsApiCallAction":{"remoteIpDetails":{"ipAddressV4":"198.51.100.11"}}}}}`
	line2 := `{"schemaVersion":"2.0","accountId":"123456789012","region":"us-east-1","id":"nd-2","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/nd-2","type":"Impact:EC2/WinRMBruteForce","severity":4.5,"createdAt":"2026-01-15T15:05:00Z","resource":{"resourceType":"Instance","instanceDetails":{"instanceId":"i-0bbb1111222233334"}},"service":{"action":{"actionType":"NETWORK_CONNECTION","networkConnectionAction":{"remoteIpDetails":{"ipAddressV4":"203.0.113.19"}}}}}`

	dir := t.TempDir()

	// 1. NDJSON (.jsonl)
	ndPath := filepath.Join(dir, "guardduty_stream.jsonl")
	if err := os.WriteFile(ndPath, []byte(line1+"\n"+line2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ndRes, err := New().Parse(ndPath)
	if err != nil {
		t.Fatalf("Parse NDJSON failed: %v", err)
	}
	if len(ndRes.Events) != 2 || ndRes.Coverage == nil || ndRes.Coverage.RecordsRead != 2 || ndRes.Coverage.Mapped != 2 {
		t.Fatalf("unexpected NDJSON result: events=%d cov=%+v", len(ndRes.Events), ndRes.Coverage)
	}

	// 2. JSON array ([...])
	arrPath := filepath.Join(dir, "guardduty_array.json")
	if err := os.WriteFile(arrPath, []byte("["+line1+","+line2+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	arrRes, err := New().Parse(arrPath)
	if err != nil {
		t.Fatalf("Parse JSON array failed: %v", err)
	}
	if len(arrRes.Events) != 2 {
		t.Fatalf("got %d events from array, want 2", len(arrRes.Events))
	}

	// 3. Gzipped (.json.gz)
	gzPath := filepath.Join(dir, "guardduty_export.json.gz")
	gzData := gzipBytes(t, []byte(line1+"\n"+line2+"\n"))
	if err := os.WriteFile(gzPath, gzData, 0o600); err != nil {
		t.Fatal(err)
	}
	p := New()
	if !p.Detect(gzPath) || !p.ConfirmContent(gzData) {
		t.Fatal("expected Detect and ConfirmContent to accept .json.gz")
	}
	gzRes, err := p.Parse(gzPath)
	if err != nil {
		t.Fatalf("Parse .json.gz failed: %v", err)
	}
	if len(gzRes.Events) != 2 {
		t.Fatalf("got %d events from .json.gz, want 2", len(gzRes.Events))
	}
}

func TestParseRejectsNonGuardDuty(t *testing.T) {
	dir := t.TempDir()
	ctPath := filepath.Join(dir, "cloudtrail.json")
	ct := `{"Records":[{"eventVersion":"1.08","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"us-east-1"}]}`
	if err := os.WriteFile(ctPath, []byte(ct), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().Parse(ctPath); !errors.Is(err, ErrNotGuardDuty) {
		t.Errorf("Parse(cloudtrail) err = %v, want ErrNotGuardDuty", err)
	}
}
