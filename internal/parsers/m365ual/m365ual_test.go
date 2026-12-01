package m365ual

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/parsers"
)

const testTenantID = "11111111-2222-3333-4444-555555555555"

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

func writeCSV(t *testing.T, header []string, rows [][]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(header); err != nil {
		t.Fatalf("csv header: %v", err)
	}
	for _, row := range rows {
		if err := w.Write(row); err != nil {
			t.Fatalf("csv row: %v", err)
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		t.Fatalf("csv flush: %v", err)
	}
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json marshal: %v", err)
	}
	return string(b)
}

func TestDetect(t *testing.T) {
	p := New()
	if p.Name() != "m365ual@1" {
		t.Fatalf("Name() = %q, want m365ual@1", p.Name())
	}
	if p.ArtifactType() != "m365_unified_audit_log" {
		t.Fatalf("ArtifactType() = %q, want m365_unified_audit_log", p.ArtifactType())
	}

	positive := []string{
		"UnifiedAuditLog_2026-03-10.csv",
		"exports/unified_audit_log.json",
		"exports/m365_audit_events.jsonl",
		"exports/o365-audit.ndjson",
		"exports/tenant_ual_2026.csv.gz",
		"exports/ual.json.gz",
		"exports/purview_export.jsonl.gz",
		`Cloud\Purview\UnifiedAuditLog.csv.gz`,
	}
	for _, rel := range positive {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negative := []string{
		"20260310_EvtxECmd_Output.csv",
		"123456789012_CloudTrail_us-east-1_20260310T1425Z_0001.json.gz",
		"eve.json",
		"results/manual.csv",
		"results/actual_events.json",
		"results/virtual_machines.jsonl",
		"results/firewall_rules.csv",
		"exports/UnifiedAuditLog.txt",
		"exports/UnifiedAuditLog.evtx",
	}
	for _, rel := range negative {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectContentAndConfirmContent(t *testing.T) {
	p := New()

	csvSample := writeCSV(t,
		[]string{"RecordId", "CreationDate", "RecordType", "UserIds", "Operations", "AuditData"},
		[][]string{
			{
				"aaaaaaaa-0000-0000-0000-000000000001",
				"2026-03-10T14:22:05Z",
				"1",
				"alice@example.com",
				"New-InboxRule",
				`{"CreationTime":"2026-03-10T14:22:05","Operation":"New-InboxRule","OrganizationId":"11111111-2222-3333-4444-555555555555","RecordType":1,"Workload":"Exchange","UserId":"alice@example.com"}`,
			},
		},
	)
	csvAltHeader := []byte("CreationTime,UserId,Operation,AuditData\n2026-03-10T14:22:05Z,alice@example.com,FileDownloaded,{}\n")

	jsonRecord := map[string]any{
		"CreationTime":   "2026-03-10T14:22:05",
		"Id":             "aaaaaaaa-0000-0000-0000-000000000001",
		"Operation":      "New-InboxRule",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"Workload":       "Exchange",
		"UserId":         "alice@example.com",
	}
	jsonArray := []byte(mustJSON(t, []any{jsonRecord}))
	jsonValue := []byte(mustJSON(t, map[string]any{"value": []any{jsonRecord}}))
	jsonRecords := []byte(mustJSON(t, map[string]any{"Records": []any{jsonRecord}}))
	ndjsonLine := []byte(mustJSON(t, jsonRecord) + "\n")

	// Build > 2 KiB compressed JSON and CSV fixtures and truncate to SniffLength
	// to verify truncated gzip header sniffing ignores io.ErrUnexpectedEOF safely.
	var bigJSON []map[string]any
	var bigCSVRows [][]string
	for i := 0; i < 60; i++ {
		rec := map[string]any{
			"CreationTime":   "2026-03-10T14:22:05",
			"Id":             fmt.Sprintf("aaaaaaaa-0000-0000-0000-%012d", i),
			"Operation":      "FileDownloaded",
			"OrganizationId": testTenantID,
			"RecordType":     6,
			"Workload":       "SharePoint",
			"UserId":         fmt.Sprintf("user%03d@example.com", i),
			"ClientIP":       "198.51.100.10",
			"SourceFileName": fmt.Sprintf("report-%03d-padding-00000000000000000000.xlsx", i),
		}
		bigJSON = append(bigJSON, rec)
		bigCSVRows = append(bigCSVRows, []string{
			fmt.Sprintf("aaaaaaaa-0000-0000-0000-%012d", i),
			"2026-03-10T14:22:05Z",
			"6",
			fmt.Sprintf("user%03d@example.com", i),
			"FileDownloaded",
			mustJSON(t, rec),
		})
	}
	bigJSONGZ := gzipBytes(t, []byte(mustJSON(t, map[string]any{"value": bigJSON})))
	if len(bigJSONGZ) <= parsers.SniffLength {
		t.Fatalf("expected bigJSONGZ > %d bytes, got %d", parsers.SniffLength, len(bigJSONGZ))
	}
	bigCSVGZ := gzipBytes(t, writeCSV(t, []string{"RecordId", "CreationDate", "RecordType", "UserIds", "Operations", "AuditData"}, bigCSVRows))
	if len(bigCSVGZ) <= parsers.SniffLength {
		t.Fatalf("expected bigCSVGZ > %d bytes, got %d", parsers.SniffLength, len(bigCSVGZ))
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"csv_standard", csvSample},
		{"csv_alt_headers", csvAltHeader},
		{"csv_bom", append([]byte{0xef, 0xbb, 0xbf}, csvSample...)},
		{"json_array", jsonArray},
		{"json_value_wrapper", jsonValue},
		{"json_records_wrapper", jsonRecords},
		{"ndjson", ndjsonLine},
		{"full_json_gz", gzipBytes(t, jsonValue)},
		{"full_csv_gz", gzipBytes(t, csvSample)},
		{"truncated_512b_json_gz", bigJSONGZ[:parsers.SniffLength]},
		{"truncated_512b_csv_gz", bigCSVGZ[:parsers.SniffLength]},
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
		{"plain_text", []byte("not csv or json at all")},
		{"corrupt_gzip", []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xff, 0xff}},
		{"evtxecmd_csv", []byte("RecordNumber,EventRecordId,TimeCreated,EventId,Level,Provider,Channel,ProcessId,ThreadId,Computer,ChunkNumber,UserId,MapDescription,UserName,RemoteHost,Payload\n1,100,2026-03-10 14:22:05,4624,Information,Microsoft-Windows-Security-Auditing,Security,100,200,WKSTN01.example.com,0,S-1-5-18,Logon,SYSTEM,198.51.100.1,{}\n")},
		{"velociraptor_csv", []byte("ClientId,FlowId,Fqdn,Pid,Name,CommandLine\nC.0001,F.0001,host01.example.com,4242,bash,/bin/bash\n")},
		{"velociraptor_json", []byte(`{"ClientId":"C.1234567890abcdef","FlowId":"F.12345","Fqdn":"host01.example.com","Pid":4242,"Name":"bash","CommandLine":"/bin/bash -i"}`)},
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"analyst"},"eventTime":"2026-03-10T14:22:05Z","eventSource":"iam.amazonaws.com","eventName":"ListUsers","awsRegion":"us-east-1"}]}`)},
		{"aws_guardduty", []byte(`{"schemaVersion":"2.0","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/abc/finding/def","accountId":"123456789012","type":"UnauthorizedAccess:IAMUser/MaliciousIPCaller","severity":8}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-03-10T14:22:05.000000+0000","flow_id":123456,"event_type":"alert","src_ip":"198.51.100.5","dest_ip":"203.0.113.8","alert":{"signature":"ET TEST"}}`)},
		{"docker_json_file", []byte(`{"log":"2026-03-10T14:22:05Z INFO server started\n","stream":"stdout","time":"2026-03-10T14:22:05.123456Z"}`)},
		{"entra_id_signin", []byte(`{"id":"11111111-1111-1111-1111-111111111111","createdDateTime":"2026-03-10T14:22:05Z","userPrincipalName":"alice@example.com","appDisplayName":"Office 365","ipAddress":"198.51.100.20","status":{"errorCode":0}}`)},
		{"entra_id_directory_audit", []byte(`{"id":"22222222-2222-2222-2222-222222222222","category":"ApplicationManagement","activityDateTime":"2026-03-10T14:22:05Z","activityDisplayName":"Consent to application","operationType":"Add","result":"success"}`)},
		{"azure_activity", []byte(`{"time":"2026-03-10T14:22:05Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg1","operationName":"Microsoft.Compute/virtualMachines/write","category":"Administrative"}`)},
		{"gcp_audit", []byte(`{"insertId":"abc123","logName":"projects/example-proj/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey"}}`)},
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

func TestParseCSV_BECAndDataExfil(t *testing.T) {
	dir := t.TempDir()
	p := New()

	inboxRuleAudit := map[string]any{
		"CreationTime":   "2026-03-10T14:22:05",
		"Id":             "00000000-0000-0000-0000-000000000001",
		"Operation":      "New-InboxRule",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"ResultStatus":   "True",
		"Workload":       "Exchange",
		"UserId":         "cfo@example.com",
		"ClientIP":       "198.51.100.42:54321",
		"ObjectId":       "cfo@example.com\\HideInvoices",
		"Parameters": []map[string]any{
			{"Name": "Name", "Value": "HideInvoices"},
			{"Name": "DeleteMessage", "Value": "True"},
			{"Name": "MarkAsRead", "Value": "True"},
			{"Name": "MoveToFolder", "Value": "RSS Feeds"},
			{"Name": "ForwardTo", "Value": "drop@attacker.example.net"},
			{"Name": "SubjectContainsWords", "Value": "invoice"},
			{"Name": "AlwaysDeleteOutlookRulesBlob", "Value": "False"},
		},
	}

	setInboxRuleAudit := map[string]any{
		"CreationTime":   "2026-03-10T14:23:10Z",
		"Id":             "00000000-0000-0000-0000-000000000002",
		"Operation":      "Set-InboxRule",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"ResultStatus":   "Succeeded",
		"Workload":       "Exchange",
		"UserId":         "cfo@example.com",
		"ClientIP":       "[2001:db8::42]:44321",
		"Parameters": []map[string]any{
			{"Name": "Identity", "Value": "HideInvoices"},
			{"Name": "RedirectTo", "Value": "relay@attacker.example.net"},
			{"Name": "ForwardAsAttachmentTo", "Value": "archive@attacker.example.net"},
		},
	}

	mailboxPermAudit := map[string]any{
		"CreationTime":   "2026-03-10 14:25:00",
		"Id":             "00000000-0000-0000-0000-000000000003",
		"Operation":      "Add-MailboxPermission",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"ResultStatus":   "True",
		"Workload":       "Exchange",
		"UserId":         "admin-compromised@example.com",
		"ClientIP":       "203.0.113.19",
		"ObjectId":       "cfo@example.com",
		"Parameters": []map[string]any{
			{"Name": "Identity", "Value": "cfo@example.com"},
			{"Name": "User", "Value": "svc-delegate@example.com"},
			{"Name": "AccessRights", "Value": "FullAccess"},
		},
	}

	recipientPermAudit := map[string]any{
		"Id":             "00000000-0000-0000-0000-000000000004",
		"Operation":      "Add-RecipientPermission",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"ResultStatus":   "True",
		"Workload":       "Exchange",
		"UserId":         "admin-compromised@example.com",
		"ClientIP":       "203.0.113.19:60001",
		"ObjectId":       "cfo@example.com",
		"Parameters": []map[string]any{
			{"Name": "Identity", "Value": "cfo@example.com"},
			{"Name": "Trustee", "Value": "svc-delegate@example.com"},
			{"Name": "AccessRights", "Value": "SendAs"},
		},
	}

	oauthConsentAudit := map[string]any{
		"CreationTime":   "2026-03-10T14:30:00Z",
		"Id":             "00000000-0000-0000-0000-000000000005",
		"Operation":      "Consent to application",
		"OrganizationId": testTenantID,
		"RecordType":     8,
		"ResultStatus":   "Success",
		"Workload":       "AzureActiveDirectory",
		"UserId":         "alice@example.com",
		"ClientIP":       "203.0.113.55",
		"ObjectId":       "EvilMailerApp",
		"Target": []map[string]any{
			{"ID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "Type": 2},
			{"ID": "EvilMailerApp", "Type": 1},
		},
		"ModifiedProperties": []map[string]any{
			{
				"Name":     "ConsentAction.Permissions",
				"NewValue": `[{"ConsentType":"AllPrincipals","PrincipalId":null,"ResourceId":"00000003-0000-0000-c000-000000000000","Scope":"Mail.Read Mail.ReadWrite Files.Read.All"}]`,
				"OldValue": "",
			},
			{
				"Name":     "AppRole.Id",
				"NewValue": "99999999-8888-7777-6666-555555555555",
				"OldValue": "",
			},
			{
				"Name":     "AppRole.Value",
				"NewValue": "RoleManagement.ReadWrite.Directory",
				"OldValue": "",
			},
		},
	}

	fileDownloadAudit := map[string]any{
		"CreationTime":   "2026-03-10T14:40:00",
		"Id":             "00000000-0000-0000-0000-000000000006",
		"Operation":      "FileDownloaded",
		"OrganizationId": testTenantID,
		"RecordType":     6,
		"ResultStatus":   "Succeeded",
		"Workload":       "OneDrive",
		"UserId":         "alice@example.com",
		"ClientIP":       "198.51.100.88:52100",
		"ObjectId":       "https://example-my.sharepoint.com/personal/alice_example_com/Documents/Q1_Financials.xlsx",
		"SourceFileName": "Q1_Financials.xlsx",
	}

	csvBytes := writeCSV(t,
		[]string{"RecordId", "CreationDate", "RecordType", "UserIds", "Operations", "AuditData"},
		[][]string{
			{"00000000-0000-0000-0000-000000000001", "3/10/2026 2:22:05 PM", "1", "cfo@example.com", "New-InboxRule", mustJSON(t, inboxRuleAudit)},
			{"00000000-0000-0000-0000-000000000002", "3/10/2026 2:23:10 PM", "1", "cfo@example.com", "Set-InboxRule", mustJSON(t, setInboxRuleAudit)},
			{"00000000-0000-0000-0000-000000000003", "3/10/2026 2:25:00 PM", "1", "admin-compromised@example.com", "Add-MailboxPermission", mustJSON(t, mailboxPermAudit)},
			// Row 4 tests US CreationDate fallback ("3/10/2026 2:26:15 PM") when AuditData has no CreationTime.
			{"00000000-0000-0000-0000-000000000004", "3/10/2026 2:26:15 PM", "1", "admin-compromised@example.com", "Add-RecipientPermission", mustJSON(t, recipientPermAudit)},
			{"00000000-0000-0000-0000-000000000005", "3/10/2026 2:30:00 PM", "8", "alice@example.com", "Consent to application", mustJSON(t, oauthConsentAudit)},
			{"00000000-0000-0000-0000-000000000006", "3/10/2026 2:40:00 PM", "6", "alice@example.com", "FileDownloaded", mustJSON(t, fileDownloadAudit)},
		},
	)

	csvPath := filepath.Join(dir, "UnifiedAuditLog_BEC.csv")
	if err := os.WriteFile(csvPath, csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.Parse(csvPath)
	if err != nil {
		t.Fatalf("Parse CSV failed: %v", err)
	}
	if len(res.Events) != 6 || len(res.Raw) != 6 {
		t.Fatalf("got %d events / %d raw, want 6/6", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 6 || res.Coverage.Mapped != 6 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// 0: New-InboxRule
	ev0 := res.Events[0]
	if !ev0.Timestamp.Equal(time.Date(2026, 3, 10, 14, 22, 5, 0, time.UTC)) {
		t.Errorf("ev0.Timestamp = %v", ev0.Timestamp)
	}
	if ev0.Host != "m365:"+testTenantID || ev0.User != "cfo@example.com" || ev0.NetworkSource != "198.51.100.42" {
		t.Errorf("ev0 core fields = host:%q user:%q ip:%q", ev0.Host, ev0.User, ev0.NetworkSource)
	}
	if ev0.EventType != "m365_ual_entry" || ev0.ArtifactType != "m365_unified_audit_log" || ev0.Parser != "m365ual@1" {
		t.Errorf("ev0 identity = %q/%q/%q", ev0.EventType, ev0.ArtifactType, ev0.Parser)
	}
	wantExtra0 := map[string]string{
		"cloud_provider":     "microsoft365",
		"record_type":        "1",
		"workload":           "Exchange",
		"operation":          "New-InboxRule",
		"user_id":            "cfo@example.com",
		"client_ip":          "198.51.100.42",
		"organization_id":    testTenantID,
		"result_status":      "True",
		"object_id":          "cfo@example.com\\HideInvoices",
		"inbox_rule_name":    "HideInvoices",
		"inbox_rule_actions": "DeleteMessage=True; MarkAsRead=True; MoveToFolder=RSS Feeds; ForwardTo=drop@attacker.example.net; SubjectContainsWords=invoice",
	}
	for k, want := range wantExtra0 {
		if got := ev0.Extra[k]; got != want {
			t.Errorf("ev0.Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if ev0.Extra["audit_summary"] == "" || ev0.Extra["claim_note"] == "" {
		t.Errorf("ev0 missing audit_summary or claim_note")
	}

	// 1: Set-InboxRule with [IPv6]:port stripping + Identity fallback
	ev1 := res.Events[1]
	if ev1.NetworkSource != "2001:db8::42" || ev1.Extra["client_ip"] != "2001:db8::42" {
		t.Errorf("ev1 IPv6 stripping failed: net=%q extra=%q", ev1.NetworkSource, ev1.Extra["client_ip"])
	}
	if ev1.Extra["inbox_rule_name"] != "HideInvoices" {
		t.Errorf("ev1 inbox_rule_name = %q, want HideInvoices", ev1.Extra["inbox_rule_name"])
	}
	if ev1.Extra["inbox_rule_actions"] != "RedirectTo=relay@attacker.example.net; ForwardAsAttachmentTo=archive@attacker.example.net" {
		t.Errorf("ev1 inbox_rule_actions = %q", ev1.Extra["inbox_rule_actions"])
	}

	// 2: Add-MailboxPermission (space-separated UTC timestamp)
	ev2 := res.Events[2]
	if !ev2.Timestamp.Equal(time.Date(2026, 3, 10, 14, 25, 0, 0, time.UTC)) {
		t.Errorf("ev2.Timestamp = %v", ev2.Timestamp)
	}
	if ev2.Extra["delegate_user"] != "svc-delegate@example.com" || ev2.Extra["access_rights"] != "FullAccess" {
		t.Errorf("ev2 delegation = user:%q rights:%q", ev2.Extra["delegate_user"], ev2.Extra["access_rights"])
	}

	// 3: Add-RecipientPermission (US CreationDate fallback + Trustee + SendAs)
	ev3 := res.Events[3]
	if !ev3.Timestamp.Equal(time.Date(2026, 3, 10, 14, 26, 15, 0, time.UTC)) {
		t.Errorf("ev3.Timestamp = %v, want 2026-03-10 14:26:15 UTC", ev3.Timestamp)
	}
	if ev3.NetworkSource != "203.0.113.19" {
		t.Errorf("ev3.NetworkSource = %q, want 203.0.113.19", ev3.NetworkSource)
	}
	if ev3.Extra["delegate_user"] != "svc-delegate@example.com" || ev3.Extra["access_rights"] != "SendAs" {
		t.Errorf("ev3 delegation = user:%q rights:%q", ev3.Extra["delegate_user"], ev3.Extra["access_rights"])
	}

	// 4: Consent to application
	ev4 := res.Events[4]
	if ev4.Extra["oauth_app_id"] != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Errorf("ev4 oauth_app_id = %q", ev4.Extra["oauth_app_id"])
	}
	wantPerms := "Mail.Read, Mail.ReadWrite, Files.Read.All, RoleManagement.ReadWrite.Directory"
	if ev4.Extra["oauth_permissions"] != wantPerms {
		t.Errorf("ev4 oauth_permissions = %q, want %q", ev4.Extra["oauth_permissions"], wantPerms)
	}

	// 5: FileDownloaded
	ev5 := res.Events[5]
	if ev5.NetworkSource != "198.51.100.88" || ev5.Extra["source_file_name"] != "Q1_Financials.xlsx" {
		t.Errorf("ev5 file download = ip:%q file:%q", ev5.NetworkSource, ev5.Extra["source_file_name"])
	}
	if ev5.Extra["object_id"] != "https://example-my.sharepoint.com/personal/alice_example_com/Documents/Q1_Financials.xlsx" {
		t.Errorf("ev5 object_id = %q", ev5.Extra["object_id"])
	}
}

func TestParseFormats_JSONArray_Wrappers_NDJSON_Gzip(t *testing.T) {
	dir := t.TempDir()
	p := New()

	records := []map[string]any{
		{
			"CreationTime":   "2026-03-10T15:00:00Z",
			"Id":             "10000000-0000-0000-0000-000000000001",
			"Operation":      "FileSyncDownloadedFull",
			"OrganizationId": testTenantID,
			"RecordType":     6,
			"ResultStatus":   "Succeeded",
			"Workload":       "SharePoint",
			"UserId":         "bob@example.org",
			"ClientIP":       "198.51.100.77",
			"ObjectId":       "https://example.sharepoint.com/sites/Finance/Shared Documents/Payroll.csv",
			"SourceFileName": "Payroll.csv",
		},
		{
			"CreationTime":   "2026-03-10T15:05:00Z",
			"Id":             "10000000-0000-0000-0000-000000000002",
			"Operation":      "Add delegated permission grant.",
			"OrganizationId": testTenantID,
			"RecordType":     8,
			"ResultStatus":   "Success",
			"Workload":       "AzureActiveDirectory",
			"UserId":         "admin@example.org",
			"ClientIP":       "203.0.113.88",
			"AppId":          "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
			"ModifiedProperties": []map[string]any{
				{
					"Name":     "DelegatedPermissionGrant.Scope",
					"NewValue": "[ConsentType: AllPrincipals, PrincipalId: , Scope: Mail.Read Files.Read.All]",
				},
			},
		},
	}

	// 1. JSON array
	arrayBytes := []byte(mustJSON(t, records))
	arrayPath := filepath.Join(dir, "m365_array.json")
	if err := os.WriteFile(arrayPath, arrayBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. {"value":[...]} wrapper
	valueBytes := []byte(mustJSON(t, map[string]any{"value": records}))
	valuePath := filepath.Join(dir, "m365_value.json")
	if err := os.WriteFile(valuePath, valueBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. {"Records":[...]} wrapper
	recordsBytes := []byte(mustJSON(t, map[string]any{"Records": records}))
	recordsPath := filepath.Join(dir, "m365_records.json")
	if err := os.WriteFile(recordsPath, recordsBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. NDJSON .jsonl
	var ndjsonBuf bytes.Buffer
	for _, r := range records {
		ndjsonBuf.WriteString(mustJSON(t, r))
		ndjsonBuf.WriteByte('\n')
	}
	ndjsonPath := filepath.Join(dir, "o365_stream.jsonl")
	if err := os.WriteFile(ndjsonPath, ndjsonBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. .json.gz
	jsonGZPath := filepath.Join(dir, "purview_export.json.gz")
	if err := os.WriteFile(jsonGZPath, gzipBytes(t, valueBytes), 0o600); err != nil {
		t.Fatal(err)
	}

	// 6. .csv.gz
	csvBytes := writeCSV(t,
		[]string{"CreationDate", "UserIds", "Operations", "AuditData"},
		[][]string{
			{"2026-03-10T15:00:00Z", "bob@example.org", "FileSyncDownloadedFull", mustJSON(t, records[0])},
			{"2026-03-10T15:05:00Z", "admin@example.org", "Add delegated permission grant.", mustJSON(t, records[1])},
		},
	)
	csvGZPath := filepath.Join(dir, "UnifiedAuditLog.csv.gz")
	if err := os.WriteFile(csvGZPath, gzipBytes(t, csvBytes), 0o600); err != nil {
		t.Fatal(err)
	}

	// 7. PowerShell Search-UnifiedAuditLog | ConvertTo-Json (stringified AuditData)
	psWrapped := []map[string]any{
		{"CreationDate": "2026-03-10T15:00:00Z", "UserIds": "bob@example.org", "Operations": "FileSyncDownloadedFull", "RecordType": 6, "AuditData": mustJSON(t, records[0])},
		{"CreationDate": "2026-03-10T15:05:00Z", "UserIds": "admin@example.org", "Operations": "Add delegated permission grant.", "RecordType": 8, "AuditData": mustJSON(t, records[1])},
	}
	psPath := filepath.Join(dir, "ual_powershell.json")
	if err := os.WriteFile(psPath, []byte(mustJSON(t, psWrapped)), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"json_array", arrayPath},
		{"value_wrapper", valuePath},
		{"records_wrapper", recordsPath},
		{"ndjson", ndjsonPath},
		{"json_gz", jsonGZPath},
		{"csv_gz", csvGZPath},
		{"powershell_convertto_json", psPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := p.Parse(tc.path)
			if err != nil {
				t.Fatalf("Parse(%s): %v", tc.name, err)
			}
			if len(res.Events) != 2 || len(res.Raw) != 2 {
				t.Fatalf("got %d/%d events/raw, want 2/2", len(res.Events), len(res.Raw))
			}
			if res.Coverage == nil || res.Coverage.RecordsRead != 2 || res.Coverage.Mapped != 2 || res.Coverage.Unmapped != 0 {
				t.Fatalf("unexpected coverage: %+v", res.Coverage)
			}
			ev0 := res.Events[0]
			if ev0.Extra["source_file_name"] != "Payroll.csv" || ev0.Extra["workload"] != "SharePoint" || ev0.NetworkSource != "198.51.100.77" {
				t.Errorf("ev0 mismatch: %+v", ev0.Extra)
			}
			ev1 := res.Events[1]
			if ev1.Extra["oauth_app_id"] != "bbbbbbbb-cccc-dddd-eeee-ffffffffffff" {
				t.Errorf("ev1 oauth_app_id = %q", ev1.Extra["oauth_app_id"])
			}
			if ev1.Extra["oauth_permissions"] != "Mail.Read, Files.Read.All" {
				t.Errorf("ev1 oauth_permissions = %q, want Mail.Read, Files.Read.All", ev1.Extra["oauth_permissions"])
			}
		})
	}
}

func TestSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	p := New()

	secrets := []string{
		"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.SyntheticSigValue12345",
		"OAuthAccessTokenSynthetic999888",
		"OAuthRefreshTokenSynthetic777666",
		"ClientSecretSynthetic555444",
		"AdminPasswordSynthetic333222!",
		"FAKE_PEM_PRIVATE_KEY_BODY_XYZ",
		"UrlBasicSecretPass88",
		"InlineQuerySecretTok77",
	}

	auditObj := map[string]any{
		"CreationTime":   "2026-03-10T16:00:00Z",
		"Id":             "20000000-0000-0000-0000-000000000001",
		"Operation":      "New-InboxRule",
		"OrganizationId": testTenantID,
		"RecordType":     1,
		"ResultStatus":   "True",
		"Workload":       "Exchange",
		"UserId":         "alice@example.com",
		"ClientIP":       "198.51.100.60:44300",
		"ObjectId":       "https://admin:" + secrets[6] + "@mail.example.com/hook?client_secret=" + secrets[7],
		"UserAgent":      "custom-agent Authorization: Bearer " + secrets[0],
		"accessToken":    secrets[1],
		"refreshToken":   secrets[2],
		"clientSecret":   secrets[3],
		"password":       secrets[4],
		"Parameters": []map[string]any{
			{"Name": "Name", "Value": "SyncRule"},
			{"Name": "ClientSecret", "Value": secrets[3]},
			{"Name": "Password", "Value": secrets[4]},
			{"Name": "ForwardTo", "Value": "drop@attacker.example.net"},
			{"Name": "SubjectContainsWords", "Value": "Bearer " + secrets[0]},
		},
		"ModifiedProperties": []map[string]any{
			{"Name": "AccessToken", "NewValue": secrets[1], "OldValue": ""},
			{"Name": "PrivateKey", "NewValue": "-----BEGIN PRIVATE KEY-----\n" + secrets[5] + "\n-----END PRIVATE KEY-----"},
			{"Name": "EmbeddedConfig", "NewValue": `{"client_secret":"` + secrets[3] + `","access_token":"` + secrets[1] + `"}`},
		},
	}

	// Test BOTH JSON and CSV-with-nested-AuditData paths for zero leakage.
	jsonPath := filepath.Join(dir, "m365_secrets.json")
	if err := os.WriteFile(jsonPath, []byte(mustJSON(t, map[string]any{"value": []any{auditObj}})), 0o600); err != nil {
		t.Fatal(err)
	}
	csvPath := filepath.Join(dir, "m365_secrets.csv")
	csvData := writeCSV(t,
		[]string{"CreationDate", "UserIds", "Operations", "AuditData"},
		[][]string{
			{"2026-03-10T16:00:00Z", "alice@example.com", "New-InboxRule", mustJSON(t, auditObj)},
		},
	)
	if err := os.WriteFile(csvPath, csvData, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"json", jsonPath},
		{"csv", csvPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := p.Parse(tc.path)
			if err != nil {
				t.Fatalf("Parse(%s): %v", tc.name, err)
			}
			if len(res.Events) != 1 || len(res.Raw) != 1 {
				t.Fatalf("got %d/%d, want 1/1", len(res.Events), len(res.Raw))
			}
			ev := res.Events[0]
			rawStr := res.Raw[0].Raw

			for _, sec := range secrets {
				if strings.Contains(ev.CommandLine, sec) {
					t.Errorf("%s CommandLine leaked secret %q: %s", tc.name, sec, ev.CommandLine)
				}
				if strings.Contains(rawStr, sec) {
					t.Errorf("%s RawEvidence leaked secret %q: %s", tc.name, sec, rawStr)
				}
				for k, v := range ev.Extra {
					if strings.Contains(v, sec) {
						t.Errorf("%s Extra[%q] leaked secret %q: %s", tc.name, k, sec, v)
					}
				}
			}

			if !strings.Contains(rawStr, "[REDACTED]") {
				t.Errorf("%s expected [REDACTED] marker in RawEvidence: %s", tc.name, rawStr)
			}
			if ev.Extra["inbox_rule_name"] != "SyncRule" {
				t.Errorf("%s expected non-secret inbox_rule_name preserved, got %q", tc.name, ev.Extra["inbox_rule_name"])
			}
		})
	}
}

func TestStreamingCoverageInvariantsAndControls(t *testing.T) {
	dir := t.TempDir()
	p := New()

	const totalMapped = 300 // > batchEvents (256) to verify multi-batch streaming
	const totalUndated = 3
	const totalUnmapped = 4

	// Build JSON fixture with mapped, undated, and unmapped records.
	jsonRecs := make([]map[string]any, 0, totalMapped+totalUnmapped)
	csvRows := make([][]string, 0, totalMapped+totalUnmapped)
	for i := 0; i < totalMapped; i++ {
		rec := map[string]any{
			"Id":             fmt.Sprintf("30000000-0000-0000-0000-%012d", i),
			"Operation":      "FileDownloaded",
			"OrganizationId": testTenantID,
			"RecordType":     6,
			"Workload":       "SharePoint",
			"UserId":         "stream-user@example.com",
			"ClientIP":       "198.51.100.99",
			"SourceFileName": fmt.Sprintf("doc-%03d.pdf", i),
		}
		csvDate := ""
		if i >= totalUndated {
			rec["CreationTime"] = "2026-03-10T17:00:00Z"
			csvDate = "2026-03-10T17:00:00Z"
		}
		jsonRecs = append(jsonRecs, rec)
		csvRows = append(csvRows, []string{csvDate, "stream-user@example.com", "FileDownloaded", mustJSON(t, rec)})
	}
	for i := 0; i < totalUnmapped; i++ {
		jsonRecs = append(jsonRecs, map[string]any{"unrelated": i})
		csvRows = append(csvRows, []string{"", "stream-user@example.com", "", `{"unrelated":true}`})
	}

	jsonPath := filepath.Join(dir, "m365_stream.json")
	if err := os.WriteFile(jsonPath, []byte(mustJSON(t, map[string]any{"value": jsonRecs})), 0o600); err != nil {
		t.Fatal(err)
	}
	csvPath := filepath.Join(dir, "m365_stream.csv")
	if err := os.WriteFile(csvPath, writeCSV(t, []string{"CreationDate", "UserIds", "Operations", "AuditData"}, csvRows), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"json_stream", jsonPath},
		{"csv_stream", csvPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var batches, received, undated int
			cov, err := p.ParseStream(context.Background(), tc.path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
				batches++
				if len(batch.Events) != len(batch.Raw) {
					t.Fatalf("batch %d event/raw mismatch: %d vs %d", batches, len(batch.Events), len(batch.Raw))
				}
				for i, ev := range batch.Events {
					if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
						t.Fatalf("batch %d[%d] SourceReference mismatch: %q vs %q", batches, i, ev.SourceReference, batch.Raw[i].SourceReference)
					}
					if ev.Timestamp.IsZero() {
						undated++
					}
				}
				received += len(batch.Events)
				return nil
			})
			if err != nil {
				t.Fatalf("ParseStream(%s): %v", tc.name, err)
			}
			if batches < 2 {
				t.Errorf("expected >= 2 batches, got %d", batches)
			}
			if cov == nil {
				t.Fatal("expected non-nil coverage")
			}
			emitted := cov.Mapped
			if cov.EmittedEvents != nil {
				emitted = *cov.EmittedEvents
			}
			if emitted != received || emitted < cov.Mapped || cov.Mapped != totalMapped || cov.Unmapped != totalUnmapped || cov.RecordsRead != totalMapped+totalUnmapped || cov.Mapped+cov.Unmapped != cov.RecordsRead || cov.Undated != undated || undated != totalUndated {
				t.Fatalf("coverage invariant failure: cov=%+v received=%d undated=%d", cov, received, undated)
			}

			// Verify ParseWithContext parity.
			res, err := p.ParseWithContext(tc.path, parsers.ParseContext{})
			if err != nil {
				t.Fatalf("ParseWithContext(%s): %v", tc.name, err)
			}
			if len(res.Events) != received || res.Coverage.RecordsRead != cov.RecordsRead || res.Coverage.Mapped != cov.Mapped || res.Coverage.Unmapped != cov.Unmapped || res.Coverage.Undated != cov.Undated {
				t.Fatalf("ParseWithContext mismatch: len=%d cov=%+v", len(res.Events), res.Coverage)
			}
		})
	}

	// Empty file -> zero coverage, nil error.
	emptyPath := filepath.Join(dir, "m365_empty.csv")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if cov, err := p.ParseStream(context.Background(), emptyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("unexpected batch for empty file")
		return nil
	}); err != nil || cov.RecordsRead != 0 || cov.Mapped != 0 {
		t.Fatalf("empty file: cov=%+v err=%v", cov, err)
	}

	// Header-only CSV -> zero coverage, nil error.
	headerOnlyPath := filepath.Join(dir, "m365_header_only.csv")
	if err := os.WriteFile(headerOnlyPath, []byte("CreationDate,UserIds,Operations,AuditData\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cov, err := p.ParseStream(context.Background(), headerOnlyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("unexpected batch for header-only CSV")
		return nil
	}); err != nil || cov.RecordsRead != 0 || cov.Mapped != 0 {
		t.Fatalf("header-only CSV: cov=%+v err=%v", cov, err)
	}

	// Sink error must stop streaming immediately and propagate the exact error.
	sentinel := errors.New("sink stop")
	sinkCalls := 0
	if _, err := p.ParseStream(context.Background(), jsonPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		sinkCalls++
		return sentinel
	}); !errors.Is(err, sentinel) || sinkCalls != 1 {
		t.Fatalf("sink error handling: err=%v sinkCalls=%d", err, sinkCalls)
	}

	// Context cancellation stops streaming cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.ParseStream(ctx, csvPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Corrupt gzip returns error and increments RecordsFailed.
	corruptGZPath := filepath.Join(dir, "m365_corrupt.json.gz")
	if err := os.WriteFile(corruptGZPath, []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	if cov, err := p.ParseStream(context.Background(), corruptGZPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	}); err == nil || cov == nil || cov.RecordsFailed == 0 {
		t.Fatalf("corrupt gzip: cov=%+v err=%v", cov, err)
	}
}
