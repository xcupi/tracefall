package macosunifiedlog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pierrec/lz4/v4"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestIdentityAndInterfaces(t *testing.T) {
	p := New()
	if got := p.Name(); got != "macosunifiedlog@1" {
		t.Fatalf("Name() = %q, want %q", got, "macosunifiedlog@1")
	}
	if got := p.ArtifactType(); got != "macos_unified_log" {
		t.Fatalf("ArtifactType() = %q, want %q", got, "macos_unified_log")
	}
	var _ parsers.ArtifactParser = p
	var _ parsers.ContextualParser = p
	var _ parsers.ContentDetector = p
	var _ parsers.ContentConfirmer = p
	var _ parsers.StreamingParser = p
}

func TestDetectFilenames(t *testing.T) {
	p := New()
	accept := []string{
		"0000000000000001.tracev3",
		"private/var/db/diagnostics/Persist/0000000000000001.tracev3",
		"system_logs.logarchive/Persist/00000001.TRACEV3",
		"macos_unified_2026.ndjson",
		"macos-unified-export.jsonl.gz",
		"unifiedlog.json",
		"unified_log_dump.json.gz",
		"unified-log.log",
		"logshow_output.ndjson.gz",
		"log_show_2026.jsonl",
		"log-show.log.gz",
		"apple_unified_events.json",
		"var/db/diagnostics/host.logarchive/export.ndjson",
		"host.logarchive/sub/entries.jsonl.gz",
		`evidence\host.logarchive\dump.json`,
	}
	for _, rel := range accept {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	reject := []string{
		"",
		"._0000000000000001.tracev3",
		"system_logs.logarchive/Persist/._00000001.tracev3",
		"host.logarchive/._export.ndjson",
		"._macos_unified.ndjson",
		"host.logarchive/Info.plist",
		"host.logarchive/timesync/00000001.timesync",
		"cloudtrail.json",
		"aws_cloudtrail_2026.json.gz",
		"eve.json",
		"var/log/audit/audit.log",
		"kube-audit.jsonl",
		"docker-json.log",
		"velociraptor.jsonl",
		"system.log",
		"macos_unified.txt",
		"macos_unified.plist",
	}
	for _, rel := range reject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	logShowNDJSON := []byte(`{"timestamp":"2026-05-10 14:22:31.123456-0700","eventMessage":"Gatekeeper assessment succeeded","subsystem":"com.apple.syspolicy.exec","category":"default","processImagePath":"/usr/libexec/syspolicyd","processID":412,"machTimestamp":987654321}` + "\n")
	logShowArray := []byte("[\n" + `{"timestamp":"2026-05-10 14:22:31.123456-0700","eventMessage":"sudo: alice : TTY=ttys001","processImagePath":"/usr/bin/sudo","processID":510}` + "\n]")
	mandiantTZ := []byte(`{"timestamp":"2026-05-10T21:22:31.123456Z","message":"Accepted publickey for bob from 203.0.113.45 port 54321 ssh2","subsystem":"com.apple.openssh","category":"sshd","process":"/usr/sbin/sshd","pid":812,"event_type":"Log","timezone_name":"America/Los_Angeles"}` + "\n")
	mandiantSubCatPID := []byte(`{"timestamp":1746912151123456789,"message":"TCC access granted","subsystem":"com.apple.TCC","category":"access","pid":315}` + "\n")
	mandiantLibUUID := []byte(`{"timestamp":"2026-05-10T21:22:31Z","message":"Firewall blocked connection","library_uuid":"11111111-2222-3333-4444-555555555555"}` + "\n")
	gzLogShow := gzipBytes(t, logShowNDJSON)
	tracev3Bytes := buildSyntheticTraceV3(t, 1746886951, 250000, -420, 1, "23F79", "MacBookPro18,3", "/var/db/timezone/zoneinfo/America/Los_Angeles", nil)

	positives := []struct {
		name string
		data []byte
	}{
		{"log_show_ndjson", logShowNDJSON},
		{"log_show_array", logShowArray},
		{"log_show_ndjson_bom", append([]byte{0xef, 0xbb, 0xbf}, logShowNDJSON...)},
		{"log_show_gzip", gzLogShow},
		{"log_show_gzip_truncated_sniff", gzLogShow[:min(len(gzLogShow), 128)]},
		{"mandiant_timezone_name", mandiantTZ},
		{"mandiant_subsystem_category_pid", mandiantSubCatPID},
		{"mandiant_library_uuid", mandiantLibUUID},
		{"binary_tracev3", tracev3Bytes[:min(len(tracev3Bytes), 512)]},
	}
	for _, tc := range positives {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			if !p.DetectContent(tc.data) {
				t.Errorf("DetectContent(%s) = false, want true", tc.name)
			}
			if !p.ConfirmContent(tc.data) {
				t.Errorf("ConfirmContent(%s) = false, want true", tc.name)
			}
		})
	}

	// Build malformed tracev3 headers to test strict header validation.
	badSubtag := make([]byte, 64)
	binary.LittleEndian.PutUint32(badSubtag[0:4], 0x00001000)
	binary.LittleEndian.PutUint32(badSubtag[4:8], 0x00000099)
	binary.LittleEndian.PutUint64(badSubtag[8:16], 0x80)

	badSmallSize := make([]byte, 64)
	binary.LittleEndian.PutUint32(badSmallSize[0:4], 0x00001000)
	binary.LittleEndian.PutUint32(badSmallSize[4:8], 0x00000011)
	binary.LittleEndian.PutUint64(badSmallSize[8:16], 0x20)

	badHugeSize := make([]byte, 64)
	binary.LittleEndian.PutUint32(badHugeSize[0:4], 0x00001000)
	binary.LittleEndian.PutUint32(badHugeSize[4:8], 0x00000011)
	binary.LittleEndian.PutUint64(badHugeSize[8:16], 100000)

	negatives := []struct {
		name string
		data []byte
	}{
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","awsRegion":"us-east-1","eventSource":"iam.amazonaws.com","eventName":"CreateUser","eventMessage":"decoy"}]}`)},
		{"gcp_audit", []byte(`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog"},"logName":"projects/demo/logs/cloudaudit.googleapis.com%2Factivity","message":"decoy","processImagePath":"/bin/x"}`)},
		{"k8s_audit", []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"a1","verb":"create","eventMessage":"decoy"}`)},
		{"suricata_eve_flow", []byte(`{"timestamp":"2026-05-10T10:00:00Z","flow_id":12345,"event_type":"alert","src_ip":"198.51.100.10","dest_ip":"203.0.113.5","message":"alert","subsystem":"ids","category":"net","pid":1}`)},
		{"m365_ual", []byte(`{"CreationTime":"2026-05-10T10:00:00Z","Operation":"UserLoggedIn","AuditData":"{\"UserId\":\"alice@example.com\"}","eventMessage":"decoy"}`)},
		{"docker_container", []byte(`{"log":"2026-05-10 started\n","stream":"stdout","time":"2026-05-10T10:00:00Z","message":"decoy","timezone_name":"UTC"}`)},
		{"velociraptor", []byte(`{"ClientId":"C.0123456789abcdef","Hostname":"mac01","message":"result","subsystem":"vql","category":"hunt","pid":100}`)},
		{"generic_json", []byte(`{"timestamp":"2026-05-10T10:00:00Z","level":"info","message":"hello world"}`)},
		{"random_binary_elf", []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{"random_binary_png", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}},
		{"tracev3_bad_subtag", badSubtag},
		{"tracev3_small_size", badSmallSize},
		{"tracev3_huge_size", badHugeSize},
		{"gzip_cloudtrail", gzipBytes(t, []byte(`{"Records":[{"eventVersion":"1.08","awsRegion":"us-east-1","eventName":"GetCallerIdentity"}]}`))},
		{"too_short", []byte(`{"a":1}`)},
	}
	for _, tc := range negatives {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if p.DetectContent(tc.data) {
				t.Errorf("DetectContent(%s) = true, want false", tc.name)
			}
			if p.ConfirmContent(tc.data) {
				t.Errorf("ConfirmContent(%s) = true, want false", tc.name)
			}
		})
	}
}

func TestParseLogShowNDJSONAndSecurityDomains(t *testing.T) {
	lines := []string{
		// 1. Gatekeeper / XProtect (syspolicyd)
		`{"timestamp":"2026-05-10 14:22:31.123456-0700","eventMessage":"GK evaluate /Applications/Example.app blocked by XProtect","subsystem":"com.apple.syspolicy.exec","category":"default","processImagePath":"/usr/libexec/syspolicyd","senderImagePath":"/System/Library/PrivateFrameworks/SystemPolicy.framework/SystemPolicy","processID":412,"threadID":901,"userID":0,"messageType":"Default","eventType":"logEvent","activityIdentifier":1001,"machTimestamp":1234567890}`,
		// 2. Auth / sudo with username extraction
		`{"timestamp":"2026-05-10 14:23:00-0700","eventMessage":"sudo: alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/dscl . -read /Users/alice","subsystem":"com.apple.Authorization","category":"sudo","processImagePath":"/usr/bin/sudo","senderImagePath":"/usr/bin/sudo","processID":510,"threadID":902,"userID":501,"messageType":"Info","eventType":"logEvent","machTimestamp":1234569000}`,
		// 3. SSH remote access with IPv4 and user extraction
		`{"timestamp":"2026-05-10 21:24:15.500000+0000","eventMessage":"Accepted publickey for bob from 203.0.113.45 port 54321 ssh2","subsystem":"com.apple.openssh","category":"sshd","processImagePath":"/usr/sbin/sshd","senderImagePath":"/usr/sbin/sshd","processID":812,"userID":0,"messageType":"Default","eventType":"logEvent"}`,
		// 4. ScreenSharing remote access with client= IP
		`{"timestamp":"2026-05-10T21:25:00Z","eventMessage":"Authentication succeeded for user carol client=198.51.100.10","subsystem":"com.apple.screensharing","category":"auth","processImagePath":"/System/Library/CoreServices/RemoteManagement/ScreensharingAgent.bundle/Contents/MacOS/ScreensharingAgent","processID":900,"userID":502,"messageType":"Default","eventType":"logEvent"}`,
		// 5. ARD remote address extraction
		`{"timestamp":"2026-05-10T21:26:00Z","eventMessage":"Remote management session established remote address 203.0.113.9","subsystem":"com.apple.RemoteManagement","category":"session","processImagePath":"/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent","processID":905,"userID":0,"messageType":"Info","eventType":"logEvent"}`,
		// 6. TCC
		`{"timestamp":"2026-05-10T21:27:00Z","eventMessage":"Prompting for kTCCServiceSystemPolicyAllFiles","subsystem":"com.apple.TCC","category":"access","processImagePath":"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd","processID":315,"userID":0,"messageType":"Default","eventType":"logEvent"}`,
		// 7. Firewall (ALF / socketfilterfw)
		`{"timestamp":"2026-05-10T21:28:00Z","eventMessage":"Allow incoming connection from 2001:db8::42","subsystem":"com.apple.alf","category":"firewall","processImagePath":"/usr/libexec/ApplicationFirewall/socketfilterfw","processID":280,"userID":0,"messageType":"Default","eventType":"logEvent"}`,
		// 8. Trailing log show ndjson summary footer -> unmapped
		`{"finished":1}`,
	}

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "macos_unified_export.ndjson")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	pc := parsers.ParseContext{EvidencePath: "var/log/macos_unified_export.ndjson"}
	res, err := p.ParseWithContext(path, pc)
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}

	if res.Coverage == nil {
		t.Fatal("Coverage is nil")
	}
	if res.Coverage.RecordsRead != 8 || res.Coverage.Mapped != 7 || res.Coverage.Unmapped != 1 || res.Coverage.Undated != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}
	if res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != 7 {
		t.Fatalf("EmittedEvents = %v, want 7", res.Coverage.EmittedEvents)
	}
	if len(res.Events) != 7 || len(res.Raw) != 7 {
		t.Fatalf("len(Events)=%d len(Raw)=%d, want 7/7", len(res.Events), len(res.Raw))
	}

	// Verify Event 0 (Gatekeeper/XProtect)
	ev0 := res.Events[0]
	wantTS0 := time.Date(2026, 5, 10, 21, 22, 31, 123456000, time.UTC)
	if !ev0.Timestamp.Equal(wantTS0) {
		t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
	}
	if ev0.EventType != "macos_unified_log_entry" || ev0.ArtifactType != "macos_unified_log" {
		t.Errorf("ev0 types = %q / %q", ev0.EventType, ev0.ArtifactType)
	}
	if ev0.FilePath != "var/log/macos_unified_export.ndjson" {
		t.Errorf("ev0.FilePath = %q", ev0.FilePath)
	}
	if ev0.ProcessPath != "/usr/libexec/syspolicyd" || ev0.ProcessName != "syspolicyd" || ev0.PID != 412 {
		t.Errorf("ev0 proc = %q / %q / %d", ev0.ProcessPath, ev0.ProcessName, ev0.PID)
	}
	if ev0.Extra["security_domain"] != "gatekeeper_xprotect" {
		t.Errorf("ev0 security_domain = %q, want gatekeeper_xprotect", ev0.Extra["security_domain"])
	}
	if ev0.Extra["log_format"] != "log_show_json" || ev0.Extra["subsystem"] != "com.apple.syspolicy.exec" ||
		ev0.Extra["category"] != "default" || ev0.Extra["uid"] != "0" ||
		ev0.Extra["message_type"] != "Default" || ev0.Extra["event_type"] != "logEvent" ||
		ev0.Extra["sender_image_path"] == "" || ev0.Extra["claim_note"] == "" {
		t.Errorf("ev0 missing expected Extra keys: %+v", ev0.Extra)
	}

	// Verify Event 1 (sudo / auth_sudo)
	ev1 := res.Events[1]
	if ev1.Extra["security_domain"] != "auth_sudo" {
		t.Errorf("ev1 security_domain = %q, want auth_sudo", ev1.Extra["security_domain"])
	}
	if ev1.User != "alice" {
		t.Errorf("ev1.User = %q, want alice", ev1.User)
	}

	// Verify Event 2 (SSH)
	ev2 := res.Events[2]
	if ev2.Extra["security_domain"] != "remote_access" {
		t.Errorf("ev2 security_domain = %q, want remote_access", ev2.Extra["security_domain"])
	}
	if ev2.User != "bob" {
		t.Errorf("ev2.User = %q, want bob", ev2.User)
	}
	if ev2.NetworkSource != "203.0.113.45" || ev2.Extra["source_ip"] != "203.0.113.45" {
		t.Errorf("ev2 IP = %q / %q, want 203.0.113.45", ev2.NetworkSource, ev2.Extra["source_ip"])
	}

	// Verify Event 3 (ScreenSharing)
	ev3 := res.Events[3]
	if ev3.Extra["security_domain"] != "remote_access" {
		t.Errorf("ev3 security_domain = %q, want remote_access", ev3.Extra["security_domain"])
	}
	if ev3.User != "carol" || ev3.NetworkSource != "198.51.100.10" || ev3.Extra["source_ip"] != "198.51.100.10" {
		t.Errorf("ev3 user/ip = %q / %q", ev3.User, ev3.NetworkSource)
	}

	// Verify Event 4 (ARD remote address)
	ev4 := res.Events[4]
	if ev4.Extra["security_domain"] != "remote_access" || ev4.NetworkSource != "203.0.113.9" {
		t.Errorf("ev4 domain/ip = %q / %q", ev4.Extra["security_domain"], ev4.NetworkSource)
	}

	// Verify Event 5 (TCC)
	ev5 := res.Events[5]
	if ev5.Extra["security_domain"] != "tcc" {
		t.Errorf("ev5 security_domain = %q, want tcc", ev5.Extra["security_domain"])
	}

	// Verify Event 6 (Firewall + IPv6)
	ev6 := res.Events[6]
	if ev6.Extra["security_domain"] != "firewall" || ev6.NetworkSource != "2001:db8::42" {
		t.Errorf("ev6 domain/ip = %q / %q", ev6.Extra["security_domain"], ev6.NetworkSource)
	}
}

func TestParseJSONArrayAndGzipNDJSON(t *testing.T) {
	jsonArray := `[
		{"timestamp":"2026-05-10 10:00:00.000000+0000","eventMessage":"MRT scan completed","subsystem":"com.apple.mrt","category":"scan","processImagePath":"/Library/Apple/System/Library/CoreServices/MRT.app/Contents/MacOS/MRT","processID":201,"messageType":"Default","eventType":"logEvent"},
		{"timestamp":"2026-05-10 10:01:00.000000+0000","eventMessage":"opendirectoryd auth check","subsystem":"com.apple.opendirectoryd","category":"auth","processImagePath":"/usr/libexec/opendirectoryd","processID":105,"messageType":"Info","eventType":"logEvent"}
	]`

	tmpDir := t.TempDir()
	arrPath := filepath.Join(tmpDir, "log_show_export.json")
	if err := os.WriteFile(arrPath, []byte(jsonArray), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	res, err := p.Parse(arrPath)
	if err != nil {
		t.Fatalf("Parse JSON array failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("len(Events) = %d, want 2", len(res.Events))
	}
	if res.Events[0].Extra["security_domain"] != "gatekeeper_xprotect" {
		t.Errorf("MRT domain = %q, want gatekeeper_xprotect", res.Events[0].Extra["security_domain"])
	}
	if res.Events[1].Extra["security_domain"] != "auth_sudo" {
		t.Errorf("opendirectoryd domain = %q, want auth_sudo", res.Events[1].Extra["security_domain"])
	}

	// Now test gzipped NDJSON (.ndjson.gz)
	ndjson := `{"timestamp":"2026-05-10 11:00:00.000000+0000","eventMessage":"XProtect Remediator triggered","subsystem":"com.apple.XProtect","category":"remediator","processImagePath":"/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect","processID":300}` + "\n" +
		`{"timestamp":"2026-05-10 11:01:00.000000+0000","eventMessage":"Failed password for invalid user mallory from 198.51.100.77 port 41002 ssh2","subsystem":"com.apple.openssh","category":"sshd","processImagePath":"/usr/sbin/sshd","processID":815}` + "\n"

	gzPath := filepath.Join(tmpDir, "macos_unified.ndjson.gz")
	if err := os.WriteFile(gzPath, gzipBytes(t, []byte(ndjson)), 0o600); err != nil {
		t.Fatal(err)
	}
	gzRes, err := p.Parse(gzPath)
	if err != nil {
		t.Fatalf("Parse gzip NDJSON failed: %v", err)
	}
	if len(gzRes.Events) != 2 {
		t.Fatalf("len(gzRes.Events) = %d, want 2", len(gzRes.Events))
	}
	if gzRes.Events[1].User != "mallory" || gzRes.Events[1].NetworkSource != "198.51.100.77" {
		t.Errorf("gzRes[1] user/ip = %q / %q", gzRes.Events[1].User, gzRes.Events[1].NetworkSource)
	}
}

func TestParseMandiantUnifiedLogsJSONL(t *testing.T) {
	// Mix RFC3339Nano, integer nanoseconds, integer seconds, and missing timestamp (undated).
	lines := []string{
		`{"timestamp":"2026-05-10T21:22:31.123456789Z","message":"Accepted publickey for dave from 192.0.2.55 port 52000 ssh2","subsystem":"com.apple.openssh","category":"sshd","process":"/usr/sbin/sshd","library":"/usr/sbin/sshd","pid":820,"tid":1100,"euid":0,"event_type":"Log","log_type":"Default","timezone_name":"UTC"}`,
		`{"timestamp":1746912151987654321,"message":"TCC decision allow","subsystem":"com.apple.TCC","category":"access","process":"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd","library":"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd","pid":315,"tid":400,"euid":501,"event_type":"Log","log_type":"Info","timezone_name":"America/Los_Angeles"}`,
		`{"timestamp":1746912200,"message":"loginwindow session unlock","subsystem":"com.apple.loginwindow","category":"auth","process":"/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow","library":"/usr/lib/libSystem.B.dylib","pid":140,"tid":141,"euid":501,"event_type":"Log","log_type":"Default"}`,
		`{"timestamp":"","message":"undated mandiant record","subsystem":"com.apple.securityd","category":"sec","process":"/usr/sbin/securityd","pid":99,"euid":0,"event_type":"Log","log_type":"Default"}`,
	}

	tmpDir := t.TempDir()
	pPath := filepath.Join(tmpDir, "mandiant_unified_log.jsonl")
	if err := os.WriteFile(pPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	res, err := p.ParseWithContext(pPath, parsers.ParseContext{EvidencePath: "exports/mandiant_unified_log.jsonl"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if res.Coverage.RecordsRead != 4 || res.Coverage.Mapped != 4 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// Record 0: RFC3339Nano
	if got := res.Events[0].Timestamp; !got.Equal(time.Date(2026, 5, 10, 21, 22, 31, 123456789, time.UTC)) {
		t.Errorf("ev0 ts = %v", got)
	}
	if res.Events[0].Extra["log_format"] != "mandiant_unifiedlogs" ||
		res.Events[0].User != "dave" ||
		res.Events[0].NetworkSource != "192.0.2.55" ||
		res.Events[0].Extra["uid"] != "0" ||
		res.Events[0].Extra["message_type"] != "Default" ||
		res.Events[0].Extra["event_type"] != "Log" {
		t.Errorf("ev0 fields mismatch: user=%q ip=%q extra=%+v", res.Events[0].User, res.Events[0].NetworkSource, res.Events[0].Extra)
	}

	// Record 1: integer nanoseconds exact precision
	wantNS := time.Unix(0, 1746912151987654321).UTC()
	if !res.Events[1].Timestamp.Equal(wantNS) {
		t.Errorf("ev1 ts = %v, want %v", res.Events[1].Timestamp, wantNS)
	}
	if res.Events[1].Extra["security_domain"] != "tcc" || res.Events[1].Extra["uid"] != "501" {
		t.Errorf("ev1 domain/uid = %+v", res.Events[1].Extra)
	}

	// Record 2: integer seconds
	wantSec := time.Unix(1746912200, 0).UTC()
	if !res.Events[2].Timestamp.Equal(wantSec) {
		t.Errorf("ev2 ts = %v, want %v", res.Events[2].Timestamp, wantSec)
	}
	if res.Events[2].Extra["security_domain"] != "auth_sudo" {
		t.Errorf("ev2 domain = %q, want auth_sudo", res.Events[2].Extra["security_domain"])
	}

	// Record 3: undated
	if !res.Events[3].Timestamp.IsZero() {
		t.Errorf("ev3 ts = %v, want zero time", res.Events[3].Timestamp)
	}
}

func TestSecretRedactionInExtraAndRawEvidence(t *testing.T) {
	secrets := []string{
		"OpaqueBearerSecret998877",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.SuperSecretJWTSig12345",
		"dXNlcjpTdXBlclNlY3JldEJhc2lj",
		"TopSecretUrlPass42!",
		"MyInlinePass999!",
		"sk_live_ApiKeySecret5544",
		"ghp_FlagTokenSecret7766",
		"SshPassSecret3322",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
		"JsonTopLevelSecret1100",
	}

	ndjson := strings.Join([]string{
		`{"timestamp":"2026-05-10 14:22:31.000000+0000","eventMessage":"curl -H \"Authorization: Bearer OpaqueBearerSecret998877\" https://alice:TopSecretUrlPass42!@api.example.com/v1","subsystem":"com.apple.Authorization","category":"sudo","processImagePath":"/usr/bin/sudo","processID":501}`,
		`{"timestamp":"2026-05-10 14:22:32.000000+0000","eventMessage":"jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.SuperSecretJWTSig12345 Authorization: Basic dXNlcjpTdXBlclNlY3JldEJhc2lj","subsystem":"com.apple.securityd","category":"auth","processImagePath":"/usr/sbin/securityd","processID":502}`,
		`{"timestamp":"2026-05-10 14:22:33.000000+0000","eventMessage":"sudo: alice : COMMAND=/usr/bin/tool --token ghp_FlagTokenSecret7766 password=MyInlinePass999! api_key: sk_live_ApiKeySecret5544","subsystem":"com.apple.Authorization","category":"sudo","processImagePath":"/usr/bin/sudo","processID":503,"secret":"JsonTopLevelSecret1100"}`,
		`{"timestamp":"2026-05-10 14:22:34.000000+0000","eventMessage":"sshpass -p SshPassSecret3322 ssh bob@203.0.113.10 key=-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----","subsystem":"com.apple.openssh","category":"sshd","processImagePath":"/usr/sbin/sshd","processID":504}`,
	}, "\n") + "\n"

	tmpDir := t.TempDir()
	pPath := filepath.Join(tmpDir, "macos_unified_secrets.ndjson")
	if err := os.WriteFile(pPath, []byte(ndjson), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	res, err := p.Parse(pPath)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 4 || len(res.Raw) != 4 {
		t.Fatalf("expected 4 events/raw, got %d/%d", len(res.Events), len(res.Raw))
	}

	for i, ev := range res.Events {
		raw := res.Raw[i].Raw
		for _, secret := range secrets {
			for k, v := range ev.Extra {
				if strings.Contains(v, secret) {
					t.Errorf("event[%d].Extra[%q] leaked secret %q: %s", i, k, secret, v)
				}
			}
			if strings.Contains(raw, secret) {
				t.Errorf("raw[%d] leaked secret %q: %s", i, secret, raw)
			}
		}
		if !strings.Contains(ev.Extra["message"], "[REDACTED]") && !strings.Contains(ev.Extra["message"], "<redacted>") {
			t.Errorf("event[%d].Extra[message] missing redaction marker: %q", i, ev.Extra["message"])
		}
	}
}

func TestParseBinaryTraceV3HeaderAndChunkCounts(t *testing.T) {
	chunks := []struct {
		tag  uint32
		size int
	}{
		{traceV3TagCatalog, 24},
		{traceV3TagChunkData, 37}, // non-8-byte-aligned to verify padding handling
		{traceV3TagChunkData, 48},
		{traceV3TagSimpleDump, 16},
		{traceV3TagStateDump, 32},
		{traceV3TagTimeSync, 24},
		{traceV3TagCatalog, 16},
		{traceV3TagChunkData, 64},
	}

	wallSec := uint64(1746886951) // 2025-05-10T14:22:31Z
	wallUsec := uint32(250000)    // .25s
	tzOffset := int32(-420)       // UTC-7
	dstFlag := int32(1)
	data := buildSyntheticTraceV3(
		t,
		wallSec,
		wallUsec,
		tzOffset,
		dstFlag,
		"23F79",
		"MacBookPro18,3",
		"/var/db/timezone/zoneinfo/America/Los_Angeles",
		chunks,
	)

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "0000000000000001.tracev3")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.Detect("var/db/diagnostics/Persist/0000000000000001.tracev3") {
		t.Fatal("Detect(.tracev3) = false")
	}
	if !p.DetectContent(data[:min(len(data), 512)]) || !p.ConfirmContent(data[:min(len(data), 512)]) {
		t.Fatal("DetectContent/ConfirmContent(.tracev3) = false")
	}

	var received, undated int
	var gotEvents []model.Event
	var gotRaw []model.RawEvidence
	cov, err := p.ParseStream(
		context.Background(),
		path,
		parsers.ParseContext{EvidencePath: "var/db/diagnostics/Persist/0000000000000001.tracev3"},
		func(batch parsers.ParseResult) error {
			if len(batch.Events) != len(batch.Raw) {
				t.Fatalf("event/raw mismatch: %d vs %d", len(batch.Events), len(batch.Raw))
			}
			for i, ev := range batch.Events {
				if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
					t.Fatalf("source ref mismatch: %q vs %q", ev.SourceReference, batch.Raw[i].SourceReference)
				}
				if ev.Timestamp.IsZero() {
					undated++
				}
			}
			received += len(batch.Events)
			gotEvents = append(gotEvents, batch.Events...)
			gotRaw = append(gotRaw, batch.Raw...)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("ParseStream(.tracev3) failed: %v", err)
	}
	verifyStreamCoverageInvariants(t, cov, received, undated)

	if len(gotEvents) != 1 || len(gotRaw) != 1 {
		t.Fatalf("got %d events, want 1", len(gotEvents))
	}
	ev := gotEvents[0]
	wantTS := time.Unix(int64(wallSec), int64(wallUsec)*1000).UTC()
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.EventType != "macos_unified_log_entry" || ev.ArtifactType != "macos_unified_log" {
		t.Errorf("types = %q / %q", ev.EventType, ev.ArtifactType)
	}
	if ev.FilePath != "var/db/diagnostics/Persist/0000000000000001.tracev3" {
		t.Errorf("FilePath = %q", ev.FilePath)
	}
	if ev.Extra["log_format"] != "tracev3_header" {
		t.Errorf("log_format = %q, want tracev3_header", ev.Extra["log_format"])
	}
	if ev.Extra["timezone_offset_minutes"] != "-420" {
		t.Errorf("timezone_offset_minutes = %q, want -420", ev.Extra["timezone_offset_minutes"])
	}
	wantCounts := "catalog=2,chunk_data=3,simpledump=1,statedump=1,timesync=1"
	if ev.Extra["chunk_counts"] != wantCounts {
		t.Errorf("chunk_counts = %q, want %q", ev.Extra["chunk_counts"], wantCounts)
	}
	if ev.Extra["os_build"] != "23F79" {
		t.Errorf("os_build = %q, want 23F79", ev.Extra["os_build"])
	}
	if ev.Extra["hardware_model"] != "MacBookPro18,3" {
		t.Errorf("hardware_model = %q, want MacBookPro18,3", ev.Extra["hardware_model"])
	}
	if !strings.Contains(ev.Extra["claim_note"], "log show --style ndjson") || !strings.Contains(ev.Extra["claim_note"], "macos-UnifiedLogs") {
		t.Errorf("claim_note missing export guidance: %q", ev.Extra["claim_note"])
	}
}

func TestStreamingBatchingCoverageInvariantsAndControlFlow(t *testing.T) {
	// Generate 600 valid dated records + 5 undated records + 3 unmapped records = 608 total records.
	var sb strings.Builder
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&sb, `{"timestamp":"2026-05-10T12:00:%02d.%06dZ","eventMessage":"Synthetic entry %d","subsystem":"com.apple.syspolicy.exec","category":"default","processImagePath":"/usr/libexec/syspolicyd","processID":%d}`+"\n", i%60, i, i, 1000+i)
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&sb, `{"timestamp":"not-a-date","eventMessage":"Undated entry %d","subsystem":"com.apple.TCC","category":"access","processImagePath":"/System/Library/PrivateFrameworks/TCC.framework/Support/tccd","processID":315}`+"\n", i)
	}
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&sb, `{"finished":%d}`+"\n", i+1)
	}

	tmpDir := t.TempDir()
	pPath := filepath.Join(tmpDir, "macos_unified_batch.ndjson")
	if err := os.WriteFile(pPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	batches := 0
	received := 0
	undated := 0
	cov, err := p.ParseStream(context.Background(), pPath, parsers.ParseContext{EvidencePath: "logs/macos_unified_batch.ndjson"}, func(batch parsers.ParseResult) error {
		batches++
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch %d event/raw mismatch: %d vs %d", batches, len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("batch %d[%d] source ref mismatch: %q vs %q", batches, i, ev.SourceReference, batch.Raw[i].SourceReference)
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
	verifyStreamCoverageInvariants(t, cov, received, undated)

	if batches < 3 {
		t.Errorf("expected at least 3 batches for 605 emitted events, got %d", batches)
	}
	if cov.RecordsRead != 608 || cov.Mapped != 605 || cov.Unmapped != 3 || cov.Undated != 5 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}

	// Test sink error propagation stops early.
	sentinelErr := errors.New("stop after first batch")
	sinkCalls := 0
	_, err = p.ParseStream(context.Background(), pPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		sinkCalls++
		return sentinelErr
	})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinelErr, got %v", err)
	}
	if sinkCalls != 1 {
		t.Fatalf("expected sink to stop after 1 batch, got %d calls", sinkCalls)
	}

	// Test context cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.ParseStream(ctx, pPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Test empty file.
	emptyPath := filepath.Join(tmpDir, "macos_unified_empty.ndjson")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCov, err := p.ParseStream(context.Background(), emptyPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		t.Fatal("emit should not be called for empty file")
		return nil
	})
	if err != nil {
		t.Fatalf("empty file error: %v", err)
	}
	verifyStreamCoverageInvariants(t, emptyCov, 0, 0)

	// Test corrupt gzip returns error and increments RecordsFailed.
	corruptGZ := filepath.Join(tmpDir, "macos_unified_corrupt.ndjson.gz")
	if err := os.WriteFile(corruptGZ, []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	corruptCov, err := p.ParseStream(context.Background(), corruptGZ, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		return nil
	})
	if err == nil {
		t.Fatal("expected error for corrupt gzip, got nil")
	}
	if corruptCov == nil || corruptCov.RecordsFailed == 0 {
		t.Fatalf("expected RecordsFailed > 0 for corrupt gzip, got %+v", corruptCov)
	}
}

func verifyStreamCoverageInvariants(t *testing.T, cov *model.ParseCoverage, received, undated int) {
	t.Helper()
	if cov == nil {
		t.Fatal("ParseCoverage is nil")
	}
	emitted := cov.Mapped
	if cov.EmittedEvents != nil {
		emitted = *cov.EmittedEvents
	}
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
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildSyntheticTraceV3(
	t *testing.T,
	wallSec uint64,
	wallUsec uint32,
	tzOffsetMin int32,
	dstFlag int32,
	osBuild string,
	hwModel string,
	tzPath string,
	subsequent []struct {
		tag  uint32
		size int
	},
) []byte {
	t.Helper()

	var subchunks bytes.Buffer
	// Subchunk 0x6101 (System Info): 8-byte prefix + 16-byte build + 32-byte hardware model.
	if osBuild != "" || hwModel != "" {
		sysBody := make([]byte, 56)
		copy(sysBody[8:24], osBuild)
		copy(sysBody[24:56], hwModel)
		_ = binary.Write(&subchunks, binary.LittleEndian, traceV3SubchunkSysInfo)
		_ = binary.Write(&subchunks, binary.LittleEndian, uint32(len(sysBody)))
		subchunks.Write(sysBody)
	}
	// Subchunk 0x6103 (Timezone path): 48-byte NUL-padded ASCII path.
	if tzPath != "" {
		tzBody := make([]byte, 48)
		copy(tzBody, tzPath)
		_ = binary.Write(&subchunks, binary.LittleEndian, traceV3SubchunkTZPath)
		_ = binary.Write(&subchunks, binary.LittleEndian, uint32(len(tzBody)))
		subchunks.Write(tzBody)
	}

	// Fixed fields after 16-byte chunk header occupy 40 bytes (offsets 16..55),
	// followed by subchunks (offset 56..). Ensure header dataSize >= 0x40.
	hdrPayloadLen := 40 + subchunks.Len()
	if hdrPayloadLen < 0x40 {
		hdrPayloadLen = 0x40
	}
	// Pad header payload to 8-byte boundary.
	if rem := hdrPayloadLen % 8; rem != 0 {
		hdrPayloadLen += 8 - rem
	}

	fullHdr := make([]byte, 16+hdrPayloadLen)
	binary.LittleEndian.PutUint32(fullHdr[0:4], traceV3TagHeader)
	binary.LittleEndian.PutUint32(fullHdr[4:8], traceV3SubtagHeader)
	binary.LittleEndian.PutUint64(fullHdr[8:16], uint64(hdrPayloadLen))
	binary.LittleEndian.PutUint32(fullHdr[16:20], 125) // timebase numer
	binary.LittleEndian.PutUint32(fullHdr[20:24], 3)   // timebase denom
	binary.LittleEndian.PutUint64(fullHdr[24:32], 5000000000)
	binary.LittleEndian.PutUint64(fullHdr[32:40], wallSec)
	binary.LittleEndian.PutUint32(fullHdr[40:44], wallUsec)
	binary.LittleEndian.PutUint32(fullHdr[44:48], uint32(tzOffsetMin))
	binary.LittleEndian.PutUint32(fullHdr[48:52], uint32(dstFlag))
	copy(fullHdr[56:], subchunks.Bytes())

	var out bytes.Buffer
	out.Write(fullHdr)

	for _, c := range subsequent {
		var chdr [16]byte
		binary.LittleEndian.PutUint32(chdr[0:4], c.tag)
		binary.LittleEndian.PutUint32(chdr[4:8], 0x00000011)
		binary.LittleEndian.PutUint64(chdr[8:16], uint64(c.size))
		out.Write(chdr[:])
		if c.size > 0 {
			body := bytes.Repeat([]byte{0x41}, c.size)
			out.Write(body)
			if rem := c.size % 8; rem != 0 {
				out.Write(make([]byte, 8-rem))
			}
		}
	}
	return out.Bytes()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestParseTraceV3CompressedFirehoseAndSimpleDump(t *testing.T) {
	// Build a valid 0x1000 header with timebase 1/1 (1 ns/tick), continuous_time=10_000_000_000,
	// wall_clock_utc = 2025-03-08T10:00:00Z.
	const (
		wallSec = uint64(1741428000)
		hdrCT   = uint64(10_000_000_000)
	)
	hdr := buildSyntheticTraceV3(t, wallSec, 0, 0, 0, "24D81", "Mac15,6", "/var/db/timezone/zoneinfo/UTC", nil)
	// Patch header continuous_time and timebase 1/1 into the 0x1000 header chunk.
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	binary.LittleEndian.PutUint64(hdr[24:32], hdrCT)

	// Build a 0x6001 Firehose v2 subchunk containing:
	// - 1 tracepoint at base_ct + 5s (hdrCT + 5s) with a sudo COMMAND string (plus a secret token to test redaction)
	// - private string area with a TCCDProcess security string
	tpPayload := []byte("alice : TTY=ttys000 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/dscl --token=supersecret123\x00")
	privStrings := []byte("TCCDProcess[pid:412]: kTCCServiceSystemPolicyAllFiles granted to /usr/local/bin/backup\x00")
	tpSectionLen := 16 + 24 + len(tpPayload)
	if rem := tpSectionLen % 8; rem != 0 {
		tpSectionLen += 8 - rem
	}
	fhBody := make([]byte, 16+tpSectionLen+len(privStrings))
	binary.LittleEndian.PutUint32(fhBody[8:12], 512) // proc PID
	binary.LittleEndian.PutUint16(fhBody[16:18], uint16(tpSectionLen))
	binary.LittleEndian.PutUint64(fhBody[24:32], hdrCT+2_000_000_000) // base_ct = +2s
	// Tracepoint header at offset 32: ct_delta = +3s (total +5s from hdrCT)
	binary.LittleEndian.PutUint32(fhBody[32+16:32+20], 3_000_000_000)
	binary.LittleEndian.PutUint16(fhBody[32+20:32+22], 0)
	binary.LittleEndian.PutUint16(fhBody[32+22:32+24], uint16(len(tpPayload)))
	copy(fhBody[32+24:], tpPayload)
	copy(fhBody[16+tpSectionLen:], privStrings)

	// Build a 0x6002 Simpledump subchunk at +10s with AppTranslocation string.
	sdMsg := []byte("AppTranslocation: translocating /Applications/VendorTool.app to /private/var/folders/xx/AppTranslocation\x00")
	sdBody := make([]byte, 32+len(sdMsg))
	binary.LittleEndian.PutUint32(sdBody[8:12], 777)
	binary.LittleEndian.PutUint64(sdBody[16:24], hdrCT+10_000_000_000)
	copy(sdBody[32:], sdMsg)

	var decomp bytes.Buffer
	writeSub := func(tag uint32, body []byte) {
		var sh [16]byte
		binary.LittleEndian.PutUint32(sh[0:4], tag)
		binary.LittleEndian.PutUint32(sh[4:8], 0x11)
		binary.LittleEndian.PutUint64(sh[8:16], uint64(len(body)))
		decomp.Write(sh[:])
		decomp.Write(body)
		if rem := len(body) % 8; rem != 0 {
			decomp.Write(make([]byte, 8-rem))
		}
	}
	writeSub(traceV3TagSimpleDump, fhBody)
	writeSub(traceV3TagStateDump, sdBody)

	rawSub := decomp.Bytes()
	compBuf := make([]byte, lz4.CompressBlockBound(len(rawSub)))
	cn, err := lz4.CompressBlock(rawSub, compBuf, nil)
	if err != nil || cn <= 0 {
		t.Fatalf("lz4.CompressBlock failed: n=%d err=%v", cn, err)
	}
	var bv41 bytes.Buffer
	bv41.WriteString("bv41")
	_ = binary.Write(&bv41, binary.LittleEndian, uint32(len(rawSub)))
	_ = binary.Write(&bv41, binary.LittleEndian, uint32(cn))
	bv41.Write(compBuf[:cn])
	bv41.WriteString("bv4$")

	var fileBuf bytes.Buffer
	fileBuf.Write(hdr)
	var chdr [16]byte
	binary.LittleEndian.PutUint32(chdr[0:4], traceV3TagChunkData)
	binary.LittleEndian.PutUint32(chdr[4:8], 0x11)
	binary.LittleEndian.PutUint64(chdr[8:16], uint64(bv41.Len()))
	fileBuf.Write(chdr[:])
	fileBuf.Write(bv41.Bytes())

	path := filepath.Join(t.TempDir(), "0000000000000002.tracev3")
	if err := os.WriteFile(path, fileBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	var gotEvents []model.Event
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{EvidencePath: "Persist/0000000000000002.tracev3"}, func(b parsers.ParseResult) error {
		gotEvents = append(gotEvents, b.Events...)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if cov.Mapped != len(gotEvents) || len(gotEvents) != 4 {
		t.Fatalf("got %d events (mapped=%d), want 4 (1 header + 3 extracted)", len(gotEvents), cov.Mapped)
	}
	if gotEvents[0].Extra["log_format"] != "tracev3_header" || gotEvents[0].Extra["extracted_security_records"] != "3" {
		t.Fatalf("header event unexpected: %+v", gotEvents[0].Extra)
	}

	var sawSudo, sawTCC, sawTransloc bool
	wantSudoTS := time.Unix(int64(wallSec)+5, 0).UTC()
	wantTranslocTS := time.Unix(int64(wallSec)+10, 0).UTC()
	for _, ev := range gotEvents[1:] {
		if ev.EventType == model.EventSudoCommand {
			sawSudo = true
			if !ev.Timestamp.Equal(wantSudoTS) {
				t.Errorf("sudo Timestamp = %v, want %v", ev.Timestamp, wantSudoTS)
			}
			if strings.Contains(ev.CommandLine, "supersecret123") || !strings.Contains(ev.CommandLine, redactedPlaceholder) {
				t.Errorf("sudo command secret was not redacted: %q", ev.CommandLine)
			}
		}
		if ev.Extra["security_domain"] == "tcc_privacy" && ev.ProcessName == "tccd" {
			sawTCC = true
		}
		if ev.Extra["security_domain"] == "gatekeeper_execution" && strings.Contains(ev.Extra["message"], "AppTranslocation") {
			sawTransloc = true
			if !ev.Timestamp.Equal(wantTranslocTS) {
				t.Errorf("translocation Timestamp = %v, want %v", ev.Timestamp, wantTranslocTS)
			}
		}
	}
	if !sawSudo || !sawTCC || !sawTransloc {
		t.Fatalf("missing expected extracted records: sudo=%v tcc=%v transloc=%v", sawSudo, sawTCC, sawTransloc)
	}
}
