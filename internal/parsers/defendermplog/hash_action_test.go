package defendermplog

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestParseSDNQueryAndDedup(t *testing.T) {
	const (
		sha1A   = "0123456789abcdef0123456789abcdef01234567"
		sha256A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		sha1B   = "fedcba9876543210fedcba9876543210fedcba98"
		sha256B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	)
	lines := []string{
		// First SDN query with \\?\ prefix, (x86) in path, metadata parens, and hash parens (zone-less prefix -> undated).
		`2026-04-10T08:15:00.123 SDN:Issuing SDN query for \\?\C:\Program Files (x86)\Vendor\sample.exe (0x00000001) (sha1=` + strings.ToUpper(sha1A) + `, sha2=` + strings.ToUpper(sha256A) + `)`,
		// Duplicate (file_path, sha1) with different casing/timestamp -> must be deduplicated!
		`2026-04-10T08:16:00.456 SDN:Issuing SDN query for \\?\c:\program files (x86)\vendor\sample.exe (0x00000002) (sha1=` + sha1A + `, sha2=` + sha256A + `)`,
		// Same file_path but different sha1 (e.g. file overwritten) -> must NOT be deduplicated!
		`2026-04-10T08:17:00.789 SDN:Issuing SDN query for \\?\C:\Program Files (x86)\Vendor\sample.exe (0x00000003) (sha1=` + sha1B + `, sha2=` + sha256B + `)`,
		// Explicit UTC ('Z') prefix with \\?\UNC\ path -> dated in UTC.
		`2026-04-10T08:18:00.000Z SDN:Issuing SDN query for \\?\UNC\files.example.com\share\tool.dll (sha1=` + sha1A + `, sha256=` + sha256A + `)`,
	}

	res, err := New().Parse(write(t, "MPLog-20260410-081500.log", enc16(lines, "\r\n", true)))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3 (duplicate path+sha1 deduped)", len(res.Events))
	}

	e0 := res.Events[0]
	if e0.EventType != EventAntimalwareHashTelemetry {
		t.Errorf("e0 EventType = %q, want %q", e0.EventType, EventAntimalwareHashTelemetry)
	}
	wantPath := `C:\Program Files (x86)\Vendor\sample.exe`
	if e0.FilePath != wantPath || e0.Extra["file_path"] != wantPath {
		t.Errorf("e0 path = %q / %q, want %q", e0.FilePath, e0.Extra["file_path"], wantPath)
	}
	if e0.Extra["sha1"] != sha1A || e0.Extra["sha256"] != sha256A {
		t.Errorf("e0 hashes = sha1:%q sha256:%q", e0.Extra["sha1"], e0.Extra["sha256"])
	}
	if e0.Extra["source_kind"] != "sdn_query" {
		t.Errorf("e0 source_kind = %q, want sdn_query", e0.Extra["source_kind"])
	}
	if e0.Extra["timestamp_local"] != "2026-04-10T08:15:00.123" {
		t.Errorf("e0 timestamp_local = %q", e0.Extra["timestamp_local"])
	}
	if !e0.Timestamp.IsZero() {
		t.Errorf("zone-less SDN prefix must stay undated, got %v", e0.Timestamp)
	}
	if !strings.Contains(e0.Extra["timestamp_basis"], "no zone") {
		t.Errorf("e0 timestamp_basis = %q", e0.Extra["timestamp_basis"])
	}

	e1 := res.Events[1]
	if e1.FilePath != wantPath || e1.Extra["sha1"] != sha1B || e1.Extra["sha256"] != sha256B {
		t.Errorf("e1 = path:%q sha1:%q sha256:%q", e1.FilePath, e1.Extra["sha1"], e1.Extra["sha256"])
	}
	if !e1.Timestamp.IsZero() {
		t.Errorf("e1 should stay undated, got %v", e1.Timestamp)
	}

	e2 := res.Events[2]
	wantUNC := `\\files.example.com\share\tool.dll`
	if e2.FilePath != wantUNC {
		t.Errorf("e2 FilePath = %q, want %q", e2.FilePath, wantUNC)
	}
	wantUTC := time.Date(2026, 4, 10, 8, 18, 0, 0, time.UTC)
	if !e2.Timestamp.Equal(wantUTC) {
		t.Errorf("e2 explicit Z timestamp = %v, want %v", e2.Timestamp, wantUTC)
	}
	if res.Coverage.Undated != 2 {
		t.Errorf("coverage.Undated = %d, want 2", res.Coverage.Undated)
	}
}

func TestParseFileToActOnAndActionRemediation(t *testing.T) {
	const (
		sha1One   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sha1Two   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		sha1Three = "cccccccccccccccccccccccccccccccccccccccc"
	)
	lines := []string{
		// Case 1: File to act on SHA1 + File Name + Action remove successful
		`2026-04-10T09:00:01.100 File to act on SHA1:` + strings.ToUpper(sha1One),
		`2026-04-10T09:00:01.101 File Name:\\?\C:\Users\alice\AppData\Local\Temp\dropper.exe`,
		`2026-04-10T09:00:01.120 Action remove successful on file:\\?\C:\Users\alice\AppData\Local\Temp\dropper.exe`,
		// Case 2: File to act on SHA1 directly paired with Action quarantine failed (no File Name line)
		`2026-04-10T09:01:00.200 File to act on SHA1:` + sha1Two,
		`2026-04-10T09:01:00.250 Action quarantine failed on file:\\?\C:\Windows\Temp\locked.dll`,
		// Case 3: Standalone Action remove successful without preceding SHA1
		`2026-04-10T09:02:00.300 Action remove successful on file:\\?\C:\Users\Public\orphan.bat`,
		// Case 4: File to act on SHA1 + File Name flushed at EOF without Action line
		`2026-04-10T09:03:00.400 File to act on SHA1:` + sha1Three,
		`2026-04-10T09:03:00.405 File Name:\\?\C:\Users\alice\Downloads\staged.ps1`,
	}

	res, err := New().Parse(write(t, "MPLog-20260410-090000.log", enc16(lines, "\r\n", true)))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}

	// Case 1
	e0 := res.Events[0]
	if e0.EventType != EventAntimalwareHashTelemetry || e0.Extra["source_kind"] != "file_remediation" {
		t.Errorf("e0 type/kind = %q / %q", e0.EventType, e0.Extra["source_kind"])
	}
	if e0.FilePath != `C:\Users\alice\AppData\Local\Temp\dropper.exe` {
		t.Errorf("e0 FilePath = %q", e0.FilePath)
	}
	if e0.Extra["sha1"] != sha1One || e0.Extra["action_name"] != "remove" || e0.Extra["action_outcome"] != "successful" {
		t.Errorf("e0 extra = %+v", e0.Extra)
	}
	if !e0.Timestamp.IsZero() || e0.Extra["timestamp_local"] != "2026-04-10T09:00:01.100" {
		t.Errorf("e0 ts=%v local=%q", e0.Timestamp, e0.Extra["timestamp_local"])
	}
	if !strings.Contains(res.Raw[0].Raw, "Action remove successful") {
		t.Errorf("e0 raw should retain paired lines, got %q", res.Raw[0].Raw)
	}

	// Case 2
	e1 := res.Events[1]
	if e1.FilePath != `C:\Windows\Temp\locked.dll` || e1.Extra["sha1"] != sha1Two || e1.Extra["action_name"] != "quarantine" || e1.Extra["action_outcome"] != "failed" {
		t.Errorf("e1 = file:%q extra:%+v", e1.FilePath, e1.Extra)
	}

	// Case 3
	e2 := res.Events[2]
	if e2.FilePath != `C:\Users\Public\orphan.bat` || e2.Extra["sha1"] != "" || e2.Extra["action_name"] != "remove" || e2.Extra["action_outcome"] != "successful" {
		t.Errorf("e2 = file:%q extra:%+v", e2.FilePath, e2.Extra)
	}

	// Case 4 (EOF flush)
	e3 := res.Events[3]
	if e3.FilePath != `C:\Users\alice\Downloads\staged.ps1` || e3.Extra["sha1"] != sha1Three {
		t.Errorf("e3 = file:%q extra:%+v", e3.FilePath, e3.Extra)
	}
}

func TestParseDetectionCleanEvent(t *testing.T) {
	lines := []string{
		// Successful file removal
		`2026-04-10T10:00:00.500 DETECTION_CLEANEVENT MPSOURCE_SYSTEM MPACTION_REMOVE 0x00000000 Trojan:Win32/Example.Clean file:\\?\C:\Users\alice\AppData\Local\Temp\dropper.exe`,
		// Failed quarantine with non-zero HRESULT
		`2026-04-10T10:01:00.600 DETECTION_CLEANEVENT MPSOURCE_USER MPACTION_QUARANTINE 0x80508023 Trojan:Win32/Example.Locked file:C:\Temp\locked.exe`,
		// CmdLine resource with internalCmdLine blob and secret redaction
		`2026-04-10T10:02:00.700 DETECTION_CLEANEVENT MPSOURCE_SYSTEM MPACTION_BLOCK 0x00000000 Behavior:Win32/Example.Cmd CmdLine:cmd.exe /c net user bob SecretPass99 /add;internalCmdLine:i n AAAA`,
		// Malformed DETECTION_CLEANEVENT -> RecordsFailed
		`2026-04-10T10:03:00.800 DETECTION_CLEANEVENT MPSOURCE_SYSTEM only_two_tokens`,
	}

	res, err := New().Parse(write(t, "MPLog-20260410-100000.log", enc16(lines, "\r\n", true)))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}
	if res.Coverage.RecordsFailed != 1 {
		t.Errorf("RecordsFailed = %d, want 1", res.Coverage.RecordsFailed)
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventAntimalwareAction {
		t.Errorf("e0 EventType = %q, want %q", e0.EventType, model.EventAntimalwareAction)
	}
	if e0.Extra["detection_source"] != "MPSOURCE_SYSTEM" ||
		e0.Extra["action_name"] != "MPACTION_REMOVE" ||
		e0.Extra["hresult"] != "0x00000000" ||
		e0.Extra["action_outcome"] != "action_succeeded" ||
		e0.Extra["threat_name"] != "Trojan:Win32/Example.Clean" ||
		e0.Extra["timestamp_local"] != "2026-04-10T10:00:00.500" {
		t.Errorf("e0 extra = %+v", e0.Extra)
	}
	if e0.FilePath != `C:\Users\alice\AppData\Local\Temp\dropper.exe` {
		t.Errorf("e0 FilePath = %q", e0.FilePath)
	}
	if !e0.Timestamp.IsZero() {
		t.Errorf("zone-less DETECTION_CLEANEVENT must stay undated, got %v", e0.Timestamp)
	}

	e1 := res.Events[1]
	if e1.Extra["action_outcome"] != "action_failed" || e1.Extra["error_code"] != "0x80508023" {
		t.Errorf("e1 outcome/error = %q / %q", e1.Extra["action_outcome"], e1.Extra["error_code"])
	}
	if e1.FilePath != `C:\Temp\locked.exe` {
		t.Errorf("e1 FilePath = %q", e1.FilePath)
	}

	e2 := res.Events[2]
	if e2.FilePath != "" {
		t.Errorf("CmdLine clean event must not set FilePath: %q", e2.FilePath)
	}
	if !strings.HasPrefix(e2.CommandLine, "cmd.exe /c net user bob") || strings.Contains(e2.CommandLine, "SecretPass99") {
		t.Errorf("e2 CommandLine = %q (must be redacted)", e2.CommandLine)
	}
	if strings.Contains(e2.Extra["resource"], "internalCmdLine") || e2.Extra["internal_blob_omitted"] != "true" {
		t.Errorf("e2 resource/blob = %q / %q", e2.Extra["resource"], e2.Extra["internal_blob_omitted"])
	}
}
