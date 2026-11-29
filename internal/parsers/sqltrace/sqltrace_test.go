package sqltrace

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "log_99001.trc")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func parseOne(t *testing.T, b []byte) (parsers.ParseResult, error) {
	t.Helper()
	p := writeTemp(t, b)
	return New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "MSSQL/Log/log_99001.trc"})
}

func TestParserIdentityAndDetection(t *testing.T) {
	p := New()
	if p.Name() != "sqltrace@1" || p.ArtifactType() != model.ArtifactSQLTrace {
		t.Fatalf("identity = %q %q", p.Name(), p.ArtifactType())
	}
	yes := []string{
		"Program Files/Microsoft SQL Server/MSSQL15.TESTINST/MSSQL/Log/log_12968.trc",
		`C:\Program Files\Microsoft SQL Server\MSSQL15.TESTINST\MSSQL\Log\log_12968.trc`,
		"MSSQL/Log/log_1.trc",
	}
	for _, s := range yes {
		if !p.Detect(s) {
			t.Fatalf("Detect(%q) = false", s)
		}
	}
	no := []string{
		"log_12968.trc",                     // no SQL Log path
		"MSSQL/Log/ERRORLOG",                // a text log, another parser's
		"MSSQL/Log/log_12968.txt",           // wrong extension
		"MSSQL/Log/audittrace_20260101.trc", // not the default trace naming
		"MSSQL/Backup/log_12968.trc",        // wrong directory
		"evidence/log_12968.trc",
	}
	for _, s := range no {
		if p.Detect(s) {
			t.Fatalf("Detect(%q) = true", s)
		}
	}
}

func TestConfirmContent(t *testing.T) {
	p := New()
	hdr := buildTrace(t, map[uint16][]uint16{20: {1}}, nil)
	if !p.ConfirmContent(hdr[:512]) {
		t.Fatal("a real header was refused")
	}
	if !p.ConfirmContent(hdr) {
		t.Fatal("a full header was refused")
	}
	zip := []byte("PK\x03\x04" + strings.Repeat("\x00", 508))
	if p.ConfirmContent(zip) {
		t.Fatal("a ZIP was confirmed as a trace")
	}
	if p.ConfirmContent([]byte{0xff, 0xfe}) {
		t.Fatal("a two-byte BOM was confirmed as a trace")
	}
	if p.ConfirmContent(nil) {
		t.Fatal("nil was confirmed as a trace")
	}
}

func TestLoginFailedEventCarriesRecordedFields(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 3, 6, 7, 8, 9, 10, 11, 12, 14, 21, 23, 30, 31, 35, 49, 51, 57, 60, 64}}
	rows := []testRow{{event: 20, fields: []testField{
		textField(1, "Login failed for user 'svc_test'. Reason: Password did not match that for the login provided. [CLIENT: 192.0.2.10]"),
		intField(3, 1), textField(6, "svc_test"), textField(7, "TESTDOM"),
		textField(8, "TESTHOST-A"), intField(9, 4321), textField(10, "TESTAPP"),
		textField(11, `TESTDOM\svc_test`), intField(12, 57),
		timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)),
		intField(21, 1), intField(23, 0), intField(30, 38), intField(31, 18456),
		textField(35, "TESTDB"), intField(49, 0), intField(51, 7), intField(57, 1), intField(60, 0),
		textField(64, `TESTDOM\svc_test`),
	}}}
	blob := buildTrace(t, defs, rows)
	firstOffset := len(blob) - sumRowsLen(rows)
	res, err := parseOne(t, blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	e := res.Events[0]
	if e.EventType != model.EventSQLTraceLoginFailed || e.ArtifactType != model.ArtifactSQLTrace || e.Parser != "sqltrace@1" {
		t.Fatalf("event identity = %+v", e)
	}
	if !e.Timestamp.IsZero() {
		t.Fatalf("a zone-less local reading became an instant: %v", e.Timestamp)
	}
	want := map[string]string{
		"timestamp_local":    "2026-01-02 03:04:05.006",
		"timestamp_basis":    "local time; offset not recorded",
		"event_id":           "20",
		"event_name":         "Audit Login Failed",
		"client_host":        "TESTHOST-A",
		"application_name":   "TESTAPP",
		"login_name":         `TESTDOM\svc_test`,
		"nt_user_name":       "svc_test",
		"nt_domain_name":     "TESTDOM",
		"client_process_id":  "4321",
		"spid":               "57",
		"database_name":      "TESTDB",
		"success":            "0",
		"error":              "18456",
		"state":              "38",
		"event_subclass":     "1",
		"is_system":          "0",
		"server_instance":    testInstance,
		"sql_trace_mapped":   "true",
		"record_offset":      strconv.Itoa(firstOffset),
		"session_login_name": `TESTDOM\svc_test`,
	}
	for k, v := range want {
		if got := e.Extra[k]; got != v {
			t.Fatalf("Extra[%q] = %q, want %q", k, got, v)
		}
	}
	if !strings.Contains(e.Extra["text"], "Login failed for user 'svc_test'") {
		t.Fatalf("text = %q", e.Extra["text"])
	}
	if e.NetworkSource != "192.0.2.10" {
		t.Fatalf("NetworkSource = %q", e.NetworkSource)
	}
	if e.User != `TESTDOM\svc_test` {
		t.Fatalf("User = %q", e.User)
	}
	if e.SourceReference != "record:1" {
		t.Fatalf("SourceReference = %q", e.SourceReference)
	}
	if len(res.Raw) != 1 || !strings.Contains(res.Raw[0].Raw, "event=20") {
		t.Fatalf("raw = %+v", res.Raw)
	}
}

func TestEventClassMapping(t *testing.T) {
	defs := map[uint16][]uint16{
		18:  {6, 8, 10, 11, 12, 14, 26},
		46:  {3, 14, 22, 28, 34, 35},
		47:  {3, 14, 22, 28, 34, 35},
		164: {3, 14, 22, 28, 34, 35},
		102: {1, 3, 14, 23},
		104: {3, 14, 42},
		106: {1, 3, 14, 42},
		110: {1, 3, 14, 38, 42},
		175: {1, 3, 14},
	}
	rows := []testRow{
		{event: 18, fields: []testField{
			textField(6, "svc_sql"), textField(8, "TESTHOST-A"), textField(10, "TESTAPP"),
			textField(11, `TESTDOM\svc_sql`), intField(12, 1),
			timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 0, 0)), textField(26, `TESTHOST-A\TESTINSTANCE`),
		}},
		{event: 46, fields: []testField{intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 1, 0)), intField(22, 99), intField(28, 1), textField(34, "TEST_TABLE"), textField(35, "TESTDB")}},
		{event: 47, fields: []testField{intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 2, 0)), intField(22, 99), intField(28, 1), textField(34, "TEST_TABLE"), textField(35, "TESTDB")}},
		{event: 164, fields: []testField{intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 3, 0)), intField(22, 99), intField(28, 1), textField(34, "TEST_TABLE"), textField(35, "TESTDB")}},
		{event: 102, fields: []testField{textField(1, "GRANT SELECT ON TEST_TABLE TO test_user"), intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 4, 0)), intField(23, 1)}},
		{event: 104, fields: []testField{intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 5, 0)), textField(42, "test_login")}},
		{event: 106, fields: []testField{textField(1, "ALTER LOGIN [test_login] WITH PASSWORD=N'SYNTHETIC-NOT-A-SECRET'"), intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 6, 0)), textField(42, "test_login")}},
		{event: 110, fields: []testField{textField(1, "EXEC sp_addrolemember 'test_role','test_login'"), intField(3, 5), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 7, 0)), textField(38, "test_role"), textField(42, "test_login")}},
		{event: 175, fields: []testField{textField(1, "SELECT * FROM sys.traces"), intField(3, 1), timeField(14, testSYSTEMTIME(2026, 1, 2, 5, 0, 8, 0))}},
	}
	res, err := parseOne(t, buildTrace(t, defs, rows))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	wantTypes := []string{
		model.EventSQLTraceServerStartStop,
		model.EventSQLTraceObjectCreated,
		model.EventSQLTraceObjectDeleted,
		model.EventSQLTraceObjectAltered,
		model.EventSQLTracePermission,
		model.EventSQLTracePrincipalChange,
		model.EventSQLTracePrincipalChange,
		model.EventSQLTracePrincipalChange,
		model.EventSQLTraceAlterTrace,
	}
	if len(res.Events) != len(wantTypes) {
		t.Fatalf("events = %d, want %d", len(res.Events), len(wantTypes))
	}
	for i, want := range wantTypes {
		if res.Events[i].EventType != want {
			t.Fatalf("event %d type = %q, want %q", i, res.Events[i].EventType, want)
		}
	}
	if got := res.Events[0].Extra["server_name"]; got != `TESTHOST-A\TESTINSTANCE` {
		t.Fatalf("server_name = %q", got)
	}
	if got := res.Events[3].Extra["object_name"]; got != "TEST_TABLE" {
		t.Fatalf("object_name on 164 = %q", got)
	}
	// The password in event 106 must not survive into the event or the raw.
	if txt := res.Events[6].Extra["text"]; strings.Contains(txt, "SYNTHETIC-NOT-A-SECRET") {
		t.Fatalf("password survived in text: %q", txt)
	}
	if strings.Contains(res.Raw[6].Raw, "SYNTHETIC-NOT-A-SECRET") {
		t.Fatalf("password survived in raw: %q", res.Raw[6].Raw)
	}
	if got := res.Events[7].Extra["role_name"]; got != "test_role" {
		t.Fatalf("role_name = %q", got)
	}
}

func TestUnknownEventIsEmittedAndCountedUnmapped(t *testing.T) {
	defs := map[uint16][]uint16{240: {1, 14}}
	rows := []testRow{{event: 240, fields: []testField{
		textField(1, "synthetic unmapped event"), timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)),
	}}}
	blob := buildTrace(t, defs, rows)
	res, err := parseOne(t, blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("an unknown event id was dropped: %d events", len(res.Events))
	}
	e := res.Events[0]
	if e.EventType != model.EventSQLTraceEvent || e.Extra["sql_trace_mapped"] != "false" {
		t.Fatalf("unknown event = %+v", e)
	}
	if e.Extra["event_name"] != "unknown" || e.Extra["event_id"] != "240" {
		t.Fatalf("unknown event identity = %v", e.Extra)
	}
	if res.Coverage == nil || res.Coverage.Unmapped != 1 || res.Coverage.Mapped != 0 {
		t.Fatalf("coverage = %+v", res.Coverage)
	}
	if len(res.Coverage.ByEvent) != 1 || res.Coverage.ByEvent[0].EventID != 240 {
		t.Fatalf("by-event = %+v", res.Coverage.ByEvent)
	}
}

func TestOutOfRangeDateIsUndatedNotInvented(t *testing.T) {
	bad := make([]byte, 16)
	binary.LittleEndian.PutUint16(bad[0:], 0)  // year 0
	binary.LittleEndian.PutUint16(bad[2:], 13) // month 13
	defs := map[uint16][]uint16{20: {1, 14}}
	rows := []testRow{{event: 20, fields: []testField{textField(1, "x"), timeField(14, bad)}}}
	blob := buildTrace(t, defs, rows)
	res, err := parseOne(t, blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	e := res.Events[0]
	if !e.Timestamp.IsZero() || e.Extra["timestamp_local"] != "" {
		t.Fatalf("an implausible date became a time: %q %v", e.Extra["timestamp_local"], e.Timestamp)
	}
	if res.Coverage.Undated != 1 || len(res.Coverage.Notes) == 0 {
		t.Fatalf("coverage = %+v", res.Coverage)
	}
}

func TestParseRejectsNonTraceFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log_99002.trc")
	if err := os.WriteFile(p, []byte("this is not a trace"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "MSSQL/Log/log_99002.trc"})
	if err == nil {
		t.Fatalf("a non-trace .trc was parsed: %+v", res)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events from a refused file: %d", len(res.Events))
	}
}
