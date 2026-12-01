package sqltrace

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestTempDBObjectLifecycleNoiseCollapsedWhileSecurityEventsPreserved(t *testing.T) {
	defs := map[uint16][]uint16{
		20:  {1, 3, 11, 14, 35},
		46:  {3, 14, 22, 34, 35},
		47:  {3, 14, 22, 34, 35},
		106: {1, 3, 14, 42},
		116: {1, 3, 14, 35},
	}
	var rows []testRow
	// 250 tempdb Object:Created (by name) + 250 tempdb Object:Deleted (by dbid=2 without name).
	for i := 0; i < 250; i++ {
		rows = append(rows, testRow{event: 46, fields: []testField{
			intField(3, 2),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 0, i%60, 0)),
			intField(22, uint32(1000+i)),
			textField(34, "#tmp_work"),
			textField(35, "tempdb"),
		}})
		rows = append(rows, testRow{event: 47, fields: []testField{
			intField(3, 2),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 1, i%60, 0)),
			intField(22, uint32(1000+i)),
			textField(34, "#tmp_work"),
		}})
	}
	// Security, audit, DBCC, and non-tempdb DDL events that MUST be 100% preserved.
	rows = append(rows,
		testRow{event: 20, fields: []testField{
			textField(1, "Login failed for user 'svc_probe'. [CLIENT: 198.51.100.7]"),
			intField(3, 1), textField(11, "svc_probe"),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 2, 0, 0)),
			textField(35, "master"),
		}},
		testRow{event: 106, fields: []testField{
			textField(1, "ALTER LOGIN [svc_probe] ENABLE"),
			intField(3, 1),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 2, 5, 0)),
			textField(42, "svc_probe"),
		}},
		testRow{event: 116, fields: []testField{
			textField(1, "DBCC TRACEON (3604)"),
			intField(3, 1),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 2, 10, 0)),
			textField(35, "master"),
		}},
		testRow{event: 46, fields: []testField{
			intField(3, 5),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 2, 15, 0)),
			intField(22, 9001),
			textField(34, "ProductionProc"),
			textField(35, "APPDB"),
		}},
		testRow{event: 47, fields: []testField{
			intField(3, 5),
			timeField(14, testSYSTEMTIME(2026, 2, 10, 10, 2, 20, 0)),
			intField(22, 9001),
			textField(34, "ProductionProc"),
			textField(35, "APPDB"),
		}},
	)

	res, err := parseOne(t, buildTrace(t, defs, rows))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Expect 5 preserved events + 1 tempdb summary event = 6 total events (not 505!).
	if len(res.Events) != 6 {
		t.Fatalf("events = %d, want 6 (5 preserved + 1 tempdb summary)", len(res.Events))
	}
	if res.Coverage.RecordsRead != 505 || res.Coverage.Mapped != 6 || res.Coverage.Unmapped != 499 {
		t.Fatalf("coverage = %+v, want RecordsRead=505 Mapped=6 Unmapped=499", res.Coverage)
	}
	if res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != 6 {
		t.Fatalf("emitted = %v, want 6", res.Coverage.EmittedEvents)
	}

	var sawLoginFail, sawAlterLogin, sawDBCC, sawAppCreate, sawAppDelete bool
	var summary *model.Event
	for i := range res.Events {
		ev := &res.Events[i]
		switch {
		case ev.Extra["summary"] == "true":
			summary = ev
		case ev.EventType == model.EventSQLTraceLoginFailed:
			sawLoginFail = true
		case ev.EventType == model.EventSQLTracePrincipalChange:
			sawAlterLogin = true
		case ev.Extra["event_id"] == "116":
			sawDBCC = true
		case ev.EventType == model.EventSQLTraceObjectCreated && ev.Extra["database_name"] == "APPDB":
			sawAppCreate = true
		case ev.EventType == model.EventSQLTraceObjectDeleted && ev.Extra["database_name"] == "APPDB":
			sawAppDelete = true
		}
	}
	if !sawLoginFail || !sawAlterLogin || !sawDBCC || !sawAppCreate || !sawAppDelete {
		t.Fatalf("missing preserved events: loginFail=%v alterLogin=%v dbcc=%v appCreate=%v appDelete=%v",
			sawLoginFail, sawAlterLogin, sawDBCC, sawAppCreate, sawAppDelete)
	}
	if summary == nil {
		t.Fatal("missing tempdb summary event")
	}
	if summary.Extra["object_created_count"] != "250" || summary.Extra["object_deleted_count"] != "250" || summary.Extra["suppressed_count"] != "500" {
		t.Errorf("summary counts = %v", summary.Extra)
	}
	if !strings.Contains(strings.Join(res.Coverage.Notes, " | "), "collapsed 500 routine tempdb") {
		t.Errorf("coverage notes missing tempdb collapse note: %v", res.Coverage.Notes)
	}
}

func TestParseWithContext_ConvertsSQLTraceLocalTimesWithSystemTimeZone(t *testing.T) {
	defs := map[uint16][]uint16{
		20: {1, 14},
		46: {3, 14, 35},
	}
	rows := []testRow{
		{event: 20, fields: []testField{
			textField(1, "Login failed for user 'svc_tz'. [CLIENT: 192.0.2.25]"),
			timeField(14, testSYSTEMTIME(2026, 3, 15, 16, 30, 0, 123)),
		}},
		{event: 46, fields: []testField{
			intField(3, 2),
			timeField(14, testSYSTEMTIME(2026, 3, 15, 16, 31, 0, 0)),
			textField(35, "tempdb"),
		}},
	}
	p := writeTemp(t, buildTrace(t, defs, rows))
	basis := &parsers.TimeBasis{
		ActiveBiasMinutes: -420, // UTC+7
		KeyName:           "Synthetic UTC+7",
		Source:            `SYSTEM hive Windows/System32/config/SYSTEM, ControlSet001\TimeZoneInformation ActiveTimeBias`,
	}
	res, err := New().ParseWithContext(p, parsers.ParseContext{
		EvidencePath: "MSSQL/Log/log_99001.trc",
		TimeBasis:    basis,
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events = %d, want 2 (1 login fail + 1 tempdb summary)", len(res.Events))
	}
	// 16:30:00.123 UTC+7 -> 09:30:00.123 UTC
	if got := res.Events[0].Timestamp.UTC().Format(time.RFC3339Nano); got != "2026-03-15T09:30:00.123Z" {
		t.Errorf("login fail Timestamp = %q, want 2026-03-15T09:30:00.123Z", got)
	}
	if res.Events[0].Extra["timestamp_basis"] != "local_converted_via_system_tz" {
		t.Errorf("login fail timestamp_basis = %q", res.Events[0].Extra["timestamp_basis"])
	}
	// Summary event also converted: 16:31:00 UTC+7 -> 09:31:00 UTC
	if got := res.Events[1].Timestamp.UTC().Format(time.RFC3339); got != "2026-03-15T09:31:00Z" {
		t.Errorf("summary Timestamp = %q, want 2026-03-15T09:31:00Z", got)
	}
	if res.Coverage.Undated != 0 {
		t.Errorf("coverage.Undated = %d, want 0 when all rows converted", res.Coverage.Undated)
	}
}
