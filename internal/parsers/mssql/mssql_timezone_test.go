package mssql

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/parsers"
)

// jakartaBasis is the host zone the parent's real collections recorded:
// UTC+7 (UTC = local + bias, so the bias is -420).
func jakartaBasis() *parsers.TimeBasis {
	return &parsers.TimeBasis{
		ActiveBiasMinutes: -420,
		KeyName:           "SE Asia Standard Time",
		Source:            `SYSTEM hive Windows/System32/config/SYSTEM, ControlSet001\TimeZoneInformation ActiveTimeBias`,
	}
}

func writeTimezoneLog(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ERRORLOG")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParseWithContext_ConvertsLocalErrorLogReadingWithTheHostZone(t *testing.T) {
	text := "2026-10-21 16:05:40.12 Logon       Login failed for user 'alice'. [CLIENT: 203.0.113.5]\r\n"
	path := writeTimezoneLog(t, text)

	r, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "MSSQL/Log/ERRORLOG", TimeBasis: jakartaBasis()})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(r.Events))
	}
	e := r.Events[0]

	// 16:05:40 local in UTC+7 is 09:05:40 UTC the same day.
	if got := e.Timestamp.UTC().Format(time.RFC3339Nano); got != "2026-10-21T09:05:40.12Z" {
		t.Fatalf("timestamp = %q, want 2026-10-21T09:05:40.12Z", got)
	}
	// The recorded reading is kept exactly as written.
	if got := e.Extra["timestamp_local"]; got != "2026-10-21 16:05:40.12" {
		t.Errorf("timestamp_local = %q; the local reading must stay as recorded", got)
	}
	basis := e.Extra["timestamp_basis"]
	for _, want := range []string{
		"local time converted with host zone from SYSTEM hive",
		"SE Asia Standard Time",
		"UTC+07:00",
	} {
		if !strings.Contains(basis, want) {
			t.Errorf("timestamp_basis = %q; it must state %q", basis, want)
		}
	}
	// The mechanism is one fixed offset; it must not imply DST history.
	if !strings.Contains(basis, "daylight-saving changes not applied") {
		t.Errorf("timestamp_basis = %q; it must state the daylight-saving limitation", basis)
	}
	if got := e.Extra["timestamp_zone_source"]; got != jakartaBasis().Source {
		t.Errorf("timestamp_zone_source = %q; want the hive/value the offset came from", got)
	}
}

func TestParseWithContext_AgentLocalReadingUsesTheSameHostZone(t *testing.T) {
	text := "2026-10-21 16:05:40 - ! [298] SQLServer Error: 18456, Login failed for user 'alice'. [SQLSTATE 28000]\r\n"
	path := writeTimezoneLog(t, text)

	r, err := NewAgent().ParseWithContext(path, parsers.ParseContext{EvidencePath: "MSSQL/Log/SQLAGENT.OUT", TimeBasis: jakartaBasis()})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(r.Events))
	}
	if got := r.Events[0].Timestamp.UTC().Format(time.RFC3339); got != "2026-10-21T09:05:40Z" {
		t.Fatalf("timestamp = %q, want 2026-10-21T09:05:40Z", got)
	}
	if r.Events[0].Extra["timestamp_local"] != "2026-10-21 16:05:40" {
		t.Errorf("timestamp_local = %q", r.Events[0].Extra["timestamp_local"])
	}
}

func TestParseWithContext_NoHostZoneLeavesTheLocalReadingUndated(t *testing.T) {
	text := "2026-10-21 16:05:40.12 Logon       Login failed for user 'alice'.\r\n"
	path := writeTimezoneLog(t, text)

	r, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "MSSQL/Log/ERRORLOG"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(r.Events))
	}
	e := r.Events[0]
	if !e.Timestamp.IsZero() {
		t.Fatalf("timestamp = %v; without a recorded zone the reading must stay undated", e.Timestamp)
	}
	if e.Extra["timestamp_basis"] != "local time; offset not recorded" {
		t.Errorf("timestamp_basis = %q; want the unchanged local-time statement", e.Extra["timestamp_basis"])
	}
	if _, ok := e.Extra["timestamp_zone_source"]; ok {
		t.Error("timestamp_zone_source present without a recorded zone")
	}
}

// A zone with daylight saving is converted with the one offset the hive
// recorded -- Windows' TimeZoneInformation carries no transition history --
// and the basis says so. The second record shows the resulting one-hour
// limitation across a DST boundary rather than hiding it.
func TestParseWithContext_DSTZoneUsesTheRecordedFixedOffsetAndSaysSo(t *testing.T) {
	path := writeTimezoneLog(t, "2026-07-15 12:00:00.00 Logon       Login failed for user 'bob'.\r\n")
	basis := &parsers.TimeBasis{
		ActiveBiasMinutes: 240, // UTC-4, the daylight offset in force when the hive was written
		KeyName:           "Eastern Standard Time",
		Source:            `SYSTEM hive Windows/System32/config/SYSTEM, ControlSet001\TimeZoneInformation ActiveTimeBias`,
	}
	r, err := New().ParseWithContext(path, parsers.ParseContext{TimeBasis: basis})
	if err != nil || len(r.Events) != 1 {
		t.Fatalf("parse: err=%v events=%d", err, len(r.Events))
	}
	if got := r.Events[0].Timestamp.UTC().Format(time.RFC3339); got != "2026-07-15T16:00:00Z" {
		t.Fatalf("timestamp = %q, want 2026-07-15T16:00:00Z", got)
	}
	if !strings.Contains(r.Events[0].Extra["timestamp_basis"], "daylight-saving changes not applied") {
		t.Errorf("basis = %q; a fixed offset must state that DST is not applied", r.Events[0].Extra["timestamp_basis"])
	}
}

func TestParseWithContext_ExplicitOffsetWinsOverTheHostZone(t *testing.T) {
	text := "2026-10-21 16:05:40.12+07:00 Server      explicit offset\r\n"
	path := writeTimezoneLog(t, text)

	r, err := New().ParseWithContext(path, parsers.ParseContext{TimeBasis: jakartaBasis()})
	if err != nil || len(r.Events) != 1 {
		t.Fatalf("parse: err=%v events=%d", err, len(r.Events))
	}
	e := r.Events[0]
	if got := e.Timestamp.UTC().Format(time.RFC3339); got != "2026-10-21T09:05:40Z" {
		t.Errorf("timestamp = %q, want the recorded offset's instant", got)
	}
	if e.Extra["timestamp_basis"] != "explicit offset" {
		t.Errorf("basis = %q; a recorded offset must not be converted again", e.Extra["timestamp_basis"])
	}
	if _, ok := e.Extra["timestamp_zone_source"]; ok {
		t.Error("timestamp_zone_source added to an explicit instant")
	}
	if _, ok := e.Extra["timestamp_local"]; ok {
		t.Error("timestamp_local kept for an explicit instant")
	}
}

func TestParseWithContext_RecordedBiasWithoutAZoneNameStillStatesItsSource(t *testing.T) {
	path := writeTimezoneLog(t, "2026-10-21 16:05:40.12 Logon       Login failed for user 'alice'.\r\n")
	basis := &parsers.TimeBasis{ActiveBiasMinutes: -420, Source: "SYSTEM hive ControlSet001 ActiveTimeBias"}

	r, err := New().ParseWithContext(path, parsers.ParseContext{TimeBasis: basis})
	if err != nil || len(r.Events) != 1 {
		t.Fatalf("parse: err=%v events=%d", err, len(r.Events))
	}
	if got := r.Events[0].Timestamp.UTC().Format(time.RFC3339); got != "2026-10-21T09:05:40Z" {
		t.Errorf("timestamp = %q", got)
	}
	basisText := r.Events[0].Extra["timestamp_basis"]
	if !strings.Contains(basisText, "zone name not recorded") || !strings.Contains(basisText, "UTC+07:00") {
		t.Errorf("basis = %q; a missing name must be stated, not filled in", basisText)
	}
	if !strings.Contains(basisText, "daylight-saving changes not applied") {
		t.Errorf("basis = %q; the fixed-offset limit must be stated", basisText)
	}
}

func TestStreamWithContext_MatchesLegacyConversion(t *testing.T) {
	path := writeTimezoneLog(t, "2026-10-21 16:05:40.12 Logon       Login failed for user 'alice'.\r\n2026-10-21 16:06:00.50 Server      SQL Server is ready\r\n")
	pc := parsers.ParseContext{EvidencePath: "MSSQL/Log/ERRORLOG", TimeBasis: jakartaBasis()}

	want, err := New().ParseWithContext(path, pc)
	if err != nil {
		t.Fatal(err)
	}
	var got parsers.ParseResult
	cov, err := New().ParseStream(context.Background(), path, pc, func(b parsers.ParseResult) error {
		got.Events = append(got.Events, b.Events...)
		got.Raw = append(got.Raw, b.Raw...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stream and legacy disagree: %d/%d events", len(got.Events), len(want.Events))
	}
	if cov.Mapped != 2 || cov.Undated != 0 {
		t.Fatalf("coverage = %+v; converted records must not be counted as undated", cov)
	}
	if got.Events[1].Timestamp.UTC().Format(time.RFC3339) != "2026-10-21T09:06:00Z" {
		t.Errorf("second timestamp = %v", got.Events[1].Timestamp)
	}
}
