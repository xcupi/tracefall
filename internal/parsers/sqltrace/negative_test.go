package sqltrace

// Negative and identity tests added after the first run of this parser:
// a renamed non-trace file, cancellation on the collector path, and the
// cross-file identity rule that keeps two trace files apart.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// A file called log_*.trc whose text looks like SQL Server messages is not a
// trace. Detection may claim it by name, but the content confirmation and the
// frame reader must both refuse it.
func TestNonTraceFileWithPlausibleDatesIsRefused(t *testing.T) {
	body := "2026-01-02 03:04:05.06 Server      Microsoft SQL Server 2022 (RTM)\r\n" +
		"2026-01-02 03:04:06.10 Logon       Login failed for user 'svc_test'. [CLIENT: 192.0.2.10]\r\n" +
		"2026-01-02 03:04:07.11 spid51      Error: 18456, Severity: 14, State: 8.\r\n"
	p := filepath.Join(t.TempDir(), "log_99005.trc")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if New().ConfirmContent([]byte(body)) {
		t.Fatal("text was confirmed as a trace header")
	}
	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "MSSQL/Log/log_99005.trc"})
	if err == nil {
		t.Fatalf("a text file named .trc was parsed: %d events", len(res.Events))
	}
	if !errors.Is(err, ErrNotTrace) {
		t.Fatalf("err = %v, want ErrNotTrace", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events from a refused file: %d", len(res.Events))
	}
	if res.Coverage == nil || res.Coverage.RecordsFailed != 1 {
		t.Fatalf("coverage = %+v", res.Coverage)
	}
}

// Parse is implemented on the same collector as ParseWithContext, so a caller
// that reaches it with a cancelled context gets no events and an explicit
// cancellation, not a partial read reported as success.
func TestCollectorHonoursCancellation(t *testing.T) {
	rows := manyRows(400)
	p := writeTemp(t, buildTrace(t, map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}, rows))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := New().parseContext(ctx, p, parsers.ParseContext{EvidencePath: "MSSQL/Log/log_99001.trc"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("cancelled collector emitted %d events", len(res.Events))
	}
	if res.Coverage == nil || !res.Coverage.LimitReached {
		t.Fatalf("coverage = %+v", res.Coverage)
	}
}

// Two trace files number their rows from 1 and roll over, so the ordinal alone
// cannot identify a row. The record byte offset separates files; a
// re-collection of the same file keeps the same offsets and still deduplicates.
func TestDedupSeparatesFilesAndKeepsRecollections(t *testing.T) {
	defsSmall := map[uint16][]uint16{20: {1, 14}}
	defsLarge := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}, 46: {3, 14, 34}}
	row := testRow{event: 20, fields: []testField{
		textField(1, "Login failed for user 'svc_test'."),
		timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)),
	}}
	a, err := parseOne(t, buildTrace(t, defsSmall, []testRow{row}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseOne(t, buildTrace(t, defsLarge, []testRow{row}))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Events) != 1 || len(b.Events) != 1 {
		t.Fatalf("events = %d/%d", len(a.Events), len(b.Events))
	}
	ea, eb := a.Events[0], b.Events[0]
	if ea.Extra["record_offset"] == "" || ea.Extra["record_offset"] == eb.Extra["record_offset"] {
		t.Fatalf("record offsets do not separate the files: %q vs %q", ea.Extra["record_offset"], eb.Extra["record_offset"])
	}
	if ea.ComputeDedupHash() == eb.ComputeDedupHash() {
		t.Fatal("rows from two different trace files share one identity")
	}
	// The same file read twice -- a re-collection -- must keep its hash.
	again, err := parseOne(t, buildTrace(t, defsSmall, []testRow{row}))
	if err != nil {
		t.Fatal(err)
	}
	if again.Events[0].ComputeDedupHash() != ea.ComputeDedupHash() {
		t.Fatal("a re-collection of the same file produced a different identity")
	}
	if again.Events[0].Extra["record_offset"] != ea.Extra["record_offset"] {
		t.Fatal("a re-collection produced a different record offset")
	}
	// The parser's key is the one dedup.go reads, and it is a byte offset past
	// the file header rather than a row number.
	off, convErr := strconv.Atoi(ea.Extra["record_offset"])
	if convErr != nil || off <= 0x290 {
		t.Fatalf("record_offset = %q", ea.Extra["record_offset"])
	}
	var _ = model.ArtifactSQLTrace
}
