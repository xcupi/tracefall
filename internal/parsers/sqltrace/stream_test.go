package sqltrace

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func streamFile(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "log_99003.trc")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runStream(t *testing.T, p string, sink parsers.RecordSink) (*model.ParseCoverage, int, error) {
	t.Helper()
	n := 0
	inner := func(b parsers.ParseResult) error {
		n += len(b.Events)
		if sink != nil {
			return sink(b)
		}
		return nil
	}
	cov, err := New().ParseStream(context.Background(), p, parsers.ParseContext{EvidencePath: "MSSQL/Log/log_99003.trc"}, inner)
	return cov, n, err
}

func manyRows(n int) []testRow {
	rows := make([]testRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, testRow{event: 20, fields: []testField{
			textField(1, "Login failed for user 'svc_test'. [CLIENT: 192.0.2.10]"),
			textField(8, "TESTHOST-A"), textField(11, `TESTDOM\svc_test`),
			timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)),
			intField(23, 0), intField(31, 18456),
		}})
	}
	return rows
}

func TestParseStreamEmitsEveryRowAndFullCoverage(t *testing.T) {
	rows := manyRows(300)
	p := streamFile(t, buildTrace(t, map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}, rows))
	cov, n, err := runStream(t, p, nil)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if n != 300 || cov.RecordsRead != 300 || cov.Mapped != 300 || cov.Unmapped != 0 {
		t.Fatalf("events=%d coverage=%+v", n, cov)
	}
	if cov.LimitReached || cov.RecordsFailed != 0 || cov.Unmapped != 0 {
		t.Fatalf("coverage marked failed: %+v", cov)
	}
	// Zone-less trace events carry a local reading, never an instant, so the
	// model's "undated" count is every row. That is the ERRORLOG parser's
	// contract too.
	if cov.Undated != 300 {
		t.Fatalf("undated = %d, want 300", cov.Undated)
	}
	if len(cov.ByEvent) != 1 || cov.ByEvent[0].Records != 300 || cov.ByEvent[0].Mapped != 300 {
		t.Fatalf("by-event = %+v", cov.ByEvent)
	}
}

func TestParseStreamStopsAtSinkFailure(t *testing.T) {
	stop := errors.New("sink refused")
	rows := manyRows(5000)
	p := streamFile(t, buildTrace(t, map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}, rows))
	cov, n, err := runStream(t, p, func(parsers.ParseResult) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("err = %v, want the sink error", err)
	}
	if n >= 5000 || cov.RecordsRead >= 5000 {
		t.Fatalf("kept reading after a sink failure: events=%d records=%d", n, cov.RecordsRead)
	}
	if cov.RecordsFailed != 0 {
		t.Fatalf("a sink failure was counted as a bad record: %+v", cov)
	}
}

func TestParseStreamHonoursCancellation(t *testing.T) {
	rows := manyRows(5000)
	p := streamFile(t, buildTrace(t, map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}, rows))
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	cov, err := New().ParseStream(ctx, p, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		n += len(b.Events)
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if !cov.LimitReached {
		t.Fatalf("cancellation did not mark the limit: %+v", cov)
	}
	if n >= 5000 {
		t.Fatalf("kept reading after cancellation: %d events", n)
	}
}

// The parser is the only component that can say "only the final record is
// missing". This test used to require a truncated tail to be returned as an
// error; under the truncated-tail policy the parser states the loss in its
// coverage instead, so the pipeline can keep the complete records and admit
// the source as partial. What has NOT changed: the complete records are still
// delivered (a truncated tail is never silence), the failed record is still
// counted, and the loss is still stated.
func TestParseStreamDeclaresTruncatedTailAndKeepsCompleteRecords(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}
	rows := manyRows(4)
	blob := buildTrace(t, defs, rows)
	// The fourth record starts exactly where a three-row trace ends, so the
	// claim's offset can be checked against the bytes rather than guessed.
	tailStart := len(buildTrace(t, defs, rows[:3]))
	blob = blob[:len(blob)-5]
	p := streamFile(t, blob)
	cov, n, err := runStream(t, p, nil)
	if err != nil {
		t.Fatalf("a final record cut short must be declared, not returned as a failure: %v", err)
	}
	if n != 3 || cov.RecordsRead != 3 || cov.RecordsFailed != 1 || cov.LimitReached {
		t.Fatalf("events=%d coverage=%+v", n, cov)
	}
	if cov.TruncatedTail == nil {
		t.Fatalf("a truncated final record was not declared: %+v", cov)
	}
	want := model.TruncatedTail{Records: 3, StartOffset: int64(tailStart), BytesUnread: int64(len(blob) - tailStart)}
	if *cov.TruncatedTail != want {
		t.Fatalf("truncated-tail claim = %+v, want %+v", *cov.TruncatedTail, want)
	}
	if !cov.Incomplete() {
		t.Fatal("a declared truncated tail reads as complete coverage")
	}
	if !strings.Contains(strings.Join(cov.Notes, "; "), cov.TailSummary()) || cov.TailSummary() == "" {
		t.Fatalf("notes do not state the partial read: %v", cov.Notes)
	}
}

// Damage in the middle is not a truncated tail: the chain after the damage was
// never read, so the parser must not claim that everything before a final
// record is intact. This is the case the policy must keep failing.
func TestParseStreamMidFileDamageIsNotATailClaim(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}
	rows := manyRows(4)
	blob := buildTrace(t, defs, rows)
	third := len(buildTrace(t, defs, rows[:2]))
	blob[third] = 0x00
	cov, n, err := runStream(t, streamFile(t, blob), nil)
	if err == nil {
		t.Fatal("a damaged record in the middle was accepted")
	}
	if cov.TruncatedTail != nil {
		t.Fatalf("mid-file damage was declared as a truncated tail: %+v", cov.TruncatedTail)
	}
	if n != 2 || cov.RecordsFailed != 1 {
		t.Fatalf("events=%d coverage=%+v", n, cov)
	}
}

// A file cut inside its first record has no complete record to stand behind.
// The parser still states the measurement (zero records, where the tail
// begins, how many bytes are unread) so the pipeline can refuse the import
// with a specific reason rather than a generic parse failure.
func TestParseStreamTruncatedFirstRecordDeclaresZeroRecords(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}
	dataStart := len(buildTrace(t, defs, nil))
	blob := buildTrace(t, defs, manyRows(2))[:dataStart+5]
	cov, n, err := runStream(t, streamFile(t, blob), nil)
	if err != nil {
		t.Fatalf("the measurement must be declared, not raised: %v", err)
	}
	if n != 0 || cov.RecordsRead != 0 || cov.RecordsFailed != 1 {
		t.Fatalf("events=%d coverage=%+v", n, cov)
	}
	want := model.TruncatedTail{Records: 0, StartOffset: int64(dataStart), BytesUnread: 5}
	if cov.TruncatedTail == nil || *cov.TruncatedTail != want {
		t.Fatalf("truncated-tail claim = %+v, want %+v", cov.TruncatedTail, want)
	}
}

// A clean trace makes no claim at all: the permission must never be granted by
// default, or the pipeline would admit real mid-file losses as tails.
func TestParseStreamCleanEndMakesNoTailClaim(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}
	cov, n, err := runStream(t, streamFile(t, buildTrace(t, defs, manyRows(4))), nil)
	if err != nil || n != 4 {
		t.Fatalf("clean trace: events=%d err=%v", n, err)
	}
	if cov.TruncatedTail != nil {
		t.Fatalf("a clean trace claimed a truncated tail: %+v", cov.TruncatedTail)
	}
}

// writeLargeTrace writes a trace-shaped file of about size bytes without
// holding it in memory, so the memory measurement below is about the parser.
func writeLargeTrace(t *testing.T, size int) string {
	t.Helper()
	defs := map[uint16][]uint16{20: {1, 8, 11, 14, 23, 31}}
	head := buildTrace(t, defs, manyRows(1))
	one := manyRows(1)
	rowOnly := head[len(head)-sumRowsLen(one):]
	p := filepath.Join(t.TempDir(), "log_99004.trc")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	if _, err := w.Write(head[:len(head)-sumRowsLen(one)]); err != nil {
		t.Fatal(err)
	}
	for written := len(head); written < size; written += len(rowOnly) {
		if _, err := w.Write(rowOnly); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseStreamBoundedMemoryOnLargeFile(t *testing.T) {
	const size = 20 << 20
	p := writeLargeTrace(t, size)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() < 19<<20 {
		t.Fatalf("fixture is only %d bytes", st.Size())
	}
	var peak uint64
	count := 0
	cov, err := New().ParseStream(context.Background(), p, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		count += len(b.Events)
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapInuse > peak {
			peak = m.HeapInuse
		}
		return nil
	})
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if count < 90000 || cov.RecordsRead != count {
		t.Fatalf("events=%d records=%d", count, cov.RecordsRead)
	}
	if peak > 64<<20 {
		t.Fatalf("peak heap %d MiB while parsing a %d MiB file", peak>>20, st.Size()>>20)
	}
}
