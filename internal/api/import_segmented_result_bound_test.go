package api

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// A SQL Server text log below the segmented size threshold whose PARSED result
// is larger than the bytes one parser run may return must still arrive: the
// whole-file stream is bounded by the runner's result bound, and the segmented
// path is the only one that never holds more than one batch.
//
// The bound is injected through the real runner (a small MaxOutputBytes), so
// the test reproduces the production failure exactly -- "the result is larger
// than N bytes" -- without writing a gigabyte file: the fixture is a few
// hundred KB and every per-frame size is far below the injected bound.

const resultBoundBytes int64 = 256 << 10

// utf16Log writes lines as the UTF-16LE text with a BOM that a Windows SQL
// Server writes, so the fixture has the same two-bytes-per-character shape as
// the evidence that failed.
func utf16Log(t *testing.T, path string, lines []string) int64 {
	t.Helper()
	text := strings.Join(lines, "\r\n") + "\r\n"
	u := utf16.Encode([]rune(text))
	b := make([]byte, 2+2*len(u))
	b[0], b[1] = 0xff, 0xfe
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2+2*i:], c)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return int64(len(b))
}

// engineRecords is n ordinary ERRORLOG records: one engine line each, written
// by the engine session word "Server" exactly as the real file does.
func engineRecords(from, to int) []string {
	out := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf("2026-10-%02d 03:%02d:%02d.11 Server      Microsoft SQL Server record %d %s",
			1+i/1440%28, (i/60)%60, i%60, i, strings.Repeat("p", 40)))
	}
	return out
}

// agentRecords is n SQLSERVERAGENT records: one agent line each.
func agentRecords(from, to int) []string {
	out := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf("2026-10-%02d 03:%02d:%02d - ! [364] The job record %d %s",
			1+i/1440%28, (i/60)%60, i%60, i, strings.Repeat("q", 40)))
	}
	return out
}

// resultBoundEnv is one case with exactly one SQL text log and no collection
// host, so host resolution cannot differ between the two paths.
type resultBoundEnv struct {
	svc            *Service
	caseID, collID string
	id, path       string
	size           int64
}

func newResultBoundEnv(t *testing.T, minBytes int64, name string, lines []string) resultBoundEnv {
	t.Helper()
	svc := newTestService(t)
	svc.SetSegmentedImport(minBytes, 0)
	c, err := svc.CreateCase("result bound "+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	size := utf16Log(t, filepath.Join(root, name), lines)
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	files, err := svc.store.ListSourceFilesByCollection(disc.Collection.ID)
	if err != nil || len(files) != 1 {
		t.Fatalf("discover: err=%v files=%d", err, len(files))
	}
	if !files[0].Supported {
		t.Fatalf("%s was not cataloged as supported evidence: %+v", name, files[0])
	}
	return resultBoundEnv{svc: svc, caseID: c.ID, collID: disc.Collection.ID, id: files[0].ID, path: files[0].Path, size: size}
}

// resultBoundRunner installs the real child-process runner with a small output
// bound: the same failure production hits, at a size a test can afford.
func resultBoundRunner(t *testing.T, maxOutput int64) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ingest.SetParserRunner(ingest.Subprocess{Exe: exe, MaxOutputBytes: maxOutput, Timeout: 5 * time.Minute})
	t.Cleanup(func() { ingest.SetParserRunner(nil) })
}

func (e resultBoundEnv) importOne(t *testing.T) ImportResult {
	t.Helper()
	res, err := e.svc.ImportEvidence(e.caseID, e.collID, []string{e.id})
	if err != nil {
		t.Fatalf("ImportEvidence: %v", err)
	}
	return res
}

func (e resultBoundEnv) visibleEvents(t *testing.T) int {
	t.Helper()
	n, err := e.svc.store.CountEvents(e.caseID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The reported failure. A 428 MB UTF-16 ERRORLOG is below the 512 MiB
// segmented threshold, so it took the whole-file stream, whose result passed
// the 1 GiB runner bound: the job completed with zero events and one parse
// error. Here the fixture is ~880 KB and the bound is 256 KiB -- same shape.
func TestSegmentedImportFallsBackWhenTheResultExceedsTheRunnerBound(t *testing.T) {
	const records = 4000 // measured: ~2.5 MB of event JSON, ~81 KB per batch
	env := newResultBoundEnv(t, 1<<30, "ERRORLOG", engineRecords(0, records))
	resultBoundRunner(t, resultBoundBytes)
	res := env.importOne(t)

	if len(res.ParseFailures) != 0 {
		t.Fatalf("the source failed instead of being re-admitted in segments: %+v", res.ParseFailures)
	}
	if res.EventCount != records {
		t.Fatalf("event count = %d, want %d (every record must arrive)", res.EventCount, records)
	}
	if n := env.visibleEvents(t); n != records {
		t.Errorf("visible events = %d, want %d", n, records)
	}
	sf, err := env.svc.store.GetSourceFile(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileImported || sf.EventCount != records {
		t.Errorf("source = %s with %d events, want imported with %d", sf.ImportStatus, sf.EventCount, records)
	}
	// Only the segmented path records an outcome, and the source is far below
	// the 1 GiB size threshold: this row is proof the fallback ran, not the
	// size rule.
	out, ok, err := env.svc.store.SegmentedImportOutcome(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || out.Outcome != "imported" || out.Segments < 1 || out.Events != records {
		t.Fatalf("segmented outcome = %+v ok=%v, want imported in >=1 segment with %d events", out, ok, records)
	}
}

// SQLSERVERAGENT logs are streaming, hostless SQL text logs read by the same
// parser family, so they must be admitted in segments too -- otherwise the
// fallback never applies to them and the same failure loses their events.
func TestSegmentedResultBoundFallbackImportsSQLAgentLogs(t *testing.T) {
	const records = 1200
	env := newResultBoundEnv(t, 1<<30, "SQLAGENT.OUT", agentRecords(0, records))
	resultBoundRunner(t, resultBoundBytes)
	res := env.importOne(t)

	if len(res.ParseFailures) != 0 {
		t.Fatalf("the agent log failed instead of being re-admitted in segments: %+v", res.ParseFailures)
	}
	if res.EventCount != records {
		t.Fatalf("event count = %d, want %d", res.EventCount, records)
	}
	sf, err := env.svc.store.GetSourceFile(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ArtifactType != model.ArtifactSQLAgentLog || sf.ImportStatus != model.SourceFileImported {
		t.Errorf("source = %s/%s, want %s/imported", sf.ArtifactType, sf.ImportStatus, model.ArtifactSQLAgentLog)
	}
	out, ok, err := env.svc.store.SegmentedImportOutcome(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || out.Outcome != "imported" || out.Segments < 1 || out.Events != records {
		t.Fatalf("segmented outcome = %+v ok=%v, want imported in >=1 segment with %d events", out, ok, records)
	}
}

// Admitting a type in segments is only allowed when it produces exactly the
// single-transaction result. This is that verification for SQLSERVERAGENT: the
// same file, imported whole and imported in segments, must leave the same rows
// (types, references, dedup identities, messages, counts) and the same
// duplicate accounting.
func TestSegmentedSQLAgentImportMatchesTheWholeFileImport(t *testing.T) {
	lines := agentRecords(0, 300)
	repeated := agentRecords(10, 11)[0]
	lines = append(lines, repeated, repeated)               // dedup inside one source
	whole := newResultBoundEnv(t, 0, "SQLAGENT.OUT", lines) // segmented disabled
	seg := newResultBoundEnv(t, 1, "SQLAGENT.OUT", lines)   // every streaming source segmented

	rw, rs := whole.importOne(t), seg.importOne(t)
	if len(rw.ParseFailures) != 0 || len(rs.ParseFailures) != 0 {
		t.Fatalf("failures: whole=%+v seg=%+v", rw.ParseFailures, rs.ParseFailures)
	}
	if rw.EventCount != rs.EventCount || rw.NewEventCount != rs.NewEventCount || rw.DuplicateEventCount != rs.DuplicateEventCount {
		t.Fatalf("counts differ: whole=%d/%d/%d seg=%d/%d/%d",
			rw.EventCount, rw.NewEventCount, rw.DuplicateEventCount, rs.EventCount, rs.NewEventCount, rs.DuplicateEventCount)
	}
	rows := func(e resultBoundEnv) []string {
		evs, err := e.svc.store.ListEvents(e.caseID)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(evs))
		for _, ev := range evs {
			// A zone-less ERRORLOG timestamp stays a local reading, so these
			// rows are undated and ListEvents' ORDER BY timestamp proves
			// nothing about order: compare the identities, sorted.
			out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%s", ev.EventType, ev.SourceReference, ev.DedupHash,
				ev.Extra["timestamp_local"], ev.Extra["message"], ev.Extra["agent_message_id"]))
		}
		sort.Strings(out)
		return out
	}
	a, b := rows(whole), rows(seg)
	if len(a) != len(b) {
		t.Fatalf("visible rows: whole=%d seg=%d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("row %d differs:\n whole %s\n seg   %s", i, a[i], b[i])
		}
	}
	if _, ok, _ := whole.svc.store.SegmentedImportOutcome(whole.id); ok {
		t.Error("the whole-file run used segments")
	}
	if out, ok, err := seg.svc.store.SegmentedImportOutcome(seg.id); err != nil || !ok || out.Outcome != "imported" || out.Segments < 1 {
		t.Errorf("segmented outcome = %+v ok=%v err=%v, want imported in >=1 segment", out, ok, err)
	}
}

// A failed file must stay a disclosed, per-file failure -- never a silent
// retry with a different mechanism, and never a job that reads as a clean
// success. This is the current behaviour, pinned through the job API the
// dashboard polls: it is checked here, not changed.
func TestResultBoundFailureStaysVisiblePerFileInTheImportJob(t *testing.T) {
	const records = 1200
	env := newResultBoundEnv(t, 0, "ERRORLOG", engineRecords(0, records)) // segments disabled: nothing can rescue it
	resultBoundRunner(t, resultBoundBytes)
	jobID, err := env.svc.StartImport(env.caseID, env.collID, []string{env.id})
	if err != nil {
		t.Fatal(err)
	}
	var prog ImportProgress
	for i := 0; i < 1200; i++ {
		prog, err = env.svc.ImportJob(env.caseID, jobID)
		if err != nil {
			t.Fatal(err)
		}
		if prog.Done {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !prog.Done || prog.Result == nil {
		t.Fatalf("job did not finish with a result: done=%v result=%v err=%q", prog.Done, prog.Result, prog.Error)
	}
	if prog.ParseErrors != 1 {
		t.Errorf("parse_errors = %d, want 1: a failed file must be counted, not dropped", prog.ParseErrors)
	}
	if len(prog.Result.ParseFailures) != 1 {
		t.Fatalf("parse_failures = %+v, want the one failed file", prog.Result.ParseFailures)
	}
	pf := prog.Result.ParseFailures[0]
	if pf.Path != env.path || pf.Stage != ParseStageParse || pf.Category != ParseFailureLimit || !strings.Contains(pf.Message, "larger than") {
		t.Errorf("failure = %+v, want %s at parse stage with the result-bound reason", pf, env.path)
	}
	if prog.Result.EventCount != 0 || env.visibleEvents(t) != 0 {
		t.Errorf("a failed source contributed events: result=%d visible=%d", prog.Result.EventCount, env.visibleEvents(t))
	}
	// The reason must outlive the job: it is what the evidence listing and
	// later reports read.
	sf, err := env.svc.store.GetSourceFile(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if sf.ImportStatus != model.SourceFileFailed {
		t.Errorf("source status = %q, want failed", sf.ImportStatus)
	}
	if sf.ParseCoverage == nil || sf.ParseCoverage.Failure == nil || !strings.Contains(sf.ParseCoverage.Failure.Message, "larger than") {
		t.Errorf("the failed source does not carry its persisted reason: %+v", sf.ParseCoverage)
	}
}

// The per-source staging ceiling is the other size limit of the same one-pass
// path. At the default 1 GiB it is reached at the same point as the runner's
// bound -- on the real 428 MB ERRORLOG it is reached FIRST -- so answering only
// the runner's bound would leave the reported failure in place. A source that
// cannot be staged at all can still be committed in segments, which stage
// nothing.
func TestSegmentedImportFallsBackWhenTheStagingBudgetIsReached(t *testing.T) {
	const (
		records = 4000 // ~2.5 MB of staged JSON, ~81 KB per batch
		budget  = 256 << 10
	)
	t.Setenv(stagingLimitEnv, fmt.Sprint(budget))
	env := newResultBoundEnv(t, 1<<30, "ERRORLOG", engineRecords(0, records))
	res := env.importOne(t)

	if len(res.ParseFailures) != 0 {
		t.Fatalf("the source failed instead of being re-admitted in segments: %+v", res.ParseFailures)
	}
	if res.EventCount != records {
		t.Fatalf("event count = %d, want %d", res.EventCount, records)
	}
	if n := env.visibleEvents(t); n != records {
		t.Errorf("visible events = %d, want %d", n, records)
	}
	out, ok, err := env.svc.store.SegmentedImportOutcome(env.id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || out.Outcome != "imported" || out.Segments < 1 || out.Events != records {
		t.Fatalf("segmented outcome = %+v ok=%v, want imported in >=1 segment with %d events", out, ok, records)
	}
}

// Disabling segmented imports disables the fallback with them: the failure is
// then the honest outcome, not a silent second mechanism.
func TestSegmentedFallbackRespectsSegmentedBeingDisabled(t *testing.T) {
	t.Setenv(stagingLimitEnv, fmt.Sprint(256<<10))
	env := newResultBoundEnv(t, 0, "ERRORLOG", engineRecords(0, 4000))
	res := env.importOne(t)
	if len(res.ParseFailures) != 1 || res.EventCount != 0 {
		t.Fatalf("failures = %+v events = %d, want the one failed file and no events", res.ParseFailures, res.EventCount)
	}
	if _, ok, err := env.svc.store.SegmentedImportOutcome(env.id); err != nil || ok {
		t.Errorf("a source was re-admitted in segments with segmented imports disabled (ok=%v err=%v)", ok, err)
	}
}

// failingStreamRunner fails every parse the way the runner can: a stopped
// process, a crash, or a worker-classified error.
type failingStreamRunner struct {
	err   error
	calls int
}

func (f *failingStreamRunner) Run(p parsers.ArtifactParser, root, abs string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	f.calls++
	return parsers.ParseResult{}, f.err
}

func (f *failingStreamRunner) RunStream(ctx context.Context, p parsers.ArtifactParser, root, abs string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	f.calls++
	return nil, f.err
}

// The fallback answers exactly the two size limits of the one-pass path (the
// runner's result bound and the per-source staging ceiling). A timeout, a crash
// or a classified parse error must stay what it is -- failing such a file a
// second time through another mechanism would hide the real reason and double
// the work.
func TestOnlyTheOnePassSizeLimitsAreRetriedInSegments(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"time limit", &ingest.ProcessFailure{Reason: "it ran past the 20m0s time limit and was stopped"}},
		{"worker crash", errors.New("parser process failed: the process ended: exit status 2")},
		{"classified corrupt", &ingest.ClassifiedError{Category: ParseFailureCorrupt, Message: "The file is corrupt, truncated, or structurally invalid, so it could not be parsed."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newResultBoundEnv(t, 1<<30, "ERRORLOG", engineRecords(0, 20))
			fr := &failingStreamRunner{err: tc.err}
			ingest.SetParserRunner(fr)
			t.Cleanup(func() { ingest.SetParserRunner(nil) })
			res := env.importOne(t)
			if len(res.ParseFailures) != 1 {
				t.Fatalf("failures = %+v, want the one file disclosed", res.ParseFailures)
			}
			if _, ok, err := env.svc.store.SegmentedImportOutcome(env.id); err != nil || ok {
				t.Errorf("a %s failure was retried in segments (outcome ok=%v err=%v)", tc.name, ok, err)
			}
			if fr.calls != 1 {
				t.Errorf("the parser ran %d times, want 1: no silent retry", fr.calls)
			}
			if env.visibleEvents(t) != 0 {
				t.Errorf("a failed source contributed events")
			}
		})
	}
}
