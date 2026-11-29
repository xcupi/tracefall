package ingest

// Tests for the one narrow admission the stream protocol allows: a parser may
// declare in its coverage that its only read failure is the file's final
// record. Everything else keeps the historical refusal.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssql"
)

// runTailFrames runs a scripted worker that emits exactly these frames, with
// absPath as the file the parent may measure. The frames are the parser's
// report; the assertions are about what the pipeline does with it.
func runTailFrames(t *testing.T, absPath string, frames []streamFrame) (int, *model.ParseCoverage, error) {
	t.Helper()
	script := "#!/bin/sh\nprintf '%s\\n'"
	for _, f := range frames {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		script += " '" + string(b) + "'"
	}
	script += "\n"
	path := filepath.Join(t.TempDir(), "worker")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	calls := 0
	cov, err := (Subprocess{Exe: path}).RunStream(context.Background(), mssql.New(), "", absPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		calls++
		return nil
	})
	return calls, cov, err
}

// tailBatch is the one batch of two records every case starts from.
func tailBatch() streamFrame {
	return streamFrame{Batch: &parsers.ParseResult{
		Events: []model.Event{{SourceReference: "record:1"}, {SourceReference: "record:2"}},
		Raw:    []model.RawEvidence{{SourceReference: "record:1", Raw: "one"}, {SourceReference: "record:2", Raw: "two"}},
	}}
}

// tailCoverage is a fresh claim: two complete records, the third record cut
// short at byte 900 of a 1000-byte file.
func tailCoverage() *model.ParseCoverage {
	c := &model.ParseCoverage{
		RecordsRead: 2, Mapped: 2, Undated: 2, RecordsFailed: 1,
		TruncatedTail: &model.TruncatedTail{Records: 2, StartOffset: 900, BytesUnread: 100},
	}
	c.Notes = append(c.Notes, c.TailSummary())
	return c
}

// tailFile writes a file of exactly the size the claim describes.
func tailFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log_857.trc")
	if err := os.WriteFile(path, make([]byte, 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A declared truncated tail is admitted, and the coverage reaches the caller
// byte for byte: the pipeline stores the parser's measurement, it does not
// invent one.
func TestStreamAdmitsDeclaredTruncatedTail(t *testing.T) {
	cov := tailCoverage()
	calls, got, err := runTailFrames(t, tailFile(t), []streamFrame{tailBatch(), {Done: true, Coverage: cov}})
	if err != nil {
		t.Fatalf("a declared truncated tail was refused: %v", err)
	}
	if calls != 1 || got == nil || got.TruncatedTail == nil {
		t.Fatalf("calls=%d coverage=%+v", calls, got)
	}
	want, _ := json.Marshal(cov)
	raw, _ := json.Marshal(got)
	if string(want) != string(raw) {
		t.Fatalf("ingest rewrote the parser's coverage:\n got %s\nwant %s", raw, want)
	}
	if got.TailSummary() == "" || !got.Incomplete() {
		t.Fatal("admitted coverage does not read as partial")
	}
}

// Every other shape of incomplete coverage keeps the historical refusal. The
// claim is a permission, never a default: without it, one failed record still
// fails the source.
func TestStreamRefusesEveryOtherIncompleteCoverage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*model.ParseCoverage)
		abs    string
	}{
		{name: "no claim at all", mutate: func(c *model.ParseCoverage) { c.TruncatedTail = nil }},
		{name: "claim plus a reached limit", mutate: func(c *model.ParseCoverage) { c.LimitReached = true }},
		{name: "claim plus a failed chunk", mutate: func(c *model.ParseCoverage) { c.ChunksFailed = 1 }},
		{name: "claim plus two failed records", mutate: func(c *model.ParseCoverage) { c.RecordsFailed = 2 }},
		{name: "claim naming fewer records than were read", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.Records = 1 }},
		{name: "claim naming more records than were read", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.Records = 3 }},
		{name: "claim at offset zero", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.StartOffset = 0 }},
		{name: "claim of no unread bytes", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.BytesUnread = 0 }},
		{name: "claim past the end of the file", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.BytesUnread = 101 }},
		{name: "claim starting past the end of the file", mutate: func(c *model.ParseCoverage) { c.TruncatedTail.StartOffset = 1000 }},
		{name: "claim that cannot be checked against the file", mutate: func(*model.ParseCoverage) {}, abs: filepath.Join(t.TempDir(), "missing.trc")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cov := tailCoverage()
			tc.mutate(cov)
			abs := tailFile(t)
			if tc.abs != "" {
				abs = tc.abs
			}
			calls, got, err := runTailFrames(t, abs, []streamFrame{tailBatch(), {Done: true, Coverage: cov}})
			if err == nil || got == nil {
				t.Fatalf("refused-shape coverage was admitted after %d batch(es): coverage=%+v", calls, got)
			}
		})
	}
}

// A claim that is present but unusable must say why in the analyst's terms,
// not fall back to "incomplete coverage without an error" or to the generic
// "The file could not be parsed."
func TestStreamStatesWhyATailClaimWasRefused(t *testing.T) {
	t.Run("the file ends inside its first record", func(t *testing.T) {
		cov := &model.ParseCoverage{
			RecordsFailed: 1,
			TruncatedTail: &model.TruncatedTail{Records: 0, StartOffset: 400, BytesUnread: 100},
		}
		_, _, err := runTailFrames(t, tailFile(t), []streamFrame{{Done: true, Coverage: cov}})
		var classified *ClassifiedError
		if !errors.As(err, &classified) {
			t.Fatalf("refusal is %T (%v), want a classified error", err, err)
		}
		if classified.Category != "corrupt_or_truncated" || !strings.Contains(classified.Message, "ends inside its first record") {
			t.Fatalf("refusal = %q/%q", classified.Category, classified.Message)
		}
	})
	t.Run("the claim contradicts the counters", func(t *testing.T) {
		cov := tailCoverage()
		cov.TruncatedTail.Records = 7
		_, _, err := runTailFrames(t, tailFile(t), []streamFrame{tailBatch(), {Done: true, Coverage: cov}})
		var classified *ClassifiedError
		if !errors.As(err, &classified) {
			t.Fatalf("refusal is %T (%v), want a classified error", err, err)
		}
		if classified.Category != "internal_error" || !strings.Contains(classified.Message, "7 records claimed, 2 read") {
			t.Fatalf("refusal = %q/%q", classified.Category, classified.Message)
		}
	})
}

// A zero-record file is never admitted as an imported source: an empty partial
// import would read as evidence of no activity.
func TestStreamNeverAdmitsAZeroRecordTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log_858.trc")
	if err := os.WriteFile(path, make([]byte, 500), 0o600); err != nil {
		t.Fatal(err)
	}
	cov := &model.ParseCoverage{
		RecordsFailed: 1,
		TruncatedTail: &model.TruncatedTail{Records: 0, StartOffset: 400, BytesUnread: 100},
	}
	_, got, err := runTailFrames(t, path, []streamFrame{{Done: true, Coverage: cov}})
	if err == nil || got == nil {
		t.Fatalf("a zero-record tail was imported: coverage=%+v", got)
	}
	if !strings.Contains(err.Error(), "no complete record") {
		t.Fatalf("zero-record refusal = %v", err)
	}
}
