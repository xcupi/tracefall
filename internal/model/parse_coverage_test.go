package model

import (
	"encoding/json"
	"testing"
)

func TestParseCoverageMeasured(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `{"notes":["reader caveat"]}`, `{"hive_replay":{"state":"clean"}}`,
		`{"hive_replay":{"state":"not_recoverable"}}`,
		`{"hive_replay":{"state":"replayed"}}`,
		`{"hive_replay":{"state":"replayed_partial"}}`,
		`{"hive_replay":{"state":"no_logs"}}`,
		`{"hive_replay":{"state":"not_recoverable"},"notes":["gap"]}`,
		`{"companion_of":"vol1/SYSTEM"}`, `{"companion_of":"vol1/SYSTEM","notes":["gap"]}`,
		`{"companion_of":"vol1/SYSTEM","hive_replay":{"state":"replayed"}}`,
		`{"companion_of":"vol1/SYSTEM","hive_replay":{"state":"replayed"},"notes":["gap"]}`,
		`{"records_read":0,"mapped":0}`, `{"emitted_events":0,"notes":["gap"]}`,
	} {
		t.Run(raw, func(t *testing.T) {
			var c *ParseCoverage
			if err := json.Unmarshal([]byte(raw), &c); err != nil {
				t.Fatal(err)
			}
			want := raw == `{}` || raw == `{"records_read":0,"mapped":0}` || raw == `{"emitted_events":0,"notes":["gap"]}`
			if got := c.Measured(); got != want {
				t.Errorf("Measured()=%v want %v", got, want)
			}
			if c != nil && len(c.Notes) > 0 && !c.Incomplete() {
				t.Error("metadata caveat must remain incomplete independent of measurement")
			}
		})
	}
}

func TestParseCoverageMeasuredMetricsWithMetadata(t *testing.T) {
	metrics := []string{`"records_read":1`, `"mapped":1`, `"unmapped":1`, `"undated":1`, `"records_failed":1`, `"chunks_read":1`, `"chunks_failed":1`, `"limit_reached":true`, `"by_event":[{"event_id":1}]`, `"unlisted_records":1`, `"emitted_events":0`, `"emitted_events":2`}
	for _, metric := range metrics {
		t.Run(metric, func(t *testing.T) {
			raw := `{"companion_of":"vol1/SYSTEM","hive_replay":{"state":"clean"},"notes":["caveat"],` + metric + `}`
			var c ParseCoverage
			if err := json.Unmarshal([]byte(raw), &c); err != nil {
				t.Fatal(err)
			}
			if !c.Measured() {
				t.Fatal("actual metric must remain measured")
			}
		})
	}
}

// A census that could not list every table must never read as complete.
func TestIncompleteWhenTablesAreUnlisted(t *testing.T) {
	c := &ParseCoverage{Tables: []CoverageTable{{Table: "{T}", Rows: 1, Interpreted: true}}, TablesUnlisted: 3}
	if !c.Incomplete() {
		t.Error("coverage with unlisted tables reads as complete")
	}
	if (&ParseCoverage{Tables: []CoverageTable{{Table: "{T}", Rows: 1, Interpreted: true}}}).Incomplete() {
		t.Error("a fully listed, fully interpreted census must not read as incomplete")
	}
}

// A truncated-tail claim is the parser's explicit statement that its only read
// failure is the file's final record. It must read as incomplete (a report
// must never call such a source complete) and it must be stated in one
// sentence that carries the three numbers an analyst can check against bytes.
func TestTruncatedTailIsIncompleteAndStated(t *testing.T) {
	c := &ParseCoverage{
		RecordsRead: 1000, Mapped: 1000, Undated: 1000, RecordsFailed: 1,
		TruncatedTail: &TruncatedTail{Records: 1000, StartOffset: 4096, BytesUnread: 67},
	}
	if !c.Incomplete() {
		t.Error("a declared truncated tail reads as complete")
	}
	const want = "partial: 1000 records imported; the final record was cut short at byte offset 4096, so 67 bytes of the file were not read"
	if got := c.TailSummary(); got != want {
		t.Errorf("TailSummary() = %q, want %q", got, want)
	}
	// The claim must survive the JSON stored in parse_coverage_json, and the
	// sentence must not be a field of its own: it is derived, so it can never
	// disagree with the numbers.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back ParseCoverage
	if err = json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.TruncatedTail == nil || *back.TruncatedTail != *c.TruncatedTail {
		t.Fatalf("truncated-tail claim did not round-trip: %s", raw)
	}
	if back.TailSummary() != want {
		t.Errorf("round-tripped TailSummary() = %q", back.TailSummary())
	}
}

func TestTruncatedTailNilMakesNoClaim(t *testing.T) {
	c := &ParseCoverage{RecordsRead: 3, Mapped: 3}
	if c.Incomplete() {
		t.Error("complete coverage with no tail claim reads as incomplete")
	}
	if got := c.TailSummary(); got != "" {
		t.Errorf("TailSummary() = %q, want empty when no tail was declared", got)
	}
	var nilCov *ParseCoverage
	if nilCov.TailSummary() != "" || nilCov.Incomplete() {
		t.Error("nil coverage made a claim")
	}
}

// A file can be cut inside its first record. The claim is still the truth, and
// it must say so rather than read as an ordinary read of zero records.
func TestTruncatedTailWithZeroRecordsIsStated(t *testing.T) {
	c := &ParseCoverage{RecordsFailed: 1, TruncatedTail: &TruncatedTail{Records: 0, StartOffset: 2360, BytesUnread: 67}}
	if !c.Incomplete() {
		t.Error("a zero-record truncated tail reads as complete")
	}
	const want = "partial: 0 records imported; the final record was cut short at byte offset 2360, so 67 bytes of the file were not read"
	if got := c.TailSummary(); got != want {
		t.Errorf("TailSummary() = %q, want %q", got, want)
	}
}
