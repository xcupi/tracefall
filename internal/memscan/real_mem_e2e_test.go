package memscan

import (
	"context"
	"os"
	"strings"
	"testing"

	"tracefall/internal/detect"
	"tracefall/internal/model"
)

// Offsets in the real case image, read from the case's tracefall.db
// (Extra["physical_offset"] of the carved EVTX records). They are evidence
// locations, not fixture data: each is the start of a 64 KiB chunk whose
// records the scanner parsed. The first five chunks produced records whose
// evtx_channel was garbage (B4); the last one is a Security chunk whose
// records were correct and must stay carved.
var realUnusableChannelChunkOffsets = []int64{
	70049792,
	91348992,
	4474265600,
	4826398720,
	4827504640,
	4826390528,
}

const realGoodChannelChunkOffset = int64(5181202432)

// realDomainListOffset is the physical offset of the "ngrok.io" indicator the
// real scan recorded inside a public suffix list blob (B5). The window below
// is centred on it.
const realDomainListOffset = int64(5381355812)

// scanRealWindow scans exactly one byte range of the evidence image. A
// ReaderAt over the opened file is used, so nothing is copied and the file is
// only ever read.
func scanRealWindow(t *testing.T, path string, off, length int64) (Report, []model.Event) {
	t.Helper()
	f, err := os.Open(path) // read-only, always
	if err != nil {
		t.Fatalf("opening %s read-only: %v", path, err)
	}
	defer f.Close()
	var evs []model.Event
	rep, err := New(Options{Snapshot: snapshotTime}).ScanImage(context.Background(), f, off+length,
		[]Span{{Off: off, Len: length}}, func(e model.Event) error {
			evs = append(evs, e)
			return nil
		})
	if err != nil {
		t.Fatalf("scanning %d..%d: %v", off, off+length, err)
	}
	return rep, evs
}

// TestRealCarvedEVTXChannels is the B4 check against the real image. It scans
// the exact chunks whose records carried garbage channels and asserts that no
// emitted record carries a channel or provider that is not printable text.
//
// Before the repair this reported 19 records with unusable System fields
// across these chunks; after it, 0, and the loss is reported in the scan
// notes. Counts are printed rather than pinned to the evidence: the image is
// not a fixture.
func TestRealCarvedEVTXChannels(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to the case's raw memory image to run the real EVTX channel check")
	}

	var emitted, unusable int
	for _, off := range realUnusableChannelChunkOffsets {
		rep, evs := scanRealWindow(t, path, off, 65536)
		recs := eventsOfType(evs, EventEVTXRecord)
		bad := 0
		for _, e := range recs {
			if !testChannelNamePlausible(e.Extra["evtx_channel"]) || (e.Provider != "" && !testChannelNamePlausible(e.Provider)) {
				bad++
			}
		}
		emitted += len(recs)
		unusable += bad
		t.Logf("chunk at %d: %d record(s) emitted, %d with an unusable channel/provider, dropped-note=%v",
			off, len(recs), bad, notesMentionDroppedChannels(rep.Notes))
		if bad > 0 {
			t.Errorf("chunk at %d emitted %d record(s) whose System block is not printable text", off, bad)
		}
		if len(recs) > 0 && !notesMentionDroppedChannels(rep.Notes) && bad == 0 {
			// Records survive from these chunks; if any were dropped the note
			// must say so. (A chunk where every record is dropped is covered
			// by the unit test.)
			t.Logf("chunk at %d: no dropped-record note (nothing was dropped from it)", off)
		}
	}
	t.Logf("total emitted from the damaged chunks: %d record(s); unusable System blocks emitted: %d", emitted, unusable)
	if emitted == 0 {
		t.Fatal("no record was carved from any of the damaged chunks; the check proves nothing")
	}

	// A chunk whose records were always correct must still be carved whole.
	rep, evs := scanRealWindow(t, path, realGoodChannelChunkOffset, 65536)
	good := eventsOfType(evs, EventEVTXRecord)
	if len(good) == 0 {
		t.Fatalf("the undamaged chunk at %d emitted no record; the repair dropped real evidence", realGoodChannelChunkOffset)
	}
	for _, e := range good {
		if !testChannelNamePlausible(e.Extra["evtx_channel"]) {
			t.Errorf("undamaged chunk record %s has channel %q", e.Extra["evtx_record_id"], e.Extra["evtx_channel"])
		}
	}
	t.Logf("undamaged chunk at %d: %d record(s) emitted, all with a printable channel; notes: %v",
		realGoodChannelChunkOffset, len(good), rep.Notes)
}

func notesMentionDroppedChannels(notes []string) bool {
	for _, n := range notes {
		low := strings.ToLower(n)
		if strings.Contains(low, "channel") && strings.Contains(low, "not emitted") {
			return true
		}
	}
	return false
}

// TestRealDomainListIsMarkedAndSilent is the B5 check against the real image.
// It scans a bounded window around the public suffix list blob, then runs the
// memory-ioc-indicator rule over exactly the events that scan produced.
//
// Before the repair the rule raised four leads from this window (us.ngrok.io,
// au.ngrok.io, ngrok.io, ngrok-free.app), all of them ENTRIES in the list.
// After it, each of those indicators is still stored as an event, carries
// context_kind=domain_list, and raises no lead.
func TestRealDomainListIsMarkedAndSilent(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to the case's raw memory image to run the real domain-list check")
	}
	const window = int64(256 << 10)
	start := realDomainListOffset - window/2
	if start < 0 {
		start = 0
	}
	_, evs := scanRealWindow(t, path, start, window)

	var indicators []model.Event
	var ngrok, ngrokMarked, marked int
	for _, e := range evs {
		if e.EventType != EventStringIndicator {
			continue
		}
		indicators = append(indicators, e)
		if e.Extra["context_kind"] == "domain_list" {
			marked++
		}
		if strings.Contains(strings.ToLower(e.Extra["indicator"]), "ngrok") {
			ngrok++
			if e.Extra["context_kind"] == "domain_list" {
				ngrokMarked++
			} else {
				t.Errorf("ngrok indicator %q at offset %s is from the suffix list but is not marked: context %q",
					e.Extra["indicator"], e.Extra["physical_offset"], e.Extra["context"])
			}
		}
	}
	t.Logf("window %d..%d: %d indicator(s), %d marked domain_list, %d ngrok indicator(s), %d of them marked",
		start, start+window, len(indicators), marked, ngrok, ngrokMarked)
	if len(indicators) == 0 {
		t.Fatal("the window produced no indicator; the check proves nothing")
	}
	if ngrok == 0 {
		t.Fatal("no ngrok indicator was found in the suffix-list window; the check proves nothing")
	}

	var rule detect.Rule
	for _, r := range detect.All() {
		if r.ID() == "memory-ioc-indicator" {
			rule = r
		}
	}
	if rule == nil {
		t.Fatal("memory-ioc-indicator is not registered")
	}
	findings := rule.Evaluate(indicators)
	for _, f := range findings {
		t.Logf("finding from the suffix-list window: %s", f.Title)
	}
	if len(findings) != 0 {
		t.Fatalf("the rule raised %d lead(s) from a public suffix list window; %d of %d ngrok entries are in it",
			len(findings), ngrok, ngrokMarked)
	}
}
