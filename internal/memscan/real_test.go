package memscan

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// TestRealMemoryRange scans a real, read-only memory image over a bounded
// range. It is skipped unless TRACEFALL_REAL_MEMORY_RAW names the image, so no
// ordinary `go test` run touches evidence.
//
// What it asserts: every emitted offset lies inside a scanned extent, and the
// accounting is complete. What it deliberately does NOT assert: any count of
// indicators, commands, EVTX chunks or PE headers. A memory image is not a
// fixture; pinning counts there would assert that the evidence never changes.
func TestRealMemoryRange(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to a raw memory image to run the real-range scan")
	}
	limit := int64(2 << 30)
	if v := os.Getenv("TRACEFALL_REAL_MEMORY_RANGE"); v != "" {
		parsed, err := parseRange(v)
		if err != nil {
			t.Fatalf("TRACEFALL_REAL_MEMORY_RANGE=%q: %v", v, err)
		}
		limit = parsed
	}

	f, err := os.Open(path) // read-only, always
	if err != nil {
		t.Fatalf("opening %s read-only: %v", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	size := info.Size()
	if limit <= 0 || limit > size {
		limit = size
	}

	// Build the extent map from the evidence: a 1 MiB block belongs to an
	// extent when it holds at least one non-zero byte. This reads the range
	// once; the scanner then reads only what the map says is data.
	mapStart := time.Now()
	extents := dataExtents(t, f, limit)
	mapSeconds := time.Since(mapStart).Seconds()
	var dataBytes int64
	for _, e := range extents {
		dataBytes += e.Len
	}
	if len(extents) == 0 {
		t.Skipf("no non-zero data in the first %d bytes of %s", limit, path)
	}

	// A snapshot time is only used when the caller knows one; there is no
	// reliable way to read the system time out of the image here, and the
	// scanner must not invent one.
	var snapshot time.Time
	if v := os.Getenv("TRACEFALL_REAL_MEMORY_SNAPSHOT"); v != "" {
		snapshot, err = time.Parse(time.RFC3339, v)
		if err != nil {
			t.Fatalf("TRACEFALL_REAL_MEMORY_SNAPSHOT=%q: %v", v, err)
		}
	}

	type stat struct{ events, bytes, capped int64 }
	perType := map[string]*stat{}
	var events int64
	var tsZero, tsSnapshot, tsOther int64
	offsetsOutside := 0
	start := time.Now()
	rep, err := New(Options{Snapshot: snapshot}).ScanImage(context.Background(), f, size, extents, func(e model.Event) error {
		events++
		s := perType[e.EventType]
		if s == nil {
			s = &stat{}
			perType[e.EventType] = s
		}
		s.events++
		switch {
		case e.Timestamp.IsZero():
			tsZero++
		case snapshot.IsZero():
			tsOther++
		case e.Timestamp.Equal(snapshot):
			tsSnapshot++
		default:
			tsOther++
		}
		off, err := strconv.ParseInt(e.Extra["physical_offset"], 10, 64)
		if err != nil {
			// The coverage summary describes the scan, not a location in the
			// image, so it deliberately carries no physical offset.
			if e.EventType == EventImageCoverage {
				return nil
			}
			t.Errorf("%s event has no parseable physical_offset: %q", e.EventType, e.Extra["physical_offset"])
			return nil
		}
		if !inExtents(extents, off) {
			offsetsOutside++
			if offsetsOutside < 5 {
				t.Errorf("%s event at %d lies outside every scanned extent", e.EventType, off)
			}
		}
		return nil
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("scanning %s: %v", path, err)
	}
	if offsetsOutside != 0 {
		t.Fatalf("%d events reported offsets outside the scanned extents", offsetsOutside)
	}
	if rep.Scanned+rep.Skipped != size {
		t.Fatalf("scanned+skipped = %d, want the image size %d", rep.Scanned+rep.Skipped, size)
	}
	if rep.Scanned != dataBytes {
		t.Fatalf("scanned = %d, want the %d bytes the extent map declared as data", rep.Scanned, dataBytes)
	}

	types := make([]string, 0, len(perType))
	for k := range perType {
		types = append(types, k)
	}
	sort.Strings(types)
	for _, k := range types {
		t.Logf("%-26s %8d events", k, perType[k].events)
	}
	for _, k := range []string{EventStringIndicator, EventCommandFragment, EventEVTXRecord, EventPEHeader} {
		if perType[k] == nil {
			continue
		}
		capped := "no"
		if rep.Capped[k] {
			capped = "YES"
		}
		t.Logf("REAL-MEMORY %s=%d capped=%s", k, perType[k].events, capped)
	}
	t.Logf("REAL-MEMORY image=%d range=%d extents=%d data_bytes=%d scanned=%d skipped=%d read_errors=%d events=%d",
		size, limit, len(extents), dataBytes, rep.Scanned, rep.Skipped, rep.ReadErrors, events)
	// Only the extent rate is a read rate. Image size over elapsed time would
	// flatter the scanner enormously: most of the image was never read, and
	// saying otherwise would be a fabricated number.
	t.Logf("REAL-MEMORY scan=%.1fs map=%.1fs extent_read=%.1fMiB/s",
		elapsed.Seconds(), mapSeconds, float64(rep.Scanned)/(1<<20)/elapsed.Seconds())
	t.Logf("REAL-MEMORY timestamps undated=%d snapshot=%d other=%d", tsZero, tsSnapshot, tsOther)
	for _, n := range rep.Notes {
		t.Logf("REAL-MEMORY note: %s", n)
	}
	if events == 0 {
		t.Fatal("the scan produced no events at all; the extent map or the detectors are broken")
	}
}

// dataExtents reads the range once and returns merged 1 MiB extents covering
// the non-zero blocks.
func dataExtents(t *testing.T, f *os.File, limit int64) []Span {
	t.Helper()
	const block = 1 << 20
	buf := make([]byte, block)
	var spans []Span
	for off := int64(0); off < limit; off += block {
		n := int64(block)
		if off+n > limit {
			n = limit - off
		}
		read, err := f.ReadAt(buf[:n], off)
		if read == 0 {
			if err != nil {
				t.Logf("extent map stopped at %d: %v", off, err)
				break
			}
			continue
		}
		if !allZero(buf[:read]) {
			if len(spans) > 0 && spans[len(spans)-1].Off+spans[len(spans)-1].Len == off {
				spans[len(spans)-1].Len += int64(read)
			} else {
				spans = append(spans, Span{Off: off, Len: int64(read)})
			}
		}
	}
	return spans
}

func inExtents(spans []Span, off int64) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].Off+spans[i].Len > off })
	return i < len(spans) && off >= spans[i].Off
}

// parseRange accepts "N" (bytes), or "NMiB"/"NGiB", optionally prefixed by
// "start-end" (only the end is used here; the range always starts at 0 so the
// same evidence pages are scanned on every run).
func parseRange(v string) (int64, error) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[i+1:]
	}
	mult := int64(1)
	lower := strings.ToLower(v)
	switch {
	case strings.HasSuffix(lower, "gib"):
		mult, v = 1<<30, v[:len(v)-3]
	case strings.HasSuffix(lower, "mib"):
		mult, v = 1<<20, v[:len(v)-3]
	case strings.HasSuffix(lower, "gb"):
		mult, v = 1_000_000_000, v[:len(v)-2]
	case strings.HasSuffix(lower, "mb"):
		mult, v = 1_000_000, v[:len(v)-2]
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return 0, err
	}
	return int64(n * float64(mult)), nil
}
