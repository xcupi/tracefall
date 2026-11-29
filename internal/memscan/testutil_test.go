package memscan

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// ---------------------------------------------------------------------------
// Synthetic fixture builders.
//
// Every fixture in this package is invented in code rather than stored as a
// binary blob: the bytes are reviewable, the expected indicators are derived
// from the same constants that write them, and no real evidence or real
// attacker infrastructure is committed to the repository.
// ---------------------------------------------------------------------------

// imageBuffer returns a synthetic image of size bytes filled with fill.
func imageBuffer(size int, fill byte) []byte {
	img := make([]byte, size)
	if fill != 0 {
		for i := range img {
			img[i] = fill
		}
	}
	return img
}

// putAt copies parts into img at off. It fails the test rather than corrupting
// a neighbouring fixture when an offset is wrong.
func putAt(t testing.TB, img []byte, off int, parts ...[]byte) {
	t.Helper()
	pos := off
	for _, p := range parts {
		if pos < 0 || pos+len(p) > len(img) {
			t.Fatalf("fixture write of %d bytes at %d overflows a %d-byte image", len(p), pos, len(img))
		}
		copy(img[pos:], p)
		pos += len(p)
	}
}

func ascii(s string) []byte { return []byte(s) }

// utf16le encodes s as little-endian UTF-16 with no terminator, the layout a
// Windows wide string has in memory.
func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r > 0xffff {
			r = 0xfffd // fixtures stay in the BMP; refuse to silently mangle
		}
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// scanFixture runs one scan over an in-memory image and returns the report and
// the emitted events.
func scanFixture(t *testing.T, img []byte, spans []Span, opts Options) (Report, []model.Event) {
	t.Helper()
	var evs []model.Event
	rep, err := New(opts).ScanImage(context.Background(), bytes.NewReader(img), int64(len(img)), spans, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}
	return rep, evs
}

func eventsOfType(evs []model.Event, eventType string) []model.Event {
	var out []model.Event
	for _, e := range evs {
		if e.EventType == eventType {
			out = append(out, e)
		}
	}
	return out
}

// findByExtra returns the single event whose Extra[key] == want.
func findByExtra(t *testing.T, evs []model.Event, key, want string) model.Event {
	t.Helper()
	for _, e := range evs {
		if e.Extra[key] == want {
			return e
		}
	}
	seen := make([]string, 0, len(evs))
	for _, e := range evs {
		seen = append(seen, fmt.Sprintf("%s/%s=%q", e.EventType, key, e.Extra[key]))
	}
	t.Fatalf("no event with Extra[%q]=%q; emitted: %s", key, want, strings.Join(seen, "; "))
	return model.Event{}
}

func findIndicator(t *testing.T, evs []model.Event, kind, indicator string) model.Event {
	t.Helper()
	for _, e := range evs {
		if e.EventType == EventStringIndicator && e.Extra["kind"] == kind && e.Extra["indicator"] == indicator {
			return e
		}
	}
	var got []string
	for _, e := range evs {
		if e.EventType == EventStringIndicator {
			got = append(got, e.Extra["kind"]+":"+e.Extra["indicator"])
		}
	}
	t.Fatalf("indicator %s %q not emitted; got %v", kind, indicator, got)
	return model.Event{}
}

func hasIndicator(evs []model.Event, kind, indicator string) bool {
	for _, e := range evs {
		if e.EventType == EventStringIndicator && e.Extra["kind"] == kind && e.Extra["indicator"] == indicator {
			return true
		}
	}
	return false
}

// baseOptions is the fixture default: no snapshot time, i.e. undated events.
func baseOptions() Options { return Options{} }

// snapshotTime is a fixed, obviously-synthetic acquisition time.
var snapshotTime = time.Date(2026, 11, 3, 4, 5, 6, 0, time.UTC)

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// offOf returns the offset of a fixture string, so a test never hand-computes
// an offset that the fixture builder could disagree with.
func offOf(t *testing.T, img []byte, s string) int64 {
	t.Helper()
	i := bytes.Index(img, []byte(s))
	if i < 0 {
		t.Fatalf("fixture does not contain %q", s)
	}
	return int64(i)
}

func atoi(t *testing.T, s string) int64 {
	t.Helper()
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatalf("Extra value %q is not a decimal offset: %v", s, err)
	}
	return v
}

// sliceReaderAt is the plain io.ReaderAt over a fixture buffer.
type sliceReaderAt struct{ img []byte }

func newSliceReaderAt(img []byte) *sliceReaderAt { return &sliceReaderAt{img: img} }

func (r *sliceReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(r.img)) {
		return 0, io.EOF
	}
	return copy(p, r.img[off:]), nil
}

// guardedReaderAt fails the test if the scanner reads a single byte outside
// the extents it was given. That is the property the whole design rests on:
// a memory image is 4.4 TB and only a fraction of it may be touched.
type guardedReaderAt struct {
	t     *testing.T
	img   []byte
	spans []Span
	reads int
}

func (r *guardedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	end := off + int64(len(p))
	var inside bool
	for _, s := range r.spans {
		if off >= s.Off && end <= s.Off+s.Len {
			inside = true
			break
		}
	}
	if !inside {
		r.t.Errorf("scanner read [%d,%d), which is outside every extent %v", off, end, r.spans)
		return 0, io.EOF
	}
	if end > int64(len(r.img)) {
		return 0, io.EOF
	}
	return copy(p, r.img[off:end]), nil
}

// failingReaderAt simulates a region that cannot be read (a paged-out page, a
// CIFS hiccup) so the scanner's error accounting can be tested.
type failingReaderAt struct {
	img      []byte
	failFrom int64
	failTo   int64
}

func (r *failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	end := off + int64(len(p))
	if off < r.failTo && end > r.failFrom {
		return 0, io.ErrUnexpectedEOF
	}
	if off < 0 || end > int64(len(r.img)) {
		return 0, io.EOF
	}
	return copy(p, r.img[off:end]), nil
}
