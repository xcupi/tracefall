package memscan

import (
	"bytes"
	"context"
	"testing"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

// TestScanAdapterMatchesTheContract exercises the contract-shaped Scan entry
// point against the SHARED types (internal/memory), so the production adapter
// is not an untested code path: it is the same window loop behind a two-field
// conversion.
func TestScanAdapterMatchesTheContract(t *testing.T) {
	const size = 1 << 16
	img := imageBuffer(size, 0)
	putAt(t, img, 0x100, ascii("adapter.example.com"))

	var out []model.Event
	rep, err := New(Options{}).Scan(context.Background(), bytes.NewReader(img), size,
		[]memory.Extent{{Off: 0, Len: size}},
		func(e model.Event) error { out = append(out, e); return nil })
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if rep.Scanner != Name {
		t.Errorf("Scanner = %q, want %q", rep.Scanner, Name)
	}
	if rep.Scanned != size || rep.Skipped != 0 {
		t.Errorf("scanned/skipped = %d/%d, want %d/0", rep.Scanned, rep.Skipped, size)
	}
	if len(out) == 0 || rep.Counts[EventStringIndicator] != 1 {
		t.Fatalf("adapter emitted %d events with counts %v, want one indicator", len(out), rep.Counts)
	}
	if len(rep.Notes) == 0 {
		t.Error("adapter dropped the report notes")
	}
	if rep.Capped == nil {
		t.Error("adapter returned a nil Capped map; callers index it without checking")
	}
	if !out[0].Timestamp.IsZero() {
		t.Errorf("event timestamp = %v, want undated", out[0].Timestamp)
	}
}

// TestAdapterRejectsNilEmit proves a nil sink is an error rather than a panic
// or a silent no-op scan.
func TestAdapterRejectsNilEmit(t *testing.T) {
	img := imageBuffer(1024, 0)
	if _, err := New(Options{}).Scan(context.Background(), bytes.NewReader(img), int64(len(img)),
		[]memory.Extent{{Off: 0, Len: int64(len(img))}}, nil); err == nil {
		t.Fatal("nil emit was accepted")
	}
}
