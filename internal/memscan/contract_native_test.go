package memscan

import (
	"bytes"
	"context"
	"testing"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

// The default build must implement the SHARED contract in internal/memory,
// not a local mirror of it. Both assertions below are compile-time: a scanner
// whose Scan takes memscan.Extent / memscan.NativeEmit / returns memscan.Report
// does not satisfy memory.NativeScanner, and the []memory.Extent argument
// cannot be passed to a method that expects a different slice type.
//
// This is the whole point of the package: the API layer registers the scanner
// through Service.SetNativeScanner(memory.NativeScanner). A mirror type that
// merely LOOKS the same would compile the package but fail at that boundary,
// which is exactly the failure this test makes impossible to miss.
var _ memory.NativeScanner = New(Options{})

func TestScanTakesTheSharedMemoryContractTypes(t *testing.T) {
	const size = 1 << 16
	img := imageBuffer(size, 0)
	putAt(t, img, 0x100, ascii("contract.example.com"))

	var out []model.Event
	var emit memory.NativeEmit = func(e model.Event) error {
		out = append(out, e)
		return nil
	}
	rep, err := New(Options{}).Scan(context.Background(), bytes.NewReader(img), int64(size),
		[]memory.Extent{{Off: 0, Len: size}}, emit)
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
		t.Fatalf("scan emitted %d events with counts %v, want one indicator", len(out), rep.Counts)
	}
	if rep.Capped == nil {
		t.Error("the report returned a nil Capped map; callers index it without checking")
	}
}
