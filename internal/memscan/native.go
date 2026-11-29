package memscan

// The adapter to the shared scanner contract in internal/memory.
//
// This is the only Scan entry point the package has: the API layer registers
// the scanner through Service.SetNativeScanner(memory.NativeScanner) and calls
// it with memory.Extent ranges, a memory.NativeEmit sink and expects a
// memory.NativeReport back. The conversion is a two-field copy of each extent
// and a field-for-field copy of the report, because the package's own Span /
// Report types are what the window loop works in.
//
// The assertion below is the compile-time proof that the scanner really
// implements the interface the API registers it as -- not something that
// merely has the same shape. internal/memscan used to carry a local mirror of
// the contract while internal/memory/native.go was being written; that mirror
// is gone, so a default `go build ./...` fails here if the two ever drift
// apart again.

import (
	"context"
	"io"

	"tracefall/internal/memory"
)

var _ memory.NativeScanner = (*Scanner)(nil)

// Scan implements memory.NativeScanner.
func (s *Scanner) Scan(ctx context.Context, img io.ReaderAt, size int64, extents []memory.Extent, emit memory.NativeEmit) (memory.NativeReport, error) {
	spans := make([]Span, len(extents))
	for i, e := range extents {
		spans[i] = Span{Off: e.Off, Len: e.Len}
	}
	var sink EmitFn
	if emit != nil {
		sink = EmitFn(emit)
	}
	rep, err := s.ScanImage(ctx, img, size, spans, sink)
	return memory.NativeReport{
		Scanner:    rep.Scanner,
		Scanned:    rep.Scanned,
		Skipped:    rep.Skipped,
		ReadErrors: rep.ReadErrors,
		Counts:     rep.Counts,
		Capped:     rep.Capped,
		Notes:      rep.Notes,
	}, err
}
