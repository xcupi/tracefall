package memory

import (
	"context"
	"io"

	"tracefall/internal/model"
)

// Native scanning of a memory image.
//
// This file is the SHARED CONTRACT between the Tracefall layers that read a
// memory image without Volatility: the API layer (discovery, import, the
// report) and the scanner implementation (internal/memscan, which registers
// itself through Service.SetNativeScanner). Nothing here decides what to
// look for -- that is the scanner's business. What is fixed here is the
// shape of the exchange:
//
//	the image and its data extents are handed to the scanner as a ReaderAt,
//	the scanner emits model.Events through NativeEmit,
//	the scanner returns a NativeReport saying what it actually read.
//
// # Why the extents are handed in
//
// A memory image from a server is mostly zeros (the case this was written
// for is 4.4 TB with ~9.42 GiB of data). Scanning the zeros would cost a
// day of I/O and could only produce garbage, so the coverage pass in
// coverage.go maps the data blocks once, and every scanner is given the map
// instead of the whole file. The map is a hint about where to LOOK, not a
// statement about what is there: a scanner that finds nothing in an extent
// reports that through Skipped and Notes.
//
// # Why every event states its own basis
//
// A memory image is a photograph of a machine at one instant. Whatever a
// scanner finds was "present in memory when the image was acquired" -- that
// is the only claim an event may make (see model.ArtifactMemoryAnalysis's
// doc comment). Events are therefore stamped with Extra["timestamp_basis"]
// = "memory_snapshot" and dated to the moment of the snapshot when the image
// or the collection records one; when neither does, no time is invented and
// the event is left undated, exactly as Tracefall's other undated artifacts
// are (see internal/partialtime). A finding must never acquire a fabricated
// timestamp on its way into the timeline.
//
// # Event types
//
// The scanner may emit only these event types. They are strings here, not
// model constants, because internal/model is shared by every developer in
// this repository; the values are the contract.
const (
	// EventMemoryImageCoverage records what the image's coverage pass
	// measured. The API layer emits it even when no scanner is registered.
	EventMemoryImageCoverage = "memory_image_coverage"
	// EventMemoryStringIndicator is a string that stood out in memory.
	EventMemoryStringIndicator = "memory_string_indicator"
	// EventMemoryCommandFragment is a fragment of a command line found in
	// memory.
	EventMemoryCommandFragment = "memory_command_fragment"
	// EventMemoryEvtxRecord is an event record recovered from memory.
	EventMemoryEvtxRecord = "memory_evtx_record"
	// EventMemoryPEHeader is a PE image header found in memory.
	EventMemoryPEHeader = "memory_pe_header"
)

// Extent is a byte range of an image that holds data rather than zeros.
// Off is the first byte, Len the length; the range is [Off, Off+Len).
type Extent struct{ Off, Len int64 }

// End is the exclusive end offset of the extent.
func (e Extent) End() int64 { return e.Off + e.Len }

// NativeEmit receives one event from a scanner. Returning an error stops the
// scan: the scanner must propagate it to its caller rather than continue
// emitting into a sink that is failing.
type NativeEmit func(model.Event) error

// NativeReport is what a scan actually did. It is recorded in the memory
// report so a reader can tell a scan that found little from a scan that did
// not run: Scanned and Skipped are byte counts of real reads and real
// skips, Counts is per event type, and Capped says which event types hit
// their limit (a capped scan found more than it reported, and the report
// must not read as "that was all there was").
type NativeReport struct {
	// Scanner is the scanner's own name and version, e.g. "memscan@1".
	Scanner string `json:"scanner"`
	// Scanned is the number of bytes the scanner actually read.
	Scanned int64 `json:"scanned"`
	// Skipped is the number of bytes it did not read, because they were
	// zero or outside the extents handed to it.
	Skipped int64 `json:"skipped"`
	// ReadErrors counts reads that failed and were worked around. A read
	// error that ends the scan is returned as an error instead.
	ReadErrors int `json:"read_errors,omitempty"`
	// Counts is the number of events emitted per event_type.
	Counts map[string]int `json:"counts,omitempty"`
	// Capped marks an event type whose count limit was reached.
	Capped map[string]bool `json:"capped,omitempty"`
	// Notes carry what the scanner wants the analyst told: what it looked
	// for, what it could not read, what it deliberately skipped.
	Notes []string `json:"notes,omitempty"`
}

// NativeScanner is one native scanner over a memory image.
//
// Implementations must be safe to call on an image they cannot parse at all:
// returning an empty report and a nil error says "I looked and found
// nothing", which is a legitimate result, and is different from an error,
// which says "the scan did not complete". Both are recorded.
type NativeScanner interface {
	// Name identifies the scanner and its version, e.g. "memscan@1".
	Name() string
	// Scan reads img (size bytes) looking only inside extents, emitting
	// events through emit. It must respect ctx cancellation at least
	// between extents, and must never read outside [0, size).
	Scan(ctx context.Context, img io.ReaderAt, size int64, extents []Extent, emit NativeEmit) (NativeReport, error)
}

// ExtentsFromFile maps which parts of a file hold data, at the given
// granularity (1 MiB, DefaultGranularity, when granularity is not positive).
//
// It is the helper a caller uses when it has a path rather than an open
// image: the API layer's import path uses it to rebuild the extent map for a
// collection whose discovery scan has not finished. The hash it computes in
// the same pass is discarded here -- callers that need it call ScanFile.
func ExtentsFromFile(path string, granularity int64) ([]Extent, error) {
	cov, err := ScanFile(context.Background(), path, granularity, nil)
	if err != nil {
		return nil, err
	}
	return cov.Extents, nil
}
