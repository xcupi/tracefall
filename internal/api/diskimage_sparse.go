package api

import (
	"fmt"
	"strings"

	"tracefall/internal/parsers"
)

// Sparse streams extracted from a disk image.
//
// The extractor writes only a stream's allocated ranges and hashes holes as
// zeros without reading them (writeFile). The allocation map it used comes
// from the image's own file-system metadata (the NTFS runlist), which is the
// authority on which logical bytes are holes; the evidence directory's storage
// filesystem is not (a CIFS mount reports every byte of a sparse file as data).
// The map is kept in memory, for this import only, keyed by catalog path, and
// handed to the parser through ParseContext.Allocation. Evidence content can
// neither write nor alter it, and it is never stored beside the evidence.

// checkAllocatedRanges admits only a map the hole-skipping copy and hash can
// follow exactly: non-empty ranges, sorted, disjoint, within the stream.
// Anything else would make the recorded hash differ from the written file.
func checkAllocatedRanges(ranges [][2]int64, size int64) error {
	var prevEnd int64
	for i, r := range ranges {
		if r[0] < prevEnd || r[1] <= r[0] || r[1] > size {
			return fmt.Errorf("allocated range %d [%d,%d) is empty, unsorted, overlapping or past the %d-byte stream", i, r[0], r[1], size)
		}
		prevEnd = r[1]
	}
	return nil
}

// recordAllocation keeps a sparse stream's allocation map after it was
// written. A fully allocated stream records nothing, so its parse behaves
// exactly as before.
func (x *diskExtractor) recordAllocation(relPath string, loc diskLocator, size int64, ranges [][2]int64) {
	var allocated int64
	for _, r := range ranges {
		allocated += r[1] - r[0]
	}
	if allocated >= size {
		return
	}
	if x.allocations == nil {
		x.allocations = map[string]*parsers.Allocation{}
	}
	vol, _, _ := strings.Cut(relPath, "/")
	x.allocations[relPath] = &parsers.Allocation{
		LogicalSize: size,
		Ranges:      append([][2]int64(nil), ranges...),
		Source: fmt.Sprintf("the %s allocation map (NTFS runlist / extent list) of record %d, stream %q, read from the disk image at extraction",
			vol, loc.record, loc.stream),
	}
}

// withAllocation returns pc carrying relPath's recorded allocation map, if
// this extractor wrote relPath as a sparse stream. A nil extractor or an
// unknown path leaves pc unchanged.
func (x *diskExtractor) withAllocation(pc parsers.ParseContext, relPath string) parsers.ParseContext {
	if x == nil {
		return pc
	}
	if a := x.allocations[relPath]; a != nil {
		pc.Allocation = a
	}
	return pc
}
