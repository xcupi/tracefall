package ntfs

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// UsnSparseRange is a half-open logical byte interval. Scan ranges include
// bounded zero context after data so records crossing allocation boundaries
// use the same strict decoder as ordinary scans.
type UsnSparseRange struct{ Offset, Length int64 }

// UsnSparseCoverage describes the scan plan, not bytes successfully decoded.
// Complete is true only after every planned range was scanned successfully.
// Holes skipped here are filesystem-reported holes, not recovered history.
type UsnSparseCoverage struct {
	LogicalBytes, AllocatedBytes, PlannedScanBytes, SkippedHoleBytes int64
	Ranges                                                           []UsnSparseRange
	Complete                                                         bool
	// Explicit is true when the ranges came from UsnScanOptions.Allocation
	// (filesystem metadata recorded at extraction), not SEEK_DATA/SEEK_HOLE.
	Explicit bool
}

// UsnAllocation is an explicit allocation map of a journal stream: the
// half-open logical ranges that hold stored clusters, sorted and disjoint.
// LogicalSize must equal the size of the file being scanned.
type UsnAllocation struct {
	LogicalSize int64
	Ranges      []UsnSparseRange
}

// usnAllocationProbe asks the filesystem for allocated ranges; a variable so a
// test can simulate a filesystem (CIFS) that reports every byte as data.
var usnAllocationProbe = usnAllocatedRanges

func scanSparseUsn(f *os.File, size int64, opts UsnScanOptions, fn func(UsnRecord) error) (err error) {
	lim := opts.Limits.withDefaults()
	var (
		ranges    []UsnSparseRange
		allocated int64
	)
	if opts.Allocation != nil {
		// Explicit ranges are authoritative and replace the filesystem probe,
		// which some filesystems (CIFS) answer with "everything is data".
		ranges, allocated, err = validateUsnAllocation(*opts.Allocation, size, lim.MaxFileBytes)
	} else {
		ranges, allocated, err = usnAllocationProbe(f, size, lim.MaxFileBytes, opts.Cancelled)
	}
	if err != nil {
		if opts.Allocation != nil {
			return err
		}
		// A portable/unsupported filesystem fallback is safe only under the ordinary
		// logical bound. Never substitute a linear read for an oversized sparse scan.
		if errors.Is(err, errUsnSparseUnsupported) && size <= lim.MaxFileBytes {
			return scanUsnReader(io.NewSectionReader(f, 0, size), 0, opts, fn, &usnScanState{})
		}
		if errors.Is(err, errUsnSparseUnsupported) {
			return fmt.Errorf("%w: sparse allocation unavailable for %d logical bytes: %v", ErrLimitExceeded, size, err)
		}
		return err
	}
	cov := UsnSparseCoverage{LogicalBytes: size, AllocatedBytes: allocated, Explicit: opts.Allocation != nil}
	for _, r := range ranges {
		start := r.Offset &^ 7
		end := r.Offset + r.Length
		// At most one maximum-sized record of zero context per extent. This
		// preserves records whose final zero bytes lie in a filesystem hole.
		if size-end > usnMaxRecord {
			end += usnMaxRecord
		} else {
			end = size
		}
		if n := len(cov.Ranges); n > 0 && start <= cov.Ranges[n-1].Offset+cov.Ranges[n-1].Length {
			prev := &cov.Ranges[n-1]
			if end > prev.Offset+prev.Length {
				prev.Length = end - prev.Offset
			}
		} else {
			cov.Ranges = append(cov.Ranges, UsnSparseRange{start, end - start})
		}
	}
	for _, r := range cov.Ranges {
		cov.PlannedScanBytes += r.Length
	}
	cov.SkippedHoleBytes = size - cov.PlannedScanBytes
	defer func() {
		if opts.SparseCoverage != nil {
			opts.SparseCoverage(cov)
		}
	}()
	state := &usnScanState{}
	for _, r := range cov.Ranges {
		if opts.Cancelled != nil && opts.Cancelled() {
			return ErrCancelled
		}
		err = scanUsnReader(io.NewSectionReader(f, r.Offset, r.Length), r.Offset, opts, fn, state)
		if err != nil && !(errors.Is(err, ErrNotUSN) && !state.found) {
			return err
		}
	}
	if !state.found {
		return ErrNotUSN
	}
	cov.Complete = true
	return nil
}

var errUsnSparseUnsupported = errors.New("SEEK_DATA/SEEK_HOLE unavailable")

// Limit allocation metadata memory independently of a hostile file's extent
// count, for probed and explicit allocation maps alike.
const maxUsnSparseRanges = 65536

// validateUsnAllocation admits an explicit allocation map only when it
// describes the opened file exactly: same logical size, at most
// maxUsnSparseRanges non-empty ranges, sorted, disjoint, within EOF, and
// allocated bytes within budget. The ranges are copied, never aliased.
func validateUsnAllocation(a UsnAllocation, size, budget int64) ([]UsnSparseRange, int64, error) {
	if a.LogicalSize != size {
		return nil, 0, fmt.Errorf("%w: allocation map describes %d logical bytes, file has %d", ErrCorrupt, a.LogicalSize, size)
	}
	if len(a.Ranges) > maxUsnSparseRanges {
		return nil, 0, fmt.Errorf("%w: more than %d allocated ranges", ErrLimitExceeded, maxUsnSparseRanges)
	}
	out := make([]UsnSparseRange, 0, len(a.Ranges))
	var total, prevEnd int64
	for i, r := range a.Ranges {
		if r.Offset < 0 || r.Length <= 0 || r.Length > size || r.Offset > size-r.Length {
			return nil, 0, fmt.Errorf("%w: allocated range %d [%d,+%d) is empty or outside the %d-byte stream", ErrCorrupt, i, r.Offset, r.Length, size)
		}
		if r.Offset < prevEnd {
			return nil, 0, fmt.Errorf("%w: allocated range %d at %d is unsorted or overlaps the previous range ending at %d", ErrCorrupt, i, r.Offset, prevEnd)
		}
		if r.Length > budget-total {
			return nil, 0, fmt.Errorf("%w: allocated data exceeds %d bytes", ErrLimitExceeded, budget)
		}
		total += r.Length
		prevEnd = r.Offset + r.Length
		out = append(out, r)
	}
	return out, total, nil
}
