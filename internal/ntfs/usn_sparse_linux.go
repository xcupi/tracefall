//go:build linux

package ntfs

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

// Data budget includes filesystem-reported data (including allocated zero
// blocks), never st_blocks estimates or the record payload alone.
func usnAllocatedRanges(f *os.File, size, budget int64, cancelled func() bool) ([]UsnSparseRange, int64, error) {
	var ranges []UsnSparseRange
	var total int64
	for off := int64(0); off < size; {
		if cancelled != nil && cancelled() {
			return nil, 0, ErrCancelled
		}
		data, err := unix.Seek(int(f.Fd()), off, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", errUsnSparseUnsupported, err)
		}
		if data < off || data >= size {
			return nil, 0, fmt.Errorf("%w: invalid SEEK_DATA offset", ErrCorrupt)
		}
		hole, err := unix.Seek(int(f.Fd()), data, unix.SEEK_HOLE)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", errUsnSparseUnsupported, err)
		}
		if hole <= data || hole > size {
			return nil, 0, fmt.Errorf("%w: invalid SEEK_HOLE offset", ErrCorrupt)
		}
		if hole-data > budget-total {
			return nil, 0, fmt.Errorf("%w: sparse allocated data exceeds %d bytes", ErrLimitExceeded, budget)
		}
		total += hole - data
		if len(ranges) >= maxUsnSparseRanges {
			return nil, 0, fmt.Errorf("%w: more than %d sparse ranges", ErrLimitExceeded, maxUsnSparseRanges)
		}
		ranges = append(ranges, UsnSparseRange{data, hole - data})
		off = hole
	}
	return ranges, total, nil
}
