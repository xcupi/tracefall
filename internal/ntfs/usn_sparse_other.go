//go:build !linux

package ntfs

import "os"

func usnAllocatedRanges(_ *os.File, _, _ int64, _ func() bool) ([]UsnSparseRange, int64, error) {
	return nil, 0, errUsnSparseUnsupported
}
