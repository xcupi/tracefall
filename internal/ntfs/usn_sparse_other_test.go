//go:build !linux

package ntfs_test

import (
	"errors"
	"os"
	"strings"
	"testing"
	"tracefall/internal/ntfs"
)

func TestSparseUSNPortableOversizeRefusal(t *testing.T) {
	f, err := os.CreateTemp(os.Getenv("TMPDIR"), "tracefall-sparse-portable-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Truncate(88_714_451_792); err != nil {
		t.Fatal(err)
	}
	err = ntfs.ScanUsnJournal(f.Name(), ntfs.UsnScanOptions{EnableSparse: true}, func(ntfs.UsnRecord) error { t.Fatal("oversized portable scan emitted"); return nil })
	if !errors.Is(err, ntfs.ErrLimitExceeded) || !strings.Contains(err.Error(), "sparse allocation unavailable") {
		t.Fatalf("portable refusal: %v", err)
	}
}
