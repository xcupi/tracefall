//go:build linux

package ntfs_test

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
)

func TestSparseUSNSafety(t *testing.T) {
	path, want := sparseJournal(t)
	t.Run("allocated-budget", func(t *testing.T) {
		err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{EnableSparse: true, Limits: ntfs.Limits{MaxFileBytes: 1}}, func(ntfs.UsnRecord) error { t.Fatal("emission over allocated budget"); return nil })
		if !errors.Is(err, ntfs.ErrLimitExceeded) {
			t.Fatalf("budget: %v", err)
		}
	})
	t.Run("global-record-cap", func(t *testing.T) {
		count := 0
		var c ntfs.UsnSparseCoverage
		err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{Strict: true, EnableSparse: true, Limits: ntfs.Limits{MaxRecords: 1}, SparseCoverage: func(s ntfs.UsnSparseCoverage) { c = s }}, func(ntfs.UsnRecord) error { count++; return nil })
		if !errors.Is(err, ntfs.ErrLimitExceeded) || count != 1 || c.Complete {
			t.Fatalf("cap count=%d coverage=%+v err=%v", count, c, err)
		}
	})
	t.Run("cancel-between-extents", func(t *testing.T) {
		count := 0
		var c ntfs.UsnSparseCoverage
		err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{Strict: true, EnableSparse: true, Cancelled: func() bool { return count > 0 }, SparseCoverage: func(s ntfs.UsnSparseCoverage) { c = s }}, func(ntfs.UsnRecord) error { count++; return nil })
		if !errors.Is(err, ntfs.ErrCancelled) || count != 1 || c.Complete {
			t.Fatalf("cancel count=%d coverage=%+v err=%v", count, c, err)
		}
	})
	t.Run("exact-cap", func(t *testing.T) {
		count := 0
		err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{Strict: true, EnableSparse: true, Limits: ntfs.Limits{MaxRecords: 2}}, func(ntfs.UsnRecord) error { count++; return nil })
		if err != nil || count != 2 {
			t.Fatalf("exact cap count=%d err=%v", count, err)
		}
	})
	t.Run("callback-error", func(t *testing.T) {
		count := 0
		err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{EnableSparse: true}, func(ntfs.UsnRecord) error { count++; return ntfs.ErrNotUSN })
		if !errors.Is(err, ntfs.ErrNotUSN) || count != 1 {
			t.Fatalf("callback error swallowed: count=%d err=%v", count, err)
		}
	})
	t.Run("malformed-high-offset", func(t *testing.T) {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		b := mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 456, Version: 3, Timestamp: usnBase, FileName: "bad"})
		binary.LittleEndian.PutUint16(b[74:], 0xfff0)
		if _, err = f.WriteAt(b, want[1].Offset); err != nil {
			t.Fatal(err)
		}
		count := 0
		var c ntfs.UsnSparseCoverage
		err = ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{Strict: true, EnableSparse: true, SparseCoverage: func(s ntfs.UsnSparseCoverage) { c = s }}, func(ntfs.UsnRecord) error { count++; return nil })
		if !errors.Is(err, ntfs.ErrCorrupt) || count != 1 || c.Complete {
			t.Fatalf("malformed count=%d coverage=%+v err=%v", count, c, err)
		}
	})
}

func TestSparseUSNDenseBudget(t *testing.T) {
	// A small dense file plus a correspondingly small bound exercises the same
	// admission condition without writing 8 GiB of non-evidence test data.
	path := writeJ(t, make([]byte, 16384))
	err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{EnableSparse: true, Limits: ntfs.Limits{MaxFileBytes: 4096}}, func(ntfs.UsnRecord) error { return nil })
	if !errors.Is(err, ntfs.ErrLimitExceeded) {
		t.Fatalf("dense admission bypass: %v", err)
	}
}
