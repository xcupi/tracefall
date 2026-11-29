//go:build linux

package ntfs_test

import (
	"errors"
	"os"
	"testing"
	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
)

func sparseJournal(t *testing.T) (string, []ntfs.UsnRecord) {
	t.Helper()
	f, err := os.CreateTemp(os.Getenv("TMPDIR"), "tracefall-sparse-usn-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	defer f.Close()
	if err = f.Truncate(88_714_451_792); err != nil {
		t.Fatal(err)
	}
	want := []ntfs.UsnRecord{{Offset: 80 << 30, Usn: 123, MajorVersion: 2}, {Offset: (82 << 30) + 4080, Usn: 456, MajorVersion: 3}}
	for _, r := range want {
		b := mftgen.BuildUsnRecord(mftgen.UsnEntry{Version: r.MajorVersion, Usn: r.Usn, Timestamp: usnBase, FileName: "high.txt"})
		if _, err = f.WriteAt(b, r.Offset); err != nil {
			t.Fatal(err)
		}
	}
	return f.Name(), want
}

func TestSparseUSNHighOffset(t *testing.T) {
	path, want := sparseJournal(t)
	if err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{}, func(ntfs.UsnRecord) error { return nil }); !errors.Is(err, ntfs.ErrLimitExceeded) {
		t.Fatalf("ordinary bound: %v", err)
	}
	var got []ntfs.UsnRecord
	var coverage ntfs.UsnSparseCoverage
	opts := ntfs.UsnScanOptions{Strict: true, EnableSparse: true, SparseCoverage: func(c ntfs.UsnSparseCoverage) { coverage = c }}
	err := ntfs.ScanUsnJournal(path, opts, func(r ntfs.UsnRecord) error { got = append(got, r); return nil })
	if err != nil {
		t.Fatalf("88,714,451,792 logical-byte sparse journal: %v", err)
	}
	if !coverage.Complete || coverage.LogicalBytes != 88_714_451_792 || coverage.AllocatedBytes <= 0 || coverage.AllocatedBytes > 1<<20 || coverage.PlannedScanBytes > 1<<20 || coverage.SkippedHoleBytes != coverage.LogicalBytes-coverage.PlannedScanBytes {
		t.Fatalf("unbounded/untruthful coverage: %+v", coverage)
	}
	t.Logf("verified SEEK_DATA/SEEK_HOLE coverage: %+v", coverage)
	if len(got) != len(want) {
		t.Fatalf("got %d records", len(got))
	}
	for i, r := range got {
		if r.Offset != want[i].Offset || r.Usn != want[i].Usn || r.MajorVersion != want[i].MajorVersion {
			t.Fatalf("record %d: %+v", i, r)
		}
	}
}
