package ntfs

import (
	"encoding/binary"
	"errors"
	"os"
	"testing"
	"time"

	"tracefall/internal/ntfs/mftgen"
)

// A sparse $UsnJrnl:$J shape: 9,000,000,000 logical bytes, one allocated run
// [8,961,523,376, 9,000,000,000) taken from the NTFS runlist.
const (
	realJSize       = int64(9_000_000_000)
	realJAllocStart = int64(8_961_523_376)
)

var explicitBase = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)

type explicitRec struct {
	off     int64
	usn     uint64
	version uint16
}

// explicitJournal writes a sparse 9 GB-logical file holding records only in
// the allocated run. One record ends exactly at EOF.
func explicitJournal(t *testing.T) (string, []explicitRec) {
	t.Helper()
	f, err := os.CreateTemp(os.Getenv("TMPDIR"), "tracefall-explicit-usn-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	defer f.Close()
	if err = f.Truncate(realJSize); err != nil {
		t.Fatal(err)
	}
	last := mftgen.BuildUsnRecord(mftgen.UsnEntry{Version: 2, Usn: 3, Timestamp: explicitBase, FileName: "last.txt"})
	want := []explicitRec{
		{realJAllocStart, 1, 2},
		{realJAllocStart + 4096 - 16, 2, 3}, // crosses a cluster boundary
		{realJSize - int64(len(last)), 3, 2},
	}
	for _, r := range want {
		b := mftgen.BuildUsnRecord(mftgen.UsnEntry{Version: r.version, Usn: r.usn, Timestamp: explicitBase, FileName: "high.txt"})
		if r.usn == 3 {
			b = last
		}
		if _, err = f.WriteAt(b, r.off); err != nil {
			t.Fatal(err)
		}
	}
	return f.Name(), want
}

func realAllocation() *UsnAllocation {
	return &UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{{realJAllocStart, realJSize - realJAllocStart}}}
}

// stubAllData simulates the CIFS mount: SEEK_DATA/SEEK_HOLE report the whole
// logical file as data. It counts probe calls.
func stubAllData(t *testing.T) *int {
	t.Helper()
	calls := 0
	orig := usnAllocationProbe
	usnAllocationProbe = func(f *os.File, size, budget int64, cancelled func() bool) ([]UsnSparseRange, int64, error) {
		calls++
		if size > budget {
			return nil, 0, ErrLimitExceeded
		}
		return []UsnSparseRange{{0, size}}, size, nil
	}
	t.Cleanup(func() { usnAllocationProbe = orig })
	return &calls
}

func TestExplicitAllocationParsesWhenFilesystemReportsAllData(t *testing.T) {
	path, want := explicitJournal(t)
	calls := stubAllData(t)

	// What the CIFS mount does today: the filesystem probe sees 9 GB of
	// "data", so the conservative sparse path refuses.
	err := ScanUsnJournal(path, UsnScanOptions{Strict: true, EnableSparse: true}, func(UsnRecord) error { return nil })
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("all-data filesystem must still refuse without explicit ranges: %v", err)
	}
	*calls = 0

	var got []UsnRecord
	var cov UsnSparseCoverage
	opts := UsnScanOptions{Strict: true, EnableSparse: true, Allocation: realAllocation(), SparseCoverage: func(c UsnSparseCoverage) { cov = c }}
	if err := ScanUsnJournal(path, opts, func(r UsnRecord) error { got = append(got, r); return nil }); err != nil {
		t.Fatalf("explicit runlist ranges: %v", err)
	}
	if *calls != 0 {
		t.Fatalf("explicit ranges must not consult the filesystem probe (%d calls)", *calls)
	}
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for i, r := range got {
		if r.Offset != want[i].off || r.Usn != want[i].usn || r.MajorVersion != want[i].version {
			t.Fatalf("record %d = off %d usn %d v%d, want %+v", i, r.Offset, r.Usn, r.MajorVersion, want[i])
		}
	}
	if !cov.Complete || !cov.Explicit || cov.LogicalBytes != realJSize || cov.AllocatedBytes != 38_476_624 ||
		cov.SkippedHoleBytes != realJSize-cov.PlannedScanBytes || cov.PlannedScanBytes != 38_476_624 {
		t.Fatalf("coverage = %+v", cov)
	}
}

func TestExplicitAllocationRejectsInvalidRanges(t *testing.T) {
	path, _ := explicitJournal(t)
	r := func(o, l int64) UsnSparseRange { return UsnSparseRange{o, l} }
	many := make([]UsnSparseRange, maxUsnSparseRanges+1)
	for i := range many {
		many[i] = r(int64(i)*8192, 4096)
	}
	cases := []struct {
		name  string
		alloc UsnAllocation
		want  error
	}{
		{"size-mismatch", UsnAllocation{LogicalSize: realJSize - 1, Ranges: []UsnSparseRange{r(realJAllocStart, 4096)}}, ErrCorrupt},
		{"unsorted", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(realJAllocStart+8192, 4096), r(realJAllocStart, 4096)}}, ErrCorrupt},
		{"overlap", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(realJAllocStart, 8192), r(realJAllocStart+4096, 4096)}}, ErrCorrupt},
		{"negative", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(-4096, 4096)}}, ErrCorrupt},
		{"empty-range", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(realJAllocStart, 0)}}, ErrCorrupt},
		{"beyond-eof", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(realJSize-4096, 8192)}}, ErrCorrupt},
		{"overflow", UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{r(1<<62, 1<<62)}}, ErrCorrupt},
		{"too-many", UsnAllocation{LogicalSize: realJSize, Ranges: many}, ErrLimitExceeded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c := c
			err := ScanUsnJournal(path, UsnScanOptions{Strict: true, Allocation: &c.alloc}, func(UsnRecord) error {
				t.Fatal("record emitted from invalid allocation")
				return nil
			})
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	t.Run("allocated-budget", func(t *testing.T) {
		err := ScanUsnJournal(path, UsnScanOptions{Allocation: realAllocation(), Limits: Limits{MaxFileBytes: 1 << 20}}, func(UsnRecord) error {
			t.Fatal("emission over allocated budget")
			return nil
		})
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("budget: %v", err)
		}
	})
	t.Run("no-allocated-data", func(t *testing.T) {
		err := ScanUsnJournal(path, UsnScanOptions{Allocation: &UsnAllocation{LogicalSize: realJSize, Ranges: []UsnSparseRange{}}}, func(UsnRecord) error { return nil })
		if !errors.Is(err, ErrNotUSN) {
			t.Fatalf("an all-hole stream has no records: %v", err)
		}
	})
}

func TestExplicitAllocationKeepsScanSafety(t *testing.T) {
	path, want := explicitJournal(t)
	t.Run("global-record-cap", func(t *testing.T) {
		count := 0
		var c UsnSparseCoverage
		err := ScanUsnJournal(path, UsnScanOptions{Strict: true, Allocation: realAllocation(), Limits: Limits{MaxRecords: 1}, SparseCoverage: func(s UsnSparseCoverage) { c = s }}, func(UsnRecord) error { count++; return nil })
		if !errors.Is(err, ErrLimitExceeded) || count != 1 || c.Complete {
			t.Fatalf("cap count=%d coverage=%+v err=%v", count, c, err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		count := 0
		err := ScanUsnJournal(path, UsnScanOptions{Strict: true, Allocation: realAllocation(), Cancelled: func() bool { return count > 0 }}, func(UsnRecord) error { count++; return nil })
		if !errors.Is(err, ErrCancelled) || count != 1 {
			t.Fatalf("cancel count=%d err=%v", count, err)
		}
	})
	t.Run("callback-error", func(t *testing.T) {
		err := ScanUsnJournal(path, UsnScanOptions{Allocation: realAllocation()}, func(UsnRecord) error { return ErrNotUSN })
		if !errors.Is(err, ErrNotUSN) {
			t.Fatalf("callback error swallowed: %v", err)
		}
	})
	t.Run("strict-malformed", func(t *testing.T) {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		b := mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 2, Version: 3, Timestamp: explicitBase, FileName: "bad"})
		binary.LittleEndian.PutUint16(b[74:], 0xfff0)
		_, err = f.WriteAt(b, want[1].off)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		var c UsnSparseCoverage
		err = ScanUsnJournal(path, UsnScanOptions{Strict: true, Allocation: realAllocation(), SparseCoverage: func(s UsnSparseCoverage) { c = s }}, func(UsnRecord) error { count++; return nil })
		if !errors.Is(err, ErrCorrupt) || count != 1 || c.Complete {
			t.Fatalf("malformed count=%d coverage=%+v err=%v", count, c, err)
		}
	})
}
