package usnjrnl_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/usnjrnl"
)

// A sparse $J shape: one allocated run at the logical end of a large
// stream, as read from an NTFS runlist at extraction.
const (
	allocJSize  = int64(9_000_000_000)
	allocJStart = int64(8_961_523_376)
)

func allocationJournal(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp(os.Getenv("TMPDIR"), "tracefall-usn-allocation-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(f.Name()) })
	defer f.Close()
	if err = f.Truncate(allocJSize); err != nil {
		t.Fatal(err)
	}
	first := mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 900, Timestamp: base, FileName: "first.txt"})
	last := mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 901, Version: 3, Timestamp: base, FileName: "last.txt"})
	if _, err = f.WriteAt(first, allocJStart); err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt(last, allocJSize-int64(len(last))); err != nil {
		t.Fatal(err)
	}
	return f.Name()
}

func runlistContext(size int64) parsers.ParseContext {
	return parsers.ParseContext{Allocation: &parsers.Allocation{
		LogicalSize: size, Ranges: [][2]int64{{allocJStart, allocJSize}}, Source: "NTFS runlist of vol1 record 4242 stream $J",
	}}
}

func TestStreamUsesExtractorAllocationOnAllDataFilesystem(t *testing.T) {
	path := allocationJournal(t)
	// Default parser: EnableSparse is off, exactly as the import registry
	// builds it. Without an allocation map the oversized stream is refused.
	p := usnjrnl.New()
	_, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil })
	if !errors.Is(err, ntfs.ErrLimitExceeded) {
		t.Fatalf("no allocation map must keep the conservative refusal: %v", err)
	}

	var refs []string
	cov, err := p.ParseStream(context.Background(), path, runlistContext(allocJSize), func(b parsers.ParseResult) error {
		for _, e := range b.Events {
			refs = append(refs, e.SourceReference)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("explicit runlist allocation: cov=%+v err=%v", cov, err)
	}
	want := []string{"usn:900:8961523376", "usn:901:" + itoa(allocJSize-int64(len(mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 901, Version: 3, Timestamp: base, FileName: "last.txt"}))))}
	if strings.Join(refs, ",") != strings.Join(want, ",") {
		t.Fatalf("refs = %v, want %v", refs, want)
	}
	if cov.LimitReached || cov.RecordsFailed != 0 || cov.RecordsRead != 2 || cov.Ntfs.FailureClass != "" {
		t.Fatalf("coverage = %+v ntfs=%+v", cov, cov.Ntfs)
	}
	notes := strings.Join(cov.Notes, " ")
	for _, s := range []string{"logical=9000000000", "allocated=38476624", "complete=true", "NTFS runlist of vol1 record 4242 stream $J", "not recovered history"} {
		if !strings.Contains(notes, s) {
			t.Fatalf("coverage notes missing %q: %s", s, notes)
		}
	}
	if strings.Contains(notes, "did not reach complete EOF") {
		t.Fatalf("complete parse reported as partial: %s", notes)
	}
}

func TestStreamRefusesAllocationThatDoesNotDescribeTheFile(t *testing.T) {
	path := allocationJournal(t)
	count := 0
	cov, err := usnjrnl.New().ParseStream(context.Background(), path, runlistContext(allocJSize-8), func(b parsers.ParseResult) error {
		count += len(b.Events)
		return nil
	})
	if !errors.Is(err, ntfs.ErrCorrupt) || count != 0 || cov.LimitReached {
		t.Fatalf("mismatched allocation map must fail, not fall back: count=%d cov=%+v err=%v", count, cov, err)
	}
}

func itoa(n int64) string {
	b := []byte{}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
