//go:build linux

package usnjrnl_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"tracefall/internal/ntfs/mftgen"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/usnjrnl"
)

func TestStreamSparseHighOffsetCoverage(t *testing.T) {
	f, err := os.CreateTemp(os.Getenv("TMPDIR"), "tracefall-sparse-usn-parser-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Truncate(9_000_000_000); err != nil {
		t.Fatal(err)
	}
	const offset = int64(6 << 30)
	b := mftgen.BuildUsnRecord(mftgen.UsnEntry{Usn: 777, Timestamp: base, FileName: "high.txt"})
	if _, err = f.WriteAt(b, offset); err != nil {
		t.Fatal(err)
	}
	p := usnjrnl.New()
	p.EnableSparse = true
	count := 0
	cov, err := p.ParseStream(context.Background(), f.Name(), parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		for _, e := range batch.Events {
			count++
			if e.SourceReference != "usn:777:6442450944" || e.Extra["usn"] != "777" {
				t.Fatalf("lost provenance: %+v", e)
			}
		}
		return nil
	})
	if err != nil || count != 1 {
		t.Fatalf("count=%d cov=%+v err=%v", count, cov, err)
	}
	notes := strings.Join(cov.Notes, " ")
	for _, s := range []string{"sparse", "9000000000", "allocated", "holes", "complete=true"} {
		if !strings.Contains(notes, s) {
			t.Fatalf("coverage missing %q: %s", s, notes)
		}
	}
}
