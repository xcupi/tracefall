package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"

	"tracefall/internal/fsvol"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/usnjrnl"
)

// Real-evidence validation. Skipped unless TRACEFALL_REAL_SPARSE_MANIFEST
// names a JSON file outside this repository that describes the journals:
//
//	[{"name":"HOST-A",
//	  "e01":"/path/to/disk.E01",
//	  "extracted":"/path/to/$J",
//	  "record":12345,"seq":4,"alloc":[start,end],"logical":0,"records":0}]
//
// The record number, runlist, logical size and record count are measurements
// of a specific acquisition, so they come from the manifest and never live in
// the repository. Everything is opened read-only: the E01 through the image
// reader, the already-extracted $J files through os.Open/ScanUsnJournal.
type realSparseHost struct {
	Name      string   `json:"name"`
	E01       string   `json:"e01"`
	Extracted string   `json:"extracted"`
	Record    uint64   `json:"record"`
	Seq       uint16   `json:"seq"`
	Alloc     [2]int64 `json:"alloc"`
	Logical   int64    `json:"logical"`
	Records   int      `json:"records"`
}

func loadRealSparseHosts(t *testing.T) []realSparseHost {
	t.Helper()
	path := os.Getenv("TRACEFALL_REAL_SPARSE_MANIFEST")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_SPARSE_MANIFEST to a JSON manifest of the sparse journals (read-only)")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var hosts []realSparseHost
	if err := json.Unmarshal(b, &hosts); err != nil {
		t.Fatalf("manifest %s: %v", path, err)
	}
	if len(hosts) == 0 {
		t.Fatalf("manifest %s names no journals", path)
	}
	for i, h := range hosts {
		if h.Name == "" || h.E01 == "" || h.Extracted == "" || h.Logical <= 0 || h.Records <= 0 || h.Alloc[0] < 0 || h.Alloc[1] <= h.Alloc[0] {
			t.Fatalf("manifest entry %d is incomplete: %+v", i, h)
		}
	}
	return hosts
}

func realSparseVolume(t *testing.T, h realSparseHost) (fsvol.Volume, func()) {
	t.Helper()
	img, _, vols, notes, err := openDiskImage([]string{h.E01})
	if err != nil {
		t.Fatal(err)
	}
	for _, ov := range vols {
		if ov.part.Index == 1 && ov.part.FS == "ntfs" {
			return ov.vol, func() { img.Close() }
		}
	}
	img.Close()
	t.Fatalf("no NTFS partition 1: %v", notes)
	return nil, nil
}

// mftSequence reads the sequence number of an MFT record straight from $MFT.
func mftSequence(t *testing.T, vol fsvol.Volume, record uint64) uint16 {
	t.Helper()
	mft, err := vol.OpenStream(0, "")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 1024)
	if _, err := mft.ReadAt(b, int64(record)*1024); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if string(b[:4]) != "FILE" {
		t.Fatalf("record %d has no FILE signature", record)
	}
	return binary.LittleEndian.Uint16(b[0x10:])
}

func readRange(t *testing.T, r io.ReaderAt, rg [2]int64) []byte {
	t.Helper()
	b := make([]byte, rg[1]-rg[0])
	if n, err := r.ReadAt(b, rg[0]); n != len(b) && !(err == io.EOF && n == len(b)) {
		t.Fatalf("reading [%d,%d): n=%d err=%v", rg[0], rg[1], n, err)
	}
	return b
}

func TestRealSparseUSNFromRunlist(t *testing.T) {
	hosts := loadRealSparseHosts(t)
	for _, h := range hosts {
		t.Run(h.Name, func(t *testing.T) {
			start := time.Now()
			vol, done := realSparseVolume(t, h)
			defer done()
			if seq := mftSequence(t, vol, h.Record); seq != h.Seq {
				t.Fatalf("record %d sequence %d, want %d", h.Record, seq, h.Seq)
			}
			dr, err := vol.OpenStream(h.Record, usnStream)
			if err != nil {
				t.Fatal(err)
			}
			ranges := dr.AllocatedRanges()
			t.Logf("%s runlist: record %d seq %d stream $J logical=%d allocated ranges=%v (%s)", h.Name, h.Record, h.Seq, dr.Size(), ranges, time.Since(start))
			if dr.Size() != h.Logical || len(ranges) != 1 || ranges[0] != h.Alloc {
				t.Fatalf("runlist mismatch: size %d ranges %v, want %d %v", dr.Size(), ranges, h.Logical, h.Alloc)
			}
			if err := checkAllocatedRanges(ranges, dr.Size()); err != nil {
				t.Fatal(err)
			}

			st, err := os.Stat(h.Extracted)
			if err != nil {
				t.Fatal(err)
			}
			if st.Size() != h.Logical {
				t.Fatalf("extracted size %d, want %d", st.Size(), h.Logical)
			}
			f, err := os.Open(h.Extracted) // read-only
			if err != nil {
				t.Fatal(err)
			}
			imgBytes, outBytes := readRange(t, dr, ranges[0]), readRange(t, f, ranges[0])
			f.Close()
			is, os_ := sha256.Sum256(imgBytes), sha256.Sum256(outBytes)
			t.Logf("%s allocated-extent sha256: image=%s extracted=%s", h.Name, hex.EncodeToString(is[:]), hex.EncodeToString(os_[:]))
			if !bytes.Equal(imgBytes, outBytes) {
				t.Fatal("extracted allocated bytes differ from the image")
			}

			// The production hand-off: the extractor records the runlist, the
			// import passes it to the default (registry) USN parser.
			x := &diskExtractor{}
			x.recordAllocation("vol1/$Extend/$UsnJrnl/$J", diskLocator{record: h.Record, stream: usnStream}, dr.Size(), ranges)
			pc := x.withAllocation(parsers.ParseContext{EvidencePath: "vol1/$Extend/$UsnJrnl/$J"}, "vol1/$Extend/$UsnJrnl/$J")
			parseStart := time.Now()
			events := 0
			var first, last time.Time
			cov, err := usnjrnl.New().ParseStream(context.Background(), h.Extracted, pc, func(b parsers.ParseResult) error {
				for _, e := range b.Events {
					if events == 0 || e.Timestamp.Before(first) {
						first = e.Timestamp
					}
					if e.Timestamp.After(last) {
						last = e.Timestamp
					}
					events++
				}
				return nil
			})
			if err != nil {
				t.Fatalf("parse: %v cov=%+v", err, cov)
			}
			t.Logf("%s parse: records_read=%d mapped=%d unmapped=%d failed=%d limit_reached=%v events=%d window=%s..%s elapsed=%s",
				h.Name, cov.RecordsRead, cov.Mapped, cov.Unmapped, cov.RecordsFailed, cov.LimitReached, events, first.UTC().Format(time.RFC3339Nano), last.UTC().Format(time.RFC3339Nano), time.Since(parseStart))
			for _, n := range cov.Notes {
				t.Logf("%s note: %s", h.Name, n)
			}
			if cov.RecordsRead != h.Records || events != h.Records || cov.RecordsFailed != 0 || cov.LimitReached || cov.Unmapped != 0 {
				t.Fatalf("records_read=%d events=%d failed=%d unmapped=%d, want %d/0", cov.RecordsRead, events, cov.RecordsFailed, cov.Unmapped, h.Records)
			}
		})
	}
}

// TestRealSparseHashMatchesPlainRead compares the hole-skipping SHA-256 (holes
// fed as zeros, only allocated ranges read) with a plain sequential SHA-256 of
// the whole extracted file over the CIFS mount. Slow by design: set
// TRACEFALL_REAL_SPARSE_MANIFEST and name one of its hosts in
// TRACEFALL_REAL_SPARSE_HASH.
func TestRealSparseHashMatchesPlainRead(t *testing.T) {
	want := os.Getenv("TRACEFALL_REAL_SPARSE_HASH")
	if want == "" {
		t.Skip("set TRACEFALL_REAL_SPARSE_HASH=<host> to run the full plain-read comparison")
	}
	for _, h := range loadRealSparseHosts(t) {
		if h.Name != want {
			continue
		}
		f, err := os.Open(h.Extracted)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		start := time.Now()
		sparse := sha256.New()
		zeros := make([]byte, 1<<20)
		var pos int64
		feedZeros := func(n int64) {
			for n > 0 {
				k := int64(len(zeros))
				if n < k {
					k = n
				}
				sparse.Write(zeros[:k])
				n -= k
			}
		}
		feedZeros(h.Alloc[0] - pos)
		sparse.Write(readRange(t, f, h.Alloc))
		pos = h.Alloc[1]
		feedZeros(h.Logical - pos)
		sparseSum, sparseTime := hex.EncodeToString(sparse.Sum(nil)), time.Since(start)
		t.Logf("%s hole-skipping sha256=%s read=%d bytes elapsed=%s", h.Name, sparseSum, h.Alloc[1]-h.Alloc[0], sparseTime)

		start = time.Now()
		plain := sha256.New()
		n, err := io.Copy(plain, io.NewSectionReader(f, 0, h.Logical))
		if err != nil {
			t.Fatal(err)
		}
		plainSum := hex.EncodeToString(plain.Sum(nil))
		t.Logf("%s plain sequential sha256=%s read=%d bytes elapsed=%s", h.Name, plainSum, n, time.Since(start))
		if plainSum != sparseSum || n != h.Logical {
			t.Fatalf("hole-skipping hash differs from plain read")
		}
		return
	}
	t.Fatalf("unknown host %q", want)
}
