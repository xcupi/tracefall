package sevenzip_test

// Real, read-only checks against the case's own archives. They read the
// signature header, the next header and at most a few MiB of the stored
// data: never the whole archive, and nothing is written anywhere near the
// evidence. They are skipped unless TRACEFALL_REAL_MEMORY_7Z names the
// archives (comma-separated, .7z or .7z.001 paths).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"tracefall/internal/memory/sevenzip"
)

const realReadLimit = 4 << 20

var realMarkers = [][]byte{
	[]byte("PAGEDU"), []byte("KDBG"), []byte("RSDS"), []byte("ntoskrnl"),
	[]byte(`\SystemRoot`), []byte("MZ"), []byte("Microsoft"),
}

func TestRealArchiveHeaders(t *testing.T) {
	raw := os.Getenv("TRACEFALL_REAL_MEMORY_7Z")
	if strings.TrimSpace(raw) == "" {
		t.Skip("TRACEFALL_REAL_MEMORY_7Z is not set")
	}
	for _, path := range strings.Split(raw, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		t.Run(path, func(t *testing.T) {
			a, err := sevenzip.Open(path)
			if err != nil {
				if errors.Is(err, sevenzip.ErrIncomplete) {
					// The archive's own start header is intact and the
					// volumes have their final sizes, but the next header
					// was never written. That is a finding about the
					// evidence, not a failure of the reader: record it and
					// move on.
					t.Logf("INCOMPLETE: %v", err)
					return
				}
				t.Fatalf("Open: %v", err)
			}
			defer a.Close()
			t.Logf("archive: %s", path)
			t.Logf("method=%s volumes=%d total_bytes=%d", a.Method(), len(a.Volumes()), a.TotalBytes())
			for i, v := range a.Volumes() {
				t.Logf("volume[%d] %s %d bytes", i+1, v.Path, v.Size)
			}
			for _, e := range a.Entries() {
				t.Logf("entry %q index=%d offset=%d size=%d crc32=%08x has_crc=%v stream=%v",
					e.Name, e.Index, e.Offset, e.Size, e.CRC32, e.HasCRC32, e.Stream)
			}
			e, err := a.ImageEntry()
			if err != nil {
				t.Fatalf("ImageEntry: %v", err)
			}
			// The brief's arithmetic: the raw image is what the archive
			// says, and the volumes add up to 32 + data + header.
			if want := int64(32) + e.Size; want > a.TotalBytes() {
				t.Fatalf("the entry (%d bytes) does not fit the archive (%d bytes)", e.Size, a.TotalBytes())
			}
			n := int64(realReadLimit)
			if e.Size < n {
				n = e.Size
			}
			buf := make([]byte, n)
			if _, err := a.ReaderAt(e).ReadAt(buf, 0); err != nil {
				t.Fatalf("reading the first %d bytes: %v", n, err)
			}
			sum := sha256.Sum256(buf)
			zeros := 0
			for _, b := range buf {
				if b == 0 {
					zeros++
				}
			}
			t.Logf("first %d bytes: sha256=%s zero=%d/%d first16=%x",
				n, hex.EncodeToString(sum[:]), zeros, n, buf[:16])
			var found []string
			for _, m := range realMarkers {
				if bytes.Contains(buf, m) {
					found = append(found, string(m))
				}
			}
			if len(found) > 0 {
				t.Logf("markers present in the first %d bytes: %s", n, strings.Join(found, ", "))
			} else {
				t.Logf("none of the markers %v are in the first %d bytes", markerNames(), n)
			}

			// The stored CRC32 must be verifiable over the whole entry to
			// be meaningful; this test only states that it is present and
			// that the prefix was read, not that the entry verifies.
			if !e.HasCRC32 {
				t.Logf("no CRC32 is stored for the entry")
			} else {
				t.Logf("stored CRC32 %08x is verified over the whole entry by the coverage pass, not by this bounded read", e.CRC32)
			}

			// A second read of the same window must return the same bytes:
			// the reader is stateless and the volumes are not being read
			// into a cache.
			again := make([]byte, n)
			if _, err := a.ReaderAt(e).ReadAt(again, 0); err != nil {
				t.Fatalf("second read: %v", err)
			}
			if !bytes.Equal(buf, again) {
				t.Fatal("two reads of the same window returned different bytes")
			}
		})
	}
}

func markerNames() []string {
	out := make([]string, len(realMarkers))
	for i, m := range realMarkers {
		out[i] = string(m)
	}
	return out
}

// TestRealArchivesAreTheSameArchive checks that a split archive and a whole
// one with the same total size describe the same stored file. It reads only
// headers.
func TestRealArchivesAreTheSameArchive(t *testing.T) {
	whole := os.Getenv("TRACEFALL_REAL_MEMORY_7Z_WHOLE")
	split := os.Getenv("TRACEFALL_REAL_MEMORY_7Z_SPLIT")
	if whole == "" || split == "" {
		t.Skip("TRACEFALL_REAL_MEMORY_7Z_WHOLE/SPLIT are not set")
	}
	open := func(p string) (sevenzip.Entry, int64, int, error) {
		a, err := sevenzip.Open(p)
		if err != nil {
			return sevenzip.Entry{}, 0, 0, err
		}
		defer a.Close()
		e, err := a.ImageEntry()
		return e, a.TotalBytes(), len(a.Volumes()), err
	}
	we, wt, wv, err := open(whole)
	if err != nil {
		t.Fatal(err)
	}
	se, st, sv, err := open(split)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("whole: %q size=%d crc=%08x volumes=%d total=%d", we.Name, we.Size, we.CRC32, wv, wt)
	t.Logf("split: %q size=%d crc=%08x volumes=%d total=%d", se.Name, se.Size, se.CRC32, sv, st)
	if wt != st {
		t.Fatalf("the two containers hold %d and %d bytes", wt, st)
	}
	if we.Name != se.Name || we.Size != se.Size || we.CRC32 != se.CRC32 || we.Offset != se.Offset {
		t.Fatalf("the two containers describe different entries")
	}
}
