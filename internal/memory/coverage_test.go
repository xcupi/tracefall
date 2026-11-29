package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sparseImage writes size bytes of zeros to a new file (truncate only, no
// allocation) and then puts data at each [off, off+len) range, so the test
// costs the disk the data bytes and not the image size.
func sparseImage(t *testing.T, size int64, ranges ...[2]int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sparse.raw")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	block := make([]byte, 1<<20)
	for i := range block {
		block[i] = 0x41
	}
	for _, r := range ranges {
		for off := r[0]; off < r[1]; off += int64(len(block)) {
			n := r[1] - off
			if n > int64(len(block)) {
				n = int64(len(block))
			}
			if _, err := f.WriteAt(block[:n], off); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	return path
}

// ordinaryHash is the hash an ordinary whole-file read produces. The point of
// the coverage scan is that it yields this SAME value while also mapping the
// extents, in one sequential pass -- if it ever needs a second read to hash,
// a 4 TB image costs twice what it should.
func ordinaryHash(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestCoverage_SparseImageExtentsAreTheDataBlocksAndTheHashIsTheFileHash(t *testing.T) {
	// 8 MiB, granularity 1 MiB: data in [0,1MiB) and [4MiB,5MiB).
	path := sparseImage(t, 8<<20, [2]int64{0, 256 << 10}, [2]int64{4 << 20, 4<<20 + 256<<10})
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var progress [][2]int64
	cov, err := Scan(context.Background(), f, 8<<20, 1<<20, func(read, total int64) {
		progress = append(progress, [2]int64{read, total})
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Extents) != 2 {
		t.Fatalf("extents = %+v, want the two blocks that hold data", cov.Extents)
	}
	want := []Extent{{Off: 0, Len: 1 << 20}, {Off: 4 << 20, Len: 1 << 20}}
	for i := range want {
		if cov.Extents[i] != want[i] {
			t.Errorf("extent %d = %+v, want %+v", i, cov.Extents[i], want[i])
		}
	}
	if cov.DataBytes != 2<<20 || cov.ZeroBytes != 6<<20 || cov.Size != 8<<20 {
		t.Errorf("data %d zero %d size %d, want 2/6/8 MiB", cov.DataBytes, cov.ZeroBytes, cov.Size)
	}
	if cov.LastDataEnd != 5<<20 {
		t.Errorf("last data end = %d, want 5 MiB", cov.LastDataEnd)
	}
	if got := cov.SHA256; got != ordinaryHash(t, path) {
		t.Errorf("scan hash %s is not the hash of an ordinary read", got)
	}
	if len(cov.SHA512) != 128 || cov.SHA512 == "" {
		t.Errorf("sha512 = %q", cov.SHA512)
	}
	if len(progress) == 0 || progress[len(progress)-1][0] != 8<<20 || progress[len(progress)-1][1] != 8<<20 {
		t.Errorf("progress ended at %v, want bytes read 8 MiB of 8 MiB", progress)
	}
}

func TestCoverage_MostlyZeroImageSaysAnalysisIsLimitedToTheDataItHolds(t *testing.T) {
	// 8 MiB with 256 KiB of data: 96.9% zero, which is the "looks truncated"
	// condition a multi-TB image with a copy that stopped early produces.
	path := sparseImage(t, 8<<20, [2]int64{0, 256 << 10})
	cov, err := ScanFile(context.Background(), path, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Warning == "" {
		t.Fatal("a 96.9% zero image must carry a coverage warning")
	}
	if !strings.Contains(cov.Warning, "limited to") || !strings.Contains(cov.Warning, "1.0 MiB") {
		t.Errorf("warning = %q, want it to say what the analysis is limited to", cov.Warning)
	}
}

func TestCoverage_DataThatStopsFarBeforeTheEndIsWarnedEvenIfZeroRatioIsLow(t *testing.T) {
	// 8 MiB, data blocks in the first 2 MiB: 75% zero (under the ratio
	// threshold) but the tail is empty, which is the other truncation shape.
	path := sparseImage(t, 8<<20, [2]int64{0, 2 << 20})
	cov, err := ScanFile(context.Background(), path, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cov.ZeroRatio > 0.90 {
		t.Fatalf("test premise broken: zero ratio %.3f", cov.ZeroRatio)
	}
	if cov.Warning == "" {
		t.Fatal("data stopping 6 MiB into an 8 MiB image must be reported")
	}
	if !strings.Contains(cov.Warning, "6.0 MiB") && !strings.Contains(cov.Warning, "2.0 MiB") {
		t.Errorf("warning = %q, want the last data position or the data size", cov.Warning)
	}
}

func TestCoverage_ACompleteImageCarriesNoWarning(t *testing.T) {
	path := sparseImage(t, 4<<20, [2]int64{0, 4 << 20})
	cov, err := ScanFile(context.Background(), path, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Warning != "" {
		t.Errorf("a fully populated image was called truncated: %q", cov.Warning)
	}
	if cov.DataBytes != 4<<20 || cov.ZeroBytes != 0 || len(cov.Extents) != 1 {
		t.Errorf("coverage = %+v", cov)
	}
}

func TestCoverage_AnAllZeroImageHasNoExtentsAndWarns(t *testing.T) {
	path := sparseImage(t, 4<<20)
	cov, err := ScanFile(context.Background(), path, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Extents) != 0 || cov.DataBytes != 0 || cov.LastDataEnd != 0 {
		t.Errorf("all-zero image mapped as data: %+v", cov)
	}
	if cov.Warning == "" {
		t.Error("an image with no data at all must be reported, not silently accepted")
	}
}

func TestCoverage_EmptyFileAndDefaultGranularity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.raw")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	cov, err := ScanFile(context.Background(), path, 0, nil) // 0 means the contract's 1 MiB
	if err != nil {
		t.Fatal(err)
	}
	if cov.Granularity != DefaultGranularity {
		t.Errorf("granularity = %d, want the default %d", cov.Granularity, DefaultGranularity)
	}
	if cov.Size != 0 || len(cov.Extents) != 0 {
		t.Errorf("empty file = %+v", cov)
	}
}

func TestCoverage_AShortReadIsAnErrorNotAPartialHash(t *testing.T) {
	// A file that vanishes mid-read must fail: a hash over fewer bytes would
	// be recorded as the image's identity while covering only part of it.
	path := sparseImage(t, 4<<20, [2]int64{0, 4 << 20})
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Scan(context.Background(), f, 8<<20, 1<<20, nil); err == nil {
		t.Fatal("scanning past the end of the reader was accepted")
	}
}

func TestCoverage_CancellationStopsTheScan(t *testing.T) {
	path := sparseImage(t, 8<<20, [2]int64{0, 8 << 20})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanFile(ctx, path, 1<<20, nil); err == nil {
		t.Fatal("a cancelled scan returned a result")
	}
}

func TestExtentsFromFile_MatchesTheScansExtents(t *testing.T) {
	path := sparseImage(t, 8<<20, [2]int64{1 << 20, 2 << 20}, [2]int64{6 << 20, 7 << 20})
	ext, err := ExtentsFromFile(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(ext) != 2 || ext[0] != (Extent{Off: 1 << 20, Len: 1 << 20}) || ext[1] != (Extent{Off: 6 << 20, Len: 1 << 20}) {
		t.Fatalf("extents = %+v", ext)
	}
}

// The real image is 4,400,193,994,752 bytes of which only the first ~9.42 GiB
// holds data (0-1.6 GiB and 4-9.42 GiB); the rest is zero because the copy
// that produced it is not complete. Reading all 4.4 TB to prove that would
// take twelve hours, so the test is bounded to the first 10 GiB -- which is
// where every data block lies.
//
// The map it produces is not two entries: a memory capture is page
// fragmented, so the two DATA REGIONS hold 267 data ranges at 1 MiB
// granularity. What the test checks, therefore, is the structure the analyst
// relies on -- where the data starts and stops, and that a 2 GiB hole
// separates the two regions -- with the 64 MiB tolerance stated for this
// image, not an exact extent count that the image does not have.
func TestRealMemoryCoverageWindow(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to the case's memory image to run this")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	window := int64(10) << 30
	if st.Size() < window {
		t.Fatalf("image is %d bytes, smaller than the 10 GiB window", st.Size())
	}
	cov, err := Scan(context.Background(), f, window, DefaultGranularity, nil)
	if err != nil {
		t.Fatal(err)
	}
	const tol = int64(64) << 20
	gib := func(f float64) int64 { return int64(f * float64(int64(1)<<30)) }
	region1End := gib(1.6)
	region2Start, region2End := gib(4), gib(9.42)
	overlap := func(e Extent, lo, hi int64) int64 {
		start, end := e.Off, e.End()
		if start < lo {
			start = lo
		}
		if end > hi {
			end = hi
		}
		if end <= start {
			return 0
		}
		return end - start
	}
	var in1, in2 int64
	for _, e := range cov.Extents {
		if e.Off%DefaultGranularity != 0 {
			t.Fatalf("extent %+v is not aligned to the %d-byte granularity", e, DefaultGranularity)
		}
		in1 += overlap(e, 0, region1End+tol)
		in2 += overlap(e, region2Start-tol, region2End+tol)
	}
	outside := cov.DataBytes - in1 - in2
	t.Logf("window %s: %d data range(s), %s of data, last data ends at %s (%.2f GiB)",
		humanData(window), len(cov.Extents), humanData(cov.DataBytes), humanData(cov.LastDataEnd),
		float64(cov.LastDataEnd)/float64(int64(1)<<30))

	if len(cov.Extents) == 0 || cov.Extents[0].Off != 0 {
		t.Fatalf("the map does not start at the first byte: %+v", cov.Extents)
	}
	if in1 < gib(1.4) {
		t.Errorf("only %s of data found in the first region (0-1.6 GiB), want the region populated", humanData(in1))
	}
	if in2 < gib(5) {
		t.Errorf("only %s of data found in the second region (4-9.42 GiB)", humanData(in2))
	}
	if outside > tol {
		t.Errorf("%s of data lies outside the two documented regions, more than the %s tolerance", humanData(outside), humanData(tol))
	}
	if d := cov.LastDataEnd - region2End; d > tol || d < -tol {
		t.Errorf("last data ends at %s, want 9.42 GiB +/- 64 MiB", humanData(cov.LastDataEnd))
	}
	// The hole between the regions is what makes this image two regions
	// rather than one. It is not perfectly empty -- this capture has one
	// isolated 1 MiB block at 1.87 GiB -- so what is checked is that no
	// REGION sits in it: at most the stated tolerance of stray data.
	var inHole int64
	for _, e := range cov.Extents {
		inHole += overlap(e, region1End+tol, region2Start-tol)
	}
	if inHole > tol {
		t.Errorf("%s of data mapped inside the hole between the two regions, more than the %s tolerance", humanData(inHole), humanData(tol))
	}
	if cov.Warning == "" {
		t.Error("an image whose data stops at 9.42 GiB of 4 TB must carry a coverage warning")
	}
}
