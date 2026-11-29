package memory

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// TestRealLocateKernelPDB reads the first 10 GiB of a real memory image and
// prints every kernel PDB record it finds. It asserts nothing about the values:
// the point is to show what this code actually sees in evidence, and to run
// with no network path at all.
//
// Set TRACEFALL_REAL_MEMORY_RAW to the image. The image is read-only and is
// never copied; the scan is bounded to 10 GiB because the file is sparse and
// only its beginning holds data.
func TestRealLocateKernelPDB(t *testing.T) {
	image := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if image == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to run against the real image")
	}
	// Any library that consults the proxy environment would be forced through
	// an address that cannot answer. The scan uses io.ReaderAt only, so this
	// must make no difference; if it did, the run would fail rather than pass
	// silently.
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "http://127.0.0.1:9")
	}

	f, err := os.Open(image)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	const limit = int64(10) << 30
	span := st.Size()
	if span > limit {
		span = limit
	}
	t.Logf("image=%s size=%d scanned=%d (%d GiB) proxies forced to http://127.0.0.1:9", image, st.Size(), span, span>>30)

	start := time.Now()
	cands, err := LocateKernelPDB(f, []Extent{{Off: 0, Len: span}})
	if err != nil {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
	elapsed := time.Since(start)
	t.Logf("scanned %d bytes in %s (%.1f MiB/s); kernel PDB candidates: %d",
		span, elapsed.Round(time.Millisecond), float64(span)/(1<<20)/elapsed.Seconds(), len(cands))
	for _, c := range cands {
		t.Logf("candidate pdb=%s guid=%s age=%d key=%s occurrences=%d first_offset=%d validated=%v validation=%s pe_offset=%d debug_entry=%d",
			c.Name, c.GUID, c.Age, c.Key, c.Occurrences, c.Offset, !c.Unvalidated, c.Validation, c.PEImageOffset, c.DebugDirectoryOffset)
	}
	for _, c := range cands {
		if c.Offset < 0 || c.Offset >= span {
			t.Errorf("candidate offset %d is outside the scanned range", c.Offset)
		}
	}
	if len(cands) == 0 {
		t.Log("no kernel PDB record in the scanned range; this is reported as a negative observation, not a failure")
	}
}

// TestRealIdentifySymbolMessage runs the identification failure path against
// the real image with a stand-in vol that always fails the way Volatility does
// when the kernel layer cannot be built. It asserts only that the error is
// still ErrSymbols and logs the message: the point is to show what an operator
// would actually read for this image, not to pin a value.
func TestRealIdentifySymbolMessage(t *testing.T) {
	image := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if image == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to run against the real image")
	}
	dir := t.TempDir()
	r := symbolRunner(t, []string{dir})
	start := time.Now()
	_, err := Identify(context.Background(), r, image)
	if err == nil {
		t.Fatal("Identify succeeded against a vol that always fails")
	}
	if !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	t.Logf("after %s, an operator reads: %v", time.Since(start).Round(time.Millisecond), err)
}
