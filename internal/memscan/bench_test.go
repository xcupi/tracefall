package memscan

import (
	"bytes"
	"context"
	"os"
	"testing"

	"tracefall/internal/model"
)

// BenchmarkScan measures the CPU side of a scan on a text-dense 64 MiB buffer:
// zero filling is already excluded from the work because the caller supplies
// extents, so this is the rate the detectors themselves sustain. The fixture
// mixes what real memory holds -- URLs, hostnames, addresses, command lines, a
// PE header and one 64 KiB event-log chunk -- rather than one kind, so the
// number reflects the mix and not the cheapest path.
func BenchmarkScan(b *testing.B) {
	const size = 64 << 20
	img := imageBuffer(size, 0)
	buildBenchFixture(b, img)
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var events int
		rep, err := New(Options{}).ScanImage(context.Background(), bytes.NewReader(img), size,
			[]Span{{Off: 0, Len: size}}, func(model.Event) error {
				events++
				return nil
			})
		if err != nil {
			b.Fatal(err)
		}
		if rep.Scanned != size {
			b.Fatalf("scanned = %d, want %d", rep.Scanned, size)
		}
		if i == 0 {
			b.Logf("%d events", events)
		}
	}
}

func buildBenchFixture(b *testing.B, img []byte) {
	b.Helper()
	line := ascii("GET /update?id=7 HTTP/1.1 Host: cdn.updates.example.net referer=http://docs.example.org/a ")
	for off := 0; off+len(line) < len(img); off += 4096 {
		copy(img[off:], line)
	}
	for off := 1 << 20; off+4096 < len(img); off += 1 << 20 {
		copy(img[off:], ascii(`C:\Windows\System32\cmd.exe /c whoami /all`))
		copy(img[off+128:], utf16le(`powershell.exe -nop -w hidden -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgAHAAdwBuAGUAZAA=`))
		copy(img[off+512:], ascii("198.51.100.9 203.0.113.7 10.2.3.4 analyst@corp.example.org"))
	}
	buildPE(b, img, 2<<20)
	if raw, err := os.ReadFile(nativeSamplePath); err == nil && len(raw) >= evtxFileHdr+evtxChunkSize {
		copy(img[3<<20:], raw[evtxFileHdr:evtxFileHdr+evtxChunkSize])
	} else {
		b.Logf("repository EVTX fixture unavailable (%v); benchmark runs without a carved chunk", err)
	}
}
