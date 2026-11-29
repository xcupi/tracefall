package api

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/fsvol"
	"tracefall/internal/parsers"
)

// sparseStream is an in-memory fsvol.Reader with explicit allocated ranges.
// It counts the bytes the extractor asks it for, so a test can prove holes
// are never read from the image.
type sparseStream struct {
	size   int64
	ranges [][2]int64
	data   map[int64][]byte // range start -> stored bytes
	read   int64
}

func (s *sparseStream) Size() int64                 { return s.size }
func (s *sparseStream) AllocatedRanges() [][2]int64 { return s.ranges }
func (s *sparseStream) ReadAt(p []byte, off int64) (int, error) {
	s.read += int64(len(p))
	for i := range p {
		p[i] = 0
	}
	for _, r := range s.ranges {
		for i := range p {
			o := off + int64(i)
			if o >= r[0] && o < r[1] {
				p[i] = s.data[r[0]][o-r[0]]
			}
		}
	}
	if off+int64(len(p)) >= s.size {
		return int(s.size - off), io.EOF
	}
	return len(p), nil
}

// materialize is the full logical content, holes included.
func (s *sparseStream) materialize() []byte {
	b := make([]byte, s.size)
	for _, r := range s.ranges {
		copy(b[r[0]:r[1]], s.data[r[0]])
	}
	return b
}

func newSparseStream(size int64, ranges [][2]int64) *sparseStream {
	rng := rand.New(rand.NewSource(7))
	s := &sparseStream{size: size, ranges: ranges, data: map[int64][]byte{}}
	for _, r := range ranges {
		b := make([]byte, r[1]-r[0])
		rng.Read(b)
		s.data[r[0]] = b
	}
	return s
}

type oneStreamVolume struct{ s *sparseStream }

func (oneStreamVolume) Info() fsvol.Info { return fsvol.Info{Version: "3.1", ClusterSize: 4096} }
func (oneStreamVolume) Walk(func(fsvol.File) error) (fsvol.WalkStats, error) {
	return fsvol.WalkStats{}, nil
}
func (v oneStreamVolume) OpenStream(uint64, string) (fsvol.Reader, error) { return v.s, nil }

func sparseTestExtractor(t *testing.T) *diskExtractor {
	t.Helper()
	svc, c := newImageCase(t)
	return &diskExtractor{svc: svc, caseID: c.ID, collectionID: "sparse-test"}
}

func TestDiskImageSparseExtractHashEqualsPlainSHA256OfMaterializedFile(t *testing.T) {
	x := sparseTestExtractor(t)
	const rel = "vol1/$Extend/$UsnJrnl/$J"
	// Same layout as the real journals, scaled down: holes first, stored data
	// at the logical end, plus a stored run in the middle that ends mid-cluster.
	size := int64(64<<20) + 123
	s := newSparseStream(size, [][2]int64{{4096, 12288}, {48 << 20, (48 << 20) + 5000}, {size - 70000, size}})
	sum, err := x.writeFile(rel, diskLocator{vol: oneStreamVolume{s}, record: 53705, stream: "$J"})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(x.svc.files.EvidenceDir(x.caseID, x.collectionID), filepath.FromSlash(rel))
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	plain := sha256.Sum256(b)
	want := sha256.Sum256(s.materialize())
	if sum != hex.EncodeToString(plain[:]) || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("recorded %s, plain sha256 of materialized file %x, of logical content %x", sum, plain, want)
	}
	var allocated int64
	for _, r := range s.ranges {
		allocated += r[1] - r[0]
	}
	if s.read != allocated {
		t.Fatalf("read %d bytes from the image, want only the %d allocated bytes (logical %d)", s.read, allocated, size)
	}

	// The runlist is kept for the parse that follows, and only for this file.
	pc := x.withAllocation(parsers.ParseContext{EvidencePath: rel}, rel)
	a := pc.Allocation
	if a == nil || a.LogicalSize != size || len(a.Ranges) != 3 || a.Ranges[1] != [2]int64{48 << 20, (48 << 20) + 5000} {
		t.Fatalf("allocation = %+v", a)
	}
	if pc.EvidencePath != rel {
		t.Fatalf("other context fields must be preserved: %+v", pc)
	}
	for _, want := range []string{"vol1", "record 53705", `"$J"`, "runlist", "extract"} {
		if !strings.Contains(a.Source, want) {
			t.Fatalf("allocation source %q lacks %q", a.Source, want)
		}
	}
	// The recorded map must not alias the reader's slice.
	s.ranges[0][0] = 0
	if a.Ranges[0][0] != 4096 {
		t.Fatal("recorded allocation aliases the reader's ranges")
	}
	if got := x.withAllocation(parsers.ParseContext{}, "vol1/other").Allocation; got != nil {
		t.Fatalf("another path received an allocation: %+v", got)
	}
}

func TestDiskImageDenseExtractRecordsNoAllocation(t *testing.T) {
	x := sparseTestExtractor(t)
	const rel = "vol1/Windows/System32/config/SYSTEM"
	s := newSparseStream(1<<20, [][2]int64{{0, 1 << 20}})
	if _, err := x.writeFile(rel, diskLocator{vol: oneStreamVolume{s}, record: 7}); err != nil {
		t.Fatal(err)
	}
	if got := x.withAllocation(parsers.ParseContext{}, rel).Allocation; got != nil {
		t.Fatalf("a fully allocated file must keep today's behaviour (no map): %+v", got)
	}
	var nilX *diskExtractor
	if got := nilX.withAllocation(parsers.ParseContext{EvidencePath: rel}, rel); got.Allocation != nil || got.EvidencePath != rel {
		t.Fatalf("nil extractor changed the context: %+v", got)
	}
}

func TestDiskImageSparseRealNTFSRunlistIsRecorded(t *testing.T) {
	img, _, vols, _, err := openDiskImage([]string{filepath.Join(imageFixtures, "gpt.E01")})
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	m := loadImageManifest(t)
	x := sparseTestExtractor(t)
	var rec uint64
	var vol fsvol.Volume
	for _, ov := range vols {
		ov.vol.Walk(func(f fsvol.File) error {
			if f.Path == "/sparse.bin" {
				rec, vol = f.Record, ov.vol
			}
			return nil
		})
	}
	if vol == nil {
		t.Fatal("fixture /sparse.bin not found")
	}
	dr, err := vol.OpenStream(rec, "")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := x.writeFile("vol1/sparse.bin", diskLocator{vol: vol, record: rec})
	if err != nil {
		t.Fatal(err)
	}
	if sum != m.Volume.Files["/sparse.bin"].SHA256 || sum != fileSHA256(t, filepath.Join(x.svc.files.EvidenceDir(x.caseID, x.collectionID), "vol1", "sparse.bin")) {
		t.Fatalf("hash %s differs from the independent manifest or the materialized file", sum)
	}
	a := x.withAllocation(parsers.ParseContext{}, "vol1/sparse.bin").Allocation
	want := dr.AllocatedRanges()
	if a == nil || a.LogicalSize != dr.Size() || len(a.Ranges) != len(want) {
		t.Fatalf("allocation = %+v, runlist = %v", a, want)
	}
	for i := range want {
		if a.Ranges[i] != want[i] {
			t.Fatalf("range %d = %v, runlist %v", i, a.Ranges[i], want[i])
		}
	}
}

// A damaged runlist whose ranges overlap, run backwards or pass EOF would make
// the hole-skipping hash differ from the written file. Extraction refuses it.
func TestDiskImageExtractRefusesInconsistentAllocation(t *testing.T) {
	for name, ranges := range map[string][][2]int64{
		"overlap":    {{0, 8192}, {4096, 12288}},
		"unsorted":   {{8192, 12288}, {0, 4096}},
		"beyond-eof": {{0, 4096}, {(1 << 20) - 4096, (1 << 20) + 4096}},
		"empty":      {{4096, 4096}},
	} {
		t.Run(name, func(t *testing.T) {
			x := sparseTestExtractor(t)
			s := &sparseStream{size: 1 << 20, ranges: ranges, data: map[int64][]byte{}}
			for _, r := range ranges {
				if r[1] > r[0] {
					s.data[r[0]] = make([]byte, r[1]-r[0])
				}
			}
			if _, err := x.writeFile("vol1/bad.bin", diskLocator{vol: oneStreamVolume{s}, record: 9}); err == nil {
				t.Fatal("inconsistent allocation map accepted")
			}
			if got := x.withAllocation(parsers.ParseContext{}, "vol1/bad.bin").Allocation; got != nil {
				t.Fatalf("allocation recorded for a refused extraction: %+v", got)
			}
		})
	}
}
