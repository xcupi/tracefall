package sevenzip_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/memory/sevenzip"
	"tracefall/internal/memory/sevenzip/sevenziptest"
)

// The archives in these tests are written by sevenziptest, which follows the
// 7z container specification for a single Copy (stored) coder per file. That
// keeps the reader honest about the format instead of about one fixture.

func singleFile(data []byte) []sevenziptest.File {
	return []sevenziptest.File{{Name: "HOST-B-Memory.raw", Data: data}}
}

func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		// Not constant: a reader that returns a shifted or repeated block
		// must not pass by accident.
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func mustBuild(t *testing.T, files []sevenziptest.File) []byte {
	t.Helper()
	b, err := sevenziptest.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeAt(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func open(t *testing.T, path string) *sevenzip.Archive {
	t.Helper()
	a, err := sevenzip.Open(path)
	if err != nil {
		t.Fatalf("Open(%s): %v", path, err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestOpenSingleCopyArchive(t *testing.T) {
	data := payload(4096)
	path := writeAt(t, t.TempDir(), "mem.7z", mustBuild(t, singleFile(data)))

	a := open(t, path)
	es := a.Entries()
	if len(es) != 1 {
		t.Fatalf("entries = %d, want 1", len(es))
	}
	e := es[0]
	if e.Name != "HOST-B-Memory.raw" || e.Size != int64(len(data)) || e.Offset != 32 {
		t.Fatalf("entry = %+v", e)
	}
	if !e.HasCRC32 || e.CRC32 != crc32.ChecksumIEEE(data) {
		t.Fatalf("crc = %08x present=%v, want %08x", e.CRC32, e.HasCRC32, crc32.ChecksumIEEE(data))
	}
	if len(a.Volumes()) != 1 || a.TotalBytes() != int64(len(mustBuild(t, singleFile(data)))) {
		t.Fatalf("volumes = %+v total = %d", a.Volumes(), a.TotalBytes())
	}
	img, err := a.ImageEntry()
	if err != nil || img.Name != e.Name || img.Size != e.Size {
		t.Fatalf("ImageEntry = %+v, %v", img, err)
	}
}

func TestOpenSplitArchiveAcrossThreeVolumes(t *testing.T) {
	data := payload(10_000)
	dir := t.TempDir()
	const volSize = 1500
	first, err := sevenziptest.WriteSplit(dir, "HOST-A-Memory.7z", singleFile(data), volSize)
	if err != nil {
		t.Fatal(err)
	}
	wantVols := (len(mustBuild(t, singleFile(data))) + volSize - 1) / volSize
	a := open(t, first)
	if got := len(a.Volumes()); got != wantVols {
		t.Fatalf("volumes = %d, want %d", got, wantVols)
	}
	es := a.Entries()
	if len(es) != 1 || es[0].Size != int64(len(data)) {
		t.Fatalf("entries = %+v", es)
	}
	if a.Volumes()[0].Path != first || !strings.HasSuffix(a.Volumes()[wantVols-1].Path, fmt.Sprintf(".%03d", wantVols)) {
		t.Fatalf("volume paths = %+v", a.Volumes())
	}
	if a.TotalBytes() != int64(len(mustBuild(t, singleFile(data)))) {
		t.Fatalf("total = %d, want %d", a.TotalBytes(), len(mustBuild(t, singleFile(data))))
	}
	got, err := io.ReadAll(io.NewSectionReader(a.ReaderAt(es[0]), 0, es[0].Size))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("entry bytes differ: got %d bytes", len(got))
	}
}

func TestReaderAtReadsAcrossVolumeBoundaries(t *testing.T) {
	data := payload(6000)
	dir := t.TempDir()
	// 1000-byte volumes put data boundaries at absolute 1000, 2000, ...;
	// entry 0 starts at 32, so a volume boundary sits inside the entry.
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(data), 1000)
	if err != nil {
		t.Fatal(err)
	}
	a := open(t, first)
	e := a.Entries()[0]
	r := a.ReaderAt(e)

	// A window that spans two volume boundaries at once.
	const off, n = 900, 400
	got := make([]byte, n)
	if _, err := r.ReadAt(got, off); err != nil {
		t.Fatalf("ReadAt(%d,%d): %v", off, n, err)
	}
	if !bytes.Equal(got, data[off:off+n]) {
		t.Fatalf("window %d..%d differs", off, off+n)
	}

	// Every single byte near the boundaries, read on its own.
	for _, volSize := range []int64{1000, 2000, 3000, 4000, 5000, 6000} {
		for _, o := range []int64{volSize - 33, volSize - 32, volSize - 31} {
			if o < 0 || o >= int64(len(data)) {
				continue
			}
			var b [1]byte
			if _, err := r.ReadAt(b[:], o); err != nil {
				t.Fatalf("ReadAt(%d): %v", o, err)
			}
			if b[0] != data[o] {
				t.Fatalf("byte at %d = %d, want %d", o, b[0], data[o])
			}
		}
	}
}

func TestReaderAtReportsEOFWithoutLying(t *testing.T) {
	data := payload(1000)
	path := writeAt(t, t.TempDir(), "mem.7z", mustBuild(t, singleFile(data)))
	a := open(t, path)
	e := a.Entries()[0]
	r := a.ReaderAt(e)

	// A partial read at the end returns the bytes and io.EOF.
	buf := make([]byte, 10)
	n, err := r.ReadAt(buf, e.Size-4)
	if n != 4 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt at end = %d, %v", n, err)
	}
	if !bytes.Equal(buf[:4], data[len(data)-4:]) {
		t.Fatalf("tail bytes differ")
	}
	// A read starting at the end returns 0, io.EOF.
	if n, err := r.ReadAt(buf, e.Size); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt past end = %d, %v", n, err)
	}
}

func TestHashingEntryBytesEqualsHashingRaw(t *testing.T) {
	data := payload(50_000)
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(data), 8192)
	if err != nil {
		t.Fatal(err)
	}
	a := open(t, first)
	e := a.Entries()[0]
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(a.ReaderAt(e), 0, e.Size)); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(want[:]) {
		t.Fatalf("hash of entry bytes != hash of raw")
	}
}

func TestStoredCRC32IsTheDataCRC(t *testing.T) {
	data := payload(2048)
	path := writeAt(t, t.TempDir(), "mem.7z", mustBuild(t, singleFile(data)))
	a := open(t, path)
	e := a.Entries()[0]

	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)/2] ^= 0xff
	if e.CRC32 == crc32.ChecksumIEEE(corrupt) {
		t.Fatalf("a corrupted copy of the data has the stored CRC: the check cannot detect corruption")
	}
	if e.CRC32 != crc32.ChecksumIEEE(data) {
		t.Fatalf("stored CRC is not the data's CRC")
	}
}

func TestMissingVolumeIsAnError(t *testing.T) {
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(payload(6000)), 1500)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "mem.7z.002")); err != nil {
		t.Fatal(err)
	}
	_, err = sevenzip.Open(first)
	if err == nil {
		t.Fatal("Open succeeded with a missing volume")
	}
	if !errors.Is(err, sevenzip.ErrMissingVolume) {
		t.Fatalf("err = %v, want ErrMissingVolume", err)
	}
	if !strings.Contains(err.Error(), "002") {
		t.Fatalf("the error does not name the missing volume: %v", err)
	}
}

func TestGapWithLaterVolumeIsAnError(t *testing.T) {
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(payload(6000)), 1500)
	if err != nil {
		t.Fatal(err)
	}
	// A .004 without a .003 is a gap, not an end of archive.
	if err := os.Remove(filepath.Join(dir, "mem.7z.003")); err != nil {
		t.Fatal(err)
	}
	if _, err := sevenzip.Open(first); !errors.Is(err, sevenzip.ErrMissingVolume) {
		t.Fatalf("err = %v, want ErrMissingVolume", err)
	}
}

func TestOpeningALaterVolumePointsAtTheFirst(t *testing.T) {
	dir := t.TempDir()
	if _, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(payload(6000)), 1500); err != nil {
		t.Fatal(err)
	}
	_, err := sevenzip.Open(filepath.Join(dir, "mem.7z.003"))
	if err == nil || !strings.Contains(err.Error(), ".001") {
		t.Fatalf("err = %v, want a message pointing at .001", err)
	}
}

func TestTruncatedVolumeIsAnError(t *testing.T) {
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(payload(6000)), 1500)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "mem.7z.002")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, dir, "mem.7z.002", b[:len(b)-1])
	_, err = sevenzip.Open(first)
	if err == nil {
		t.Fatal("Open succeeded with a truncated volume")
	}
	if !errors.Is(err, sevenzip.ErrSizeMismatch) {
		t.Fatalf("err = %v, want ErrSizeMismatch", err)
	}
}

func TestNonCopyCoderIsRejected(t *testing.T) {
	// One coder whose ID is a single non-zero byte: a compressed method this
	// reader must not pretend to decode.
	header := buildCustomHeader(t, []byte{0x21}, 2048, false)
	path := writeCustomArchive(t, header, payload(2048))
	_, err := sevenzip.Open(path)
	if err == nil {
		t.Fatal("Open accepted a non-Copy coder")
	}
	if !errors.Is(err, sevenzip.ErrUnsupportedCoder) {
		t.Fatalf("err = %v, want ErrUnsupportedCoder", err)
	}
	if !strings.Contains(err.Error(), "Copy") {
		t.Fatalf("the error does not say what is supported: %v", err)
	}
}

func TestComplexCoderIsRejected(t *testing.T) {
	// A Copy coder flagged complex (explicit in/out stream counts). The
	// bytes could still be stored, but this reader only addresses the
	// simple one-in/one-out shape, so it must refuse rather than assume.
	header := buildCustomHeader(t, []byte{0x00}, 2048, true)
	path := writeCustomArchive(t, header, payload(2048))
	if _, err := sevenzip.Open(path); !errors.Is(err, sevenzip.ErrUnsupportedCoder) {
		t.Fatalf("err = %v, want ErrUnsupportedCoder", err)
	}
}

func TestEncodedHeaderIsRejected(t *testing.T) {
	// kEncodedHeader: the header itself is a packed stream. Supporting it
	// would mean implementing every header coder; the reader must refuse
	// rather than guess.
	header := []byte{0x17, 0x06, 0x00, 0x00, 0x00}
	path := writeCustomArchive(t, header, payload(64))
	_, err := sevenzip.Open(path)
	if err == nil {
		t.Fatal("Open accepted an encoded header")
	}
	if !errors.Is(err, sevenzip.ErrEncodedHeader) {
		t.Fatalf("err = %v, want ErrEncodedHeader", err)
	}
}

func TestHeaderCRCIsChecked(t *testing.T) {
	full := mustBuild(t, singleFile(payload(512)))
	// Corrupt one byte of the next header without touching its CRC.
	full[len(full)-1] ^= 0x01
	path := writeAt(t, t.TempDir(), "mem.7z", full)
	_, err := sevenzip.Open(path)
	if err == nil {
		t.Fatal("Open accepted a header whose CRC does not match")
	}
	if !errors.Is(err, sevenzip.ErrHeaderCRC) {
		t.Fatalf("err = %v, want ErrHeaderCRC", err)
	}
}

func TestNotSevenZipIsRejected(t *testing.T) {
	path := writeAt(t, t.TempDir(), "mem.7z", []byte("this is not an archive at all, not even close"))
	_, err := sevenzip.Open(path)
	if !errors.Is(err, sevenzip.ErrNotSevenZip) {
		t.Fatalf("err = %v, want ErrNotSevenZip", err)
	}
}

func TestImageEntryRequiresExactlyOneFile(t *testing.T) {
	files := []sevenziptest.File{
		{Name: "a.bin", Data: payload(100)},
		{Name: "b.bin", Data: payload(200)},
	}
	path := writeAt(t, t.TempDir(), "two.7z", mustBuild(t, files))
	a := open(t, path)
	if len(a.Entries()) != 2 {
		t.Fatalf("entries = %d", len(a.Entries()))
	}
	if _, err := a.ImageEntry(); !errors.Is(err, sevenzip.ErrNotImageArchive) {
		t.Fatalf("err = %v, want ErrNotImageArchive", err)
	}
}

func TestProbe(t *testing.T) {
	dir := t.TempDir()
	single := writeAt(t, dir, "one.7z", mustBuild(t, singleFile(payload(300))))
	raw := writeAt(t, dir, "mem.raw", payload(300))
	two := writeAt(t, dir, "two.7z", mustBuild(t, []sevenziptest.File{
		{Name: "a.bin", Data: payload(10)}, {Name: "b.bin", Data: payload(10)},
	}))

	if e, ok := sevenzip.Probe(single); !ok || e.Size != 300 {
		t.Fatalf("Probe(single) = %+v, %v", e, ok)
	}
	if _, ok := sevenzip.Probe(raw); ok {
		t.Fatal("Probe accepted a raw file")
	}
	if _, ok := sevenzip.Probe(two); ok {
		t.Fatal("Probe accepted a two-file archive as a memory image")
	}
}

func TestLooksLikeArchive(t *testing.T) {
	for _, p := range []string{"a.7z", "a.7z.001", "/x/01 - Evidence/b.7z.012", "C:\\x\\c.7Z.001", "a.7z.1000"} {
		if !sevenzip.LooksLikeArchive(p) {
			t.Errorf("LooksLikeArchive(%q) = false", p)
		}
	}
	for _, p := range []string{"a.raw", "a.7z.000", "a.zip", "a.7z.01", "a"} {
		if sevenzip.LooksLikeArchive(p) {
			t.Errorf("LooksLikeArchive(%q) = true", p)
		}
	}
}

func TestVolumePathsFollowTheNumbering(t *testing.T) {
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "mem.7z", singleFile(payload(6000)), 1500)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := sevenzip.VolumePaths(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 5 || paths[0] != first || !strings.HasSuffix(paths[4], ".005") {
		t.Fatalf("paths = %v", paths)
	}
	if _, err := sevenzip.VolumePaths(filepath.Join(dir, "nope.7z.001")); err == nil {
		t.Fatal("VolumePaths accepted a path that does not exist")
	}
}

func TestIncompleteArchiveIsNamedAsSuch(t *testing.T) {
	data := payload(4096)
	full := mustBuild(t, singleFile(data))
	// The volumes are their final size and the start header is intact, but
	// the next header was never written: this is what a copy that stopped
	// before the archive was closed looks like.
	start := len(full) - 256 // more than any small archive's header
	if start < 32 {
		start = 32
	}
	for i := start; i < len(full); i++ {
		full[i] = 0
	}
	path := writeAt(t, t.TempDir(), "mem.7z", full)
	_, err := sevenzip.Open(path)
	if !errors.Is(err, sevenzip.ErrIncomplete) {
		t.Fatalf("err = %v, want ErrIncomplete", err)
	}
	if !strings.Contains(err.Error(), "zero") {
		t.Fatalf("the error does not say the header is zeroes: %v", err)
	}
}

func TestUnknownFilePropertiesAreSkipped(t *testing.T) {
	// 7-Zip writes a kDummy property and often kMTime; neither describes a
	// stream, so a reader that cannot skip them by length cannot read a
	// real archive. This one carries both.
	files := singleFile(payload(1024))
	// kMTime (0x14): one file, defined, not external, one 32-bit time.
	// kDummy (0x19): two bytes 7-Zip pads with.
	extra := []byte{0x14, 6, 1, 0, 0, 0, 0, 0, 0x19, 2, 0, 0}
	p, err := sevenziptest.WriteWithFilesInfoExtra(t.TempDir(), "mem.7z", files, extra)
	if err != nil {
		t.Fatal(err)
	}
	a := open(t, p)
	if len(a.Entries()) != 1 || a.Entries()[0].Size != 1024 {
		t.Fatalf("entries = %+v", a.Entries())
	}
	if _, err := a.ImageEntry(); err != nil {
		t.Fatal(err)
	}
}

// ---- helpers that write a header we choose, to test refusals ----

func buildCustomHeader(t *testing.T, coderID []byte, dataLen int, complex bool) []byte {
	t.Helper()
	var h []byte
	h = append(h, 0x01, 0x04)
	// PackInfo
	h = append(h, 0x06)
	h = append(h, 0x00, 0x01) // pack pos 0, one stream
	h = append(h, 0x09)
	h = append(h, numBytes(uint64(dataLen))...)
	h = append(h, 0x00)
	// UnpackInfo
	h = append(h, 0x07, 0x0B, 0x01, 0x00)
	h = append(h, 0x01) // one coder
	flags := byte(len(coderID))
	if complex {
		flags |= 0x10
	}
	h = append(h, flags)
	h = append(h, coderID...)
	if complex {
		h = append(h, 0x01, 0x01) // one in, one out
	}
	h = append(h, 0x0C)
	h = append(h, numBytes(uint64(dataLen))...)
	h = append(h, 0x00) // end UnpackInfo
	h = append(h, 0x00) // end StreamsInfo
	// FilesInfo with a name
	name := []byte{'x', 0, '.', 0, 'b', 0, 'i', 0, 'n', 0, 0, 0}
	h = append(h, 0x05, 0x01, 0x11, byte(1+len(name)), 0x00)
	h = append(h, name...)
	h = append(h, 0x00, 0x00)
	return h
}

func writeCustomArchive(t *testing.T, header, data []byte) string {
	t.Helper()
	var sig [32]byte
	copy(sig[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c})
	sig[6], sig[7] = 0, 4
	putU64(sig[12:], uint64(len(data)))
	putU64(sig[20:], uint64(len(header)))
	putU32(sig[28:], crc32.ChecksumIEEE(header))
	putU32(sig[8:], crc32.ChecksumIEEE(sig[12:32]))
	return writeAt(t, t.TempDir(), "custom.7z", append(append(sig[:], data...), header...))
}

// numBytes encodes a 7z variable-length number.
func numBytes(v uint64) []byte {
	var first byte
	mask := byte(0x80)
	i := 0
	for ; i < 8; i++ {
		if v < uint64(1)<<(7*(i+1)) {
			first |= byte(v >> (8 * i))
			break
		}
		first |= mask
		mask >>= 1
	}
	out := []byte{first}
	for j := 0; j < i; j++ {
		out = append(out, byte(v>>(8*j)))
	}
	return out
}

func putU64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

func putU32(b []byte, v uint32) {
	for i := 0; i < 4; i++ {
		b[i] = byte(v >> (8 * i))
	}
}
