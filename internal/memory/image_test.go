package memory

// A memory image may be stored inside a Copy-mode 7z archive (single file or
// split into volumes). These tests fix what "read it as if it were raw"
// means: the same bytes, the same hashes, the same extent map, the archive's
// own CRC32 checked in the same pass, and nothing written beside the
// archive.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"tracefall/internal/memory/sevenzip"
	"tracefall/internal/memory/sevenzip/sevenziptest"
)

func testImage(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		// Text-like data in the first megabyte, zeros in the second, so the
		// extent map has something to measure.
		if i < n/2 {
			b[i] = byte('A' + i%26)
		}
	}
	return b
}

func writeArchive(t *testing.T, dir string, data []byte, volumes int) string {
	t.Helper()
	files := []sevenziptest.File{{Name: "TEST-Memory.raw", Data: data}}
	if volumes <= 1 {
		p, err := sevenziptest.Write(dir, "TEST-Memory.7z", files)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, err := sevenziptest.WriteSplit(dir, "TEST-Memory.7z", files, (len(data)+volumes-1)/volumes+4096)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanFileReadsAnArchiveAsTheRawImage(t *testing.T) {
	dir := t.TempDir()
	data := testImage(3 << 20)
	arch := writeArchive(t, dir, data, 1)
	raw := filepath.Join(dir, "plain.raw")
	if err := os.WriteFile(raw, data, 0o644); err != nil {
		t.Fatal(err)
	}

	covArch, err := ScanFile(context.Background(), arch, DefaultGranularity, nil)
	if err != nil {
		t.Fatalf("ScanFile(archive): %v", err)
	}
	covRaw, err := ScanFile(context.Background(), raw, DefaultGranularity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if covArch.Size != int64(len(data)) || covArch.Size != covRaw.Size {
		t.Fatalf("archive size %d, raw size %d, data %d", covArch.Size, covRaw.Size, len(data))
	}
	want := sha256.Sum256(data)
	if covArch.SHA256 != hex.EncodeToString(want[:]) || covArch.SHA256 != covRaw.SHA256 {
		t.Fatalf("archive hash %s != sha256(raw) %s", covArch.SHA256, hex.EncodeToString(want[:]))
	}
	if covArch.SHA512 != covRaw.SHA512 || covArch.DataBytes != covRaw.DataBytes || covArch.ZeroBytes != covRaw.ZeroBytes {
		t.Fatalf("archive coverage differs from raw: %+v vs %+v", covArch, covRaw)
	}
	if len(covArch.Extents) != len(covRaw.Extents) {
		t.Fatalf("extent counts differ: %d vs %d", len(covArch.Extents), len(covRaw.Extents))
	}
	if covArch.Archive == nil {
		t.Fatal("coverage does not say the image came from an archive")
	}
	a := covArch.Archive
	if a.Entry != "TEST-Memory.raw" || !a.CRC32Verified || a.CRC32Stored == "" || a.CRC32Stored != a.CRC32Computed {
		t.Fatalf("archive record = %+v", a)
	}
	if a.Volumes != 1 || a.TotalBytes == 0 {
		t.Fatalf("archive volumes = %+v", a)
	}
	if covRaw.Archive != nil {
		t.Fatalf("a plain file was recorded as an archive: %+v", covRaw.Archive)
	}
}

func TestScanFileReadsASplitArchiveAcrossVolumes(t *testing.T) {
	dir := t.TempDir()
	data := testImage(4 << 20)
	first := writeArchive(t, dir, data, 3)
	vols, _ := filepath.Glob(filepath.Join(dir, "TEST-Memory.7z.*"))
	if len(vols) < 3 {
		t.Fatalf("only %d volumes were written", len(vols))
	}
	cov, err := ScanFile(context.Background(), first, DefaultGranularity, nil)
	if err != nil {
		t.Fatalf("ScanFile(split archive): %v", err)
	}
	want := sha256.Sum256(data)
	if cov.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("split archive hash %s != %s", cov.SHA256, hex.EncodeToString(want[:]))
	}
	if cov.Archive == nil || cov.Archive.Volumes != len(vols) {
		t.Fatalf("archive record = %+v, volumes on disk %d", cov.Archive, len(vols))
	}
}

func TestScanFileDetectsACorruptedArchiveEntry(t *testing.T) {
	dir := t.TempDir()
	data := testImage(1 << 20)
	arch := writeArchive(t, dir, data, 1)
	b, err := os.ReadFile(arch)
	if err != nil {
		t.Fatal(err)
	}
	b[32+12345] ^= 0xff // inside the stored image, outside the header
	if err := os.WriteFile(arch, b, 0o644); err != nil {
		t.Fatal(err)
	}
	cov, err := ScanFile(context.Background(), arch, DefaultGranularity, nil)
	if err == nil {
		t.Fatal("a corrupted archive was scanned without an error")
	}
	if !errors.Is(err, ErrArchiveCRC) {
		t.Fatalf("err = %v, want ErrArchiveCRC", err)
	}
	if cov.Archive == nil || cov.Archive.CRC32Verified {
		t.Fatalf("coverage does not record the CRC mismatch: %+v", cov.Archive)
	}
	if cov.Archive.CRC32Stored == cov.Archive.CRC32Computed {
		t.Fatalf("computed CRC equals the stored one after corruption: %+v", cov.Archive)
	}
	if !strings.Contains(err.Error(), "CRC") {
		t.Fatalf("the error does not say CRC: %v", err)
	}
}

func TestScanFileOnAnArchiveWritesNothingBesideIt(t *testing.T) {
	dir := t.TempDir()
	data := testImage(2 << 20)
	arch := writeArchive(t, dir, data, 1)
	before := dirBytes(t, dir)
	if _, err := ScanFile(context.Background(), arch, 64<<10, nil); err != nil {
		t.Fatal(err)
	}
	after := dirBytes(t, dir)
	if len(before) != len(after) {
		t.Fatalf("the directory changed: %v -> %v", before, after)
	}
	for name, sum := range before {
		if after[name] != sum {
			t.Fatalf("%s changed while it was read", name)
		}
	}
}

func TestOpenImageDescribesTheArchive(t *testing.T) {
	dir := t.TempDir()
	data := testImage(256 << 10)
	arch := writeArchive(t, dir, data, 1)
	img, err := OpenImage(arch)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if img.Size != int64(len(data)) || img.TotalBytes <= img.Size {
		t.Fatalf("sizes: entry %d, total %d, data %d", img.Size, img.TotalBytes, len(data))
	}
	if img.Name != "TEST-Memory.raw" || img.Archive == nil {
		t.Fatalf("image = %+v", img)
	}
	if img.Archive.Volumes != 1 || img.Archive.CRC32Stored == "" {
		t.Fatalf("archive = %+v", img.Archive)
	}
	buf := make([]byte, 16)
	if _, err := img.Reader.ReadAt(buf, 0); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(data[:16]) {
		t.Fatalf("first bytes = %q", buf)
	}
}

func TestOpenImageRefusesAnArchiveThatIsNotOneFile(t *testing.T) {
	dir := t.TempDir()
	p, err := sevenziptest.Write(dir, "two.7z", []sevenziptest.File{
		{Name: "a.raw", Data: testImage(1000)},
		{Name: "b.raw", Data: testImage(1000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = OpenImage(p)
	if !errors.Is(err, sevenzip.ErrNotImageArchive) {
		t.Fatalf("err = %v, want ErrNotImageArchive", err)
	}
}

func TestOpenImageRefusesACompressedCoder(t *testing.T) {
	// A .7z name whose bytes are not a 7z archive must fail with the
	// reader's reason, not be treated as raw.
	dir := t.TempDir()
	p := filepath.Join(dir, "not-really.7z")
	if err := os.WriteFile(p, testImage(4096), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := OpenImage(p)
	if !errors.Is(err, sevenzip.ErrNotSevenZip) {
		t.Fatalf("err = %v, want ErrNotSevenZip", err)
	}
}

func TestExtentsFromFileReadsAnArchive(t *testing.T) {
	dir := t.TempDir()
	data := testImage(2 << 20)
	arch := writeArchive(t, dir, data, 1)
	ext, err := ExtentsFromFile(arch, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ext) == 0 {
		t.Fatal("no extents found in an archive holding data")
	}
	if ext[0].Off != 0 {
		t.Fatalf("first extent at %d", ext[0].Off)
	}
}

// dirBytes maps every regular file in dir to its size and mtime, so a test
// can prove a read wrote nothing.
func dirBytes(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	var names []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		st, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		out[n] = st.ModTime().UTC().String() + "/" + strconv.FormatInt(st.Size(), 10)
	}
	return out
}
