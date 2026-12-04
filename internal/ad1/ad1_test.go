package ad1_test

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ad1"
	"tracefall/internal/ad1/ad1gen"
)

func writeTemp(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func build(t *testing.T, rootName string, files []ad1gen.File, chunkSize uint32) []byte {
	t.Helper()
	img, err := ad1gen.Build(rootName, files, chunkSize)
	if err != nil {
		t.Fatalf("ad1gen.Build: %v", err)
	}
	return img
}

func TestSniff_RecognizesAD1Magic(t *testing.T) {
	img := build(t, `C:\Users\jdoe\Desktop\Data`, []ad1gen.File{{Path: "doc.txt", Data: []byte("hi")}}, 0)
	isAD1, isEncrypted, err := ad1.Sniff(bytes.NewReader(img))
	if err != nil {
		t.Fatalf("Sniff: %v", err)
	}
	if !isAD1 || isEncrypted {
		t.Errorf("Sniff = (%v, %v), want (true, false)", isAD1, isEncrypted)
	}
}

func TestSniff_RejectsNonAD1(t *testing.T) {
	for _, data := range [][]byte{
		[]byte("PK\x03\x04this is a zip"),
		[]byte("not an ad1 at all"),
		{},
		[]byte("short"),
	} {
		isAD1, isEncrypted, err := ad1.Sniff(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("ad1.Sniff(%q): unexpected error %v", data, err)
		}
		if isAD1 || isEncrypted {
			t.Errorf("ad1.Sniff(%q) = (%v, %v), want (false, false)", data, isAD1, isEncrypted)
		}
	}
}

func TestSniff_RecognizesADCRYPT(t *testing.T) {
	isAD1, isEncrypted, err := ad1.Sniff(bytes.NewReader([]byte("ADCRYPT\x00" + "rest of the file doesn't matter for sniffing")))
	if err != nil {
		t.Fatalf("Sniff: %v", err)
	}
	if !isAD1 || !isEncrypted {
		t.Errorf("Sniff = (%v, %v), want (true, true)", isAD1, isEncrypted)
	}
}

func TestOpen_EncryptedContainerIsRejected(t *testing.T) {
	dir := t.TempDir()
	// A real ADCRYPT header is much longer; the magic alone is enough to
	// exercise Open's encryption check before it would attempt to parse
	// anything else.
	p := writeTemp(t, dir, "encrypted.ad1", append([]byte("ADCRYPT\x00"), make([]byte, 512)...))
	_, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if !errors.Is(err, ad1.ErrEncrypted) {
		t.Fatalf("Open encrypted image: got %v, want ad1.ErrEncrypted", err)
	}
}

func TestOpen_CorruptMagicIsRejected(t *testing.T) {
	dir := t.TempDir()
	p := writeTemp(t, dir, "bad.ad1", make([]byte, 1024))
	_, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if !errors.Is(err, ad1.ErrCorrupt) {
		t.Fatalf("Open corrupt image: got %v, want ad1.ErrCorrupt", err)
	}
}

func TestOpen_TruncatedFileIsRejected(t *testing.T) {
	dir := t.TempDir()
	img := build(t, `C:\Data`, []ad1gen.File{{Path: "a.txt", Data: []byte("hello")}}, 0)
	p := writeTemp(t, dir, "truncated.ad1", img[:600]) // cuts off mid-tree
	_, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err == nil {
		t.Fatal("Open truncated image: got nil error, want a failure")
	}
	// Walking (not just opening) a truncated image must also fail
	// closed, never silently report zero/partial entries as complete.
}

func TestOpen_EmptyImageEnumeratesZeroEntries(t *testing.T) {
	dir := t.TempDir()
	img := build(t, `C:\Empty`, nil, 0)
	p := writeTemp(t, dir, "empty.ad1", img)
	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var entries []ad1.Entry
	if err := c.Walk(func(e ad1.Entry) error { entries = append(entries, e); return nil }); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("got %d entries in an empty image, want 0", len(entries))
	}
}

func TestOpen_UnsupportedVersionIsRejected(t *testing.T) {
	dir := t.TempDir()
	img := build(t, `C:\Data`, []ad1gen.File{{Path: "a.txt", Data: []byte("x")}}, 0)
	for _, ver := range []uint32{0, 2, 5} {
		broken := append([]byte(nil), img...)
		binary.LittleEndian.PutUint32(broken[512+16:512+20], ver)
		p := writeTemp(t, dir, "v"+strconv.FormatUint(uint64(ver), 10)+".ad1", broken)
		_, err := ad1.Open([]string{p}, ad1.DefaultLimits)
		if !errors.Is(err, ad1.ErrUnsupportedVersion) {
			t.Fatalf("Open v%d image: got %v, want ad1.ErrUnsupportedVersion", ver, err)
		}
	}
}

func TestOpen_Version3IsSupported(t *testing.T) {
	dir := t.TempDir()
	rootName := `C:\Evidence\Triage`
	fileA := []byte("ad1 v3 root level file")
	fileB := []byte(strings.Repeat("ad1 v3 multi-chunk payload content. ", 120))
	sum5 := md5.Sum(fileA)
	sum1 := sha1.Sum(fileA)
	mod := time.Date(2025, 11, 20, 14, 30, 0, 0, time.UTC)

	files := []ad1gen.File{
		{
			Path:     "readme.txt",
			Data:     fileA,
			MD5:      hex.EncodeToString(sum5[:]),
			SHA1:     hex.EncodeToString(sum1[:]),
			Modified: mod,
		},
		{
			Path: "Windows/System32/config/sample.dat",
			Data: fileB,
		},
	}

	img, err := ad1gen.BuildVersion(3, rootName, files, 64)
	if err != nil {
		t.Fatalf("ad1gen.BuildVersion(3): %v", err)
	}

	// Verify the on-disk v3 layout directly: version == 3 and the root name
	// begins immediately at logical header offset 48 (file offset 512 + 48).
	if gotVer := binary.LittleEndian.Uint32(img[512+16 : 512+20]); gotVer != 3 {
		t.Fatalf("header version = %d, want 3", gotVer)
	}
	if gotName := string(img[512+48 : 512+48+len(rootName)]); gotName != rootName {
		t.Fatalf("v3 header name at offset 48 = %q, want %q", gotName, rootName)
	}
	// Also verify a single-entry v3 image has 48 + nameLen == firstFileOffset.
	singleImg, err := ad1gen.BuildVersion(3, rootName, []ad1gen.File{{Path: "only.txt", Data: []byte("ok")}}, 0)
	if err != nil {
		t.Fatalf("ad1gen.BuildVersion(3) single: %v", err)
	}
	firstOff := binary.LittleEndian.Uint64(singleImg[512+36 : 512+44])
	if firstOff != uint64(ad1.LogicalImageV3FixedSize+len(rootName)) {
		t.Fatalf("v3 single-entry firstFileOffset = %d, want %d (48 + nameLen)", firstOff, ad1.LogicalImageV3FixedSize+len(rootName))
	}

	p := writeTemp(t, dir, "legacy-v3.ad1", img)
	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open v3 image: %v", err)
	}
	defer c.Close()

	if c.RootName() != rootName {
		t.Errorf("RootName = %q, want %q", c.RootName(), rootName)
	}

	entries := map[string]ad1.Entry{}
	if err := c.Walk(func(e ad1.Entry) error { entries[e.Path] = e; return nil }); err != nil {
		t.Fatalf("Walk v3 image: %v", err)
	}

	for _, wantDir := range []string{"Windows", "Windows/System32", "Windows/System32/config"} {
		e, ok := entries[wantDir]
		if !ok || !e.IsDir {
			t.Errorf("expected directory %q in v3 image, got %+v (ok=%v)", wantDir, e, ok)
		}
	}

	readme, ok := entries["readme.txt"]
	if !ok || readme.IsDir {
		t.Fatalf("readme.txt missing or dir: %+v (ok=%v)", readme, ok)
	}
	if readme.SizeBytes != int64(len(fileA)) {
		t.Errorf("readme.txt size = %d, want %d", readme.SizeBytes, len(fileA))
	}
	if readme.MD5 != hex.EncodeToString(sum5[:]) || readme.SHA1 != hex.EncodeToString(sum1[:]) {
		t.Errorf("readme.txt hashes = (%q, %q), want (%q, %q)", readme.MD5, readme.SHA1, hex.EncodeToString(sum5[:]), hex.EncodeToString(sum1[:]))
	}
	if !readme.ModifiedAt.Equal(mod) {
		t.Errorf("readme.txt ModifiedAt = %v, want %v", readme.ModifiedAt, mod)
	}

	var buf bytes.Buffer
	n, err := c.Extract(readme, &buf)
	if err != nil {
		t.Fatalf("Extract readme.txt: %v", err)
	}
	if n != int64(len(fileA)) || !bytes.Equal(buf.Bytes(), fileA) {
		t.Errorf("Extract readme.txt mismatch: got %q (%d bytes)", buf.String(), n)
	}

	nested, ok := entries["Windows/System32/config/sample.dat"]
	if !ok || nested.IsDir {
		t.Fatalf("nested file missing; have: %v", keysOf(entries))
	}
	prefix, err := c.ExtractPrefix(nested, 16)
	if err != nil {
		t.Fatalf("ExtractPrefix nested: %v", err)
	}
	if !bytes.Equal(prefix, fileB[:16]) {
		t.Errorf("ExtractPrefix nested = %q, want %q", prefix, fileB[:16])
	}
	buf.Reset()
	n, err = c.Extract(nested, &buf)
	if err != nil {
		t.Fatalf("Extract nested: %v", err)
	}
	if n != int64(len(fileB)) || !bytes.Equal(buf.Bytes(), fileB) {
		t.Errorf("Extract nested mismatch: got %d bytes, want %d", n, len(fileB))
	}
}

func TestWalkAndExtract_NestedPathsAndContent(t *testing.T) {
	dir := t.TempDir()
	fileA := []byte("root level file")
	fileB := []byte(strings.Repeat("nested content, chunked across multiple zlib chunks. ", 200))
	files := []ad1gen.File{
		{Path: "top.txt", Data: fileA, Modified: time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)},
		{Path: "Users/jdoe/Documents/deep/nested.txt", Data: fileB},
	}
	img := build(t, `C:\Users\jdoe\Desktop\Data`, files, 64) // tiny chunk size forces multiple chunks for fileB
	p := writeTemp(t, dir, "sample.ad1", img)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	if c.RootName() != `C:\Users\jdoe\Desktop\Data` {
		t.Errorf("RootName = %q", c.RootName())
	}

	entries := map[string]ad1.Entry{}
	if err := c.Walk(func(e ad1.Entry) error { entries[e.Path] = e; return nil }); err != nil {
		t.Fatalf("Walk: %v", err)
	}

	wantDirs := []string{"Users", "Users/jdoe", "Users/jdoe/Documents", "Users/jdoe/Documents/deep"}
	for _, d := range wantDirs {
		e, ok := entries[d]
		if !ok || !e.IsDir {
			t.Errorf("expected directory entry %q, got %+v (ok=%v)", d, e, ok)
		}
	}

	top, ok := entries["top.txt"]
	if !ok || top.IsDir {
		t.Fatalf("top.txt entry missing or wrong: %+v (ok=%v)", top, ok)
	}
	if top.SizeBytes != int64(len(fileA)) {
		t.Errorf("top.txt size = %d, want %d", top.SizeBytes, len(fileA))
	}
	if top.ModifiedAt.IsZero() || !top.ModifiedAt.Equal(time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("top.txt modified = %v, want 2026-01-15T09:00:00Z", top.ModifiedAt)
	}
	var buf bytes.Buffer
	n, err := c.Extract(top, &buf)
	if err != nil {
		t.Fatalf("Extract top.txt: %v", err)
	}
	if n != int64(len(fileA)) || !bytes.Equal(buf.Bytes(), fileA) {
		t.Errorf("Extract top.txt content mismatch: got %q (%d bytes)", buf.String(), n)
	}

	nested, ok := entries["Users/jdoe/Documents/deep/nested.txt"]
	if !ok {
		t.Fatalf("nested.txt entry missing; have: %v", keysOf(entries))
	}
	buf.Reset()
	n, err = c.Extract(nested, &buf)
	if err != nil {
		t.Fatalf("Extract nested.txt: %v", err)
	}
	if n != int64(len(fileB)) || !bytes.Equal(buf.Bytes(), fileB) {
		t.Errorf("Extract nested.txt content mismatch: got %d bytes, want %d", n, len(fileB))
	}
}

func TestWalk_EmbeddedHashesSurfaced(t *testing.T) {
	dir := t.TempDir()
	data := []byte("hash me")
	sum5 := md5.Sum(data)
	sum1 := sha1.Sum(data)
	files := []ad1gen.File{{Path: "hashed.bin", Data: data, MD5: hex.EncodeToString(sum5[:]), SHA1: hex.EncodeToString(sum1[:])}}
	img := build(t, `C:\Data`, files, 0)
	p := writeTemp(t, dir, "hashed.ad1", img)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var got ad1.Entry
	if err := c.Walk(func(e ad1.Entry) error {
		if e.Path == "hashed.bin" {
			got = e
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if got.MD5 != hex.EncodeToString(sum5[:]) {
		t.Errorf("MD5 = %q, want %q", got.MD5, hex.EncodeToString(sum5[:]))
	}
	if got.SHA1 != hex.EncodeToString(sum1[:]) {
		t.Errorf("SHA1 = %q, want %q", got.SHA1, hex.EncodeToString(sum1[:]))
	}
}

func TestWalk_RawSizeFallbackWhenNoFileSizeMeta(t *testing.T) {
	dir := t.TempDir()
	data := []byte("twelve bytes")
	files := []ad1gen.File{{Path: "nometa.bin", Data: data, NoMetaAtAll: true}}
	img := build(t, `C:\Data`, files, 0)
	p := writeTemp(t, dir, "nometa.ad1", img)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var got ad1.Entry
	if err := c.Walk(func(e ad1.Entry) error {
		if e.Path == "nometa.bin" {
			got = e
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if got.SizeBytes != int64(len(data)) {
		t.Errorf("SizeBytes = %d, want %d (fallback to raw FileEntry.size)", got.SizeBytes, len(data))
	}
}

func TestOpen_SegmentedImageMissingSegmentsIsRejected(t *testing.T) {
	// Build a genuinely segmented image (declares segment_count=2) but
	// only provide the first segment -- must fail closed, not silently
	// enumerate whatever fits in segment 1.
	dir := t.TempDir()
	img := build(t, `C:\Data`, []ad1gen.File{{Path: "a.txt", Data: []byte("x")}}, 0)
	broken := append([]byte(nil), img...)
	// segment_count field is at offset 28 within the 512-byte segment header.
	broken[28] = 2
	p := writeTemp(t, dir, "seg1.ad1", broken)
	_, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if !errors.Is(err, ad1.ErrSegmentsMissing) {
		t.Fatalf("Open under-segmented image: got %v, want ad1.ErrSegmentsMissing", err)
	}
}

func TestOpen_TooManySegmentsRejected(t *testing.T) {
	dir := t.TempDir()
	img := build(t, `C:\Data`, []ad1gen.File{{Path: "a.txt", Data: []byte("x")}}, 0)
	p := writeTemp(t, dir, "one.ad1", img)
	limits := ad1.DefaultLimits
	limits.MaxSegments = 0
	_, err := ad1.Open([]string{p}, limits)
	if !errors.Is(err, ad1.ErrLimitExceeded) {
		t.Fatalf("Open with MaxSegments=0: got %v, want ad1.ErrLimitExceeded", err)
	}
}

func TestWalk_MaxEntriesLimitStopsUnboundedTraversal(t *testing.T) {
	// A handful of files with a MaxEntries cap smaller than the tree
	// (including its directory entries) must fail closed with
	// ad1.ErrLimitExceeded, never partially enumerate and call it done.
	dir := t.TempDir()
	var files []ad1gen.File
	for i := 0; i < 20; i++ {
		files = append(files, ad1gen.File{Path: "d" + strconv.Itoa(i) + "/f.txt", Data: []byte("x")})
	}
	img := build(t, `C:\Data`, files, 0)
	p := writeTemp(t, dir, "many.ad1", img)

	limits := ad1.DefaultLimits
	limits.MaxEntries = 5
	c, err := ad1.Open([]string{p}, limits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	err = c.Walk(func(e ad1.Entry) error { return nil })
	if !errors.Is(err, ad1.ErrLimitExceeded) {
		t.Fatalf("Walk with MaxEntries=5 over 40 entries: got %v, want ad1.ErrLimitExceeded", err)
	}
}

func TestExtract_PerFileLimitCapsDecompressedOutput(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("A"), 10_000)
	files := []ad1gen.File{{Path: "big.bin", Data: data}}
	img := build(t, `C:\Data`, files, 1024)
	p := writeTemp(t, dir, "big.ad1", img)

	limits := ad1.DefaultLimits
	limits.MaxFileBytes = 1000 // much smaller than the real 10,000-byte file
	c, err := ad1.Open([]string{p}, limits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var entry ad1.Entry
	if err := c.Walk(func(e ad1.Entry) error {
		if e.Path == "big.bin" {
			entry = e
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}

	var buf bytes.Buffer
	_, err = c.Extract(entry, &buf)
	if !errors.Is(err, ad1.ErrLimitExceeded) {
		t.Fatalf("Extract over MaxFileBytes: got %v, want ad1.ErrLimitExceeded", err)
	}
}

func TestWalk_DeletedEntriesAreNotSilentlyDropped(t *testing.T) {
	dir := t.TempDir()
	files := []ad1gen.File{{Path: "recovered.txt", Data: []byte("recovered content")}}
	img := build(t, `C:\Data`, files, 0)
	// Patch the entry's type field (File=0) to Deleted=2. The single
	// top-level entry's fixed header starts right after the
	// LogicalImageHeader; `type` is at header-offset 40.
	broken := append([]byte(nil), img...)
	nameLen := len(`C:\Data`)
	entryStart := 512 + ad1.LogicalImageFixedSize + nameLen
	if broken[entryStart+40] != 0 {
		t.Fatalf("test setup assumption wrong: entry type byte wasn't 0 (File)")
	}
	broken[entryStart+40] = byte(ad1.EntryTypeDeleted)
	p := writeTemp(t, dir, "deleted.ad1", broken)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	found := false
	if err := c.Walk(func(e ad1.Entry) error {
		if e.Path == "recovered.txt" {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if !found {
		t.Error("an EntryTypeDeleted entry was silently dropped from the walk -- deleted-file recovery content must remain visible, never hidden")
	}
}

func TestWalk_PathTraversalNameIsRejected(t *testing.T) {
	dir := t.TempDir()
	files := []ad1gen.File{{Path: "innocuous.txt", Data: []byte("x")}}
	img := build(t, `C:\Data`, files, 0)

	// Overwrite the entry's name field with a path-traversal attempt of
	// the SAME byte length as the original name (so no other offset in
	// the image shifts) -- everything about the tree stays structurally
	// valid, only the name field's bytes change.
	name := "innocuous.txt"
	broken := append([]byte(nil), img...)
	nameLen := len(`C:\Data`)
	entryStart := 512 + ad1.LogicalImageFixedSize + nameLen
	nameFieldStart := entryStart + ad1.FileEntryFixedSize
	traversal := []byte("../../../../a")
	if len(traversal) != len(name) {
		t.Fatalf("test setup: traversal payload length %d != name length %d", len(traversal), len(name))
	}
	copy(broken[nameFieldStart:nameFieldStart+len(name)], traversal)
	p := writeTemp(t, dir, "traversal.ad1", broken)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	err = c.Walk(func(e ad1.Entry) error { return nil })
	if !errors.Is(err, ad1.ErrCorrupt) {
		t.Fatalf("Walk with a path-traversal entry name: got %v, want ad1.ErrCorrupt (must fail closed, never silently accept)", err)
	}
}

func TestWalk_CustomContentRootVolumeNameIsNormalized(t *testing.T) {
	dir := t.TempDir()
	// Placeholder root directory name of exact length 17 matching `C:\:NONAME [NTFS]`.
	const placeholder = "VOLROOT_17_BYTES_"
	const volRoot = `C:\:NONAME [NTFS]`
	if len(placeholder) != len(volRoot) {
		t.Fatalf("test setup: len(%q)=%d != len(%q)=%d", placeholder, len(placeholder), volRoot, len(volRoot))
	}
	img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
		{Path: placeholder + "/Users/alice/report.txt", Data: []byte("hello")},
	}, 0)
	if err != nil {
		t.Fatalf("ad1gen.BuildVersion: %v", err)
	}
	patched := append([]byte(nil), img...)
	idx := bytes.Index(patched, []byte(placeholder))
	if idx < 0 {
		t.Fatalf("test setup: placeholder %q not found in built image", placeholder)
	}
	copy(patched[idx:idx+len(placeholder)], volRoot)
	p := writeTemp(t, dir, "custom_content_v3.ad1", patched)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var gotPaths []string
	if err := c.Walk(func(e ad1.Entry) error {
		gotPaths = append(gotPaths, e.Path)
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	want := "C/Users/alice/report.txt"
	found := false
	for _, gp := range gotPaths {
		if gp == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected normalized path %q in Walk output, got %v", want, gotPaths)
	}
}

func TestWalk_CustomContentNestedVolumeNameIsNormalized(t *testing.T) {
	dir := t.TempDir()
	const placeholder = "VOLROOT_17_BYTES_"
	const volRoot = `C:\:NONAME [NTFS]`
	const payload = "sam-hive-bytes"
	img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
		{Path: "Image/" + placeholder + "/Windows/System32/config/SAM", Data: []byte(payload)},
	}, 0)
	if err != nil {
		t.Fatalf("ad1gen.BuildVersion: %v", err)
	}
	patched := append([]byte(nil), img...)
	idx := bytes.Index(patched, []byte(placeholder))
	if idx < 0 {
		t.Fatalf("test setup: placeholder %q not found in built image", placeholder)
	}
	copy(patched[idx:idx+len(placeholder)], volRoot)
	p := writeTemp(t, dir, "custom_content_nested.ad1", patched)

	c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer c.Close()

	var samEntry ad1.Entry
	found := false
	if err := c.Walk(func(e ad1.Entry) error {
		if e.Path == "Image/C/Windows/System32/config/SAM" {
			samEntry = e
			found = true
		}
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if !found {
		t.Fatal("expected normalized path Image/C/Windows/System32/config/SAM in Walk output")
	}
	var buf bytes.Buffer
	if _, err := c.Extract(samEntry, &buf); err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if buf.String() != payload {
		t.Errorf("extracted payload = %q, want %q", buf.String(), payload)
	}
}

func TestWalk_CustomContentVolumeRejectsTraversalAndNonVolumeNames(t *testing.T) {
	for _, bad := range []struct {
		name string
		raw  string
	}{
		{"traversal_in_label", `C:\:.. [NTFS]    `},
		{"extra_slash", `C:\:a/b [NTFS]   `},
		{"unknown_suffix", `C:\:evil_folder  `},
		{"nul_in_label", "C:\\:a\x00 [NTFS]    "},
	} {
		t.Run(bad.name, func(t *testing.T) {
			dir := t.TempDir()
			placeholder := strings.Repeat("X", len(bad.raw))
			img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
				{Path: "Image/" + placeholder + "/file.txt", Data: []byte("x")},
			}, 0)
			if err != nil {
				t.Fatalf("ad1gen.BuildVersion: %v", err)
			}
			patched := append([]byte(nil), img...)
			idx := bytes.Index(patched, []byte(placeholder))
			if idx < 0 {
				t.Fatalf("placeholder not found")
			}
			copy(patched[idx:idx+len(placeholder)], bad.raw)
			p := writeTemp(t, dir, bad.name+".ad1", patched)

			c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer c.Close()

			err = c.Walk(func(e ad1.Entry) error { return nil })
			if !errors.Is(err, ad1.ErrCorrupt) {
				t.Fatalf("Walk(%q): got %v, want ad1.ErrCorrupt", bad.raw, err)
			}
		})
	}
}

func TestWalk_CustomContentPhysicalDrivePartitionRootsAreNormalized(t *testing.T) {
	cases := []struct {
		name     string
		rawRoot  string
		wantRoot string
	}{
		{
			name:     "partition2_noname_ntfs",
			rawRoot:  `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:NONAME [NTFS]`,
			wantRoot: "PHYSICALDRIVE0_Partition_2_NONAME",
		},
		{
			name:     "partition3_data_ntfs",
			rawRoot:  `\\.\PHYSICALDRIVE0:Partition 3 [512MB]:Data [NTFS]`,
			wantRoot: "PHYSICALDRIVE0_Partition_3_Data",
		},
		{
			name:     "partition1_spaced_label_fat32",
			rawRoot:  `\\.\PhysicalDrive1:Partition 1 [100MB]:System Reserved [FAT32]`,
			wantRoot: "PHYSICALDRIVE1_Partition_1_System_Reserved",
		},
		{
			name:     "partition_only_no_label",
			rawRoot:  `\\.\PHYSICALDRIVE2:Partition 4 [2048MB]`,
			wantRoot: "PHYSICALDRIVE2_Partition_4",
		},
		{
			name:     "partition_empty_label_with_fs",
			rawRoot:  `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:[NTFS]`,
			wantRoot: "PHYSICALDRIVE0_Partition_2",
		},
		{
			name:     "drive_only",
			rawRoot:  `\\.\PHYSICALDRIVE0`,
			wantRoot: "PHYSICALDRIVE0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			placeholder := strings.Repeat("P", len(tc.rawRoot))
			const payload = "synthetic-evidence-bytes"
			img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
				{Path: placeholder + "/Windows/System32/Tasks/UpdateTask", Data: []byte(payload)},
			}, 0)
			if err != nil {
				t.Fatalf("ad1gen.BuildVersion: %v", err)
			}
			patched := append([]byte(nil), img...)
			idx := bytes.Index(patched, []byte(placeholder))
			if idx < 0 {
				t.Fatalf("placeholder not found")
			}
			copy(patched[idx:idx+len(placeholder)], tc.rawRoot)
			p := writeTemp(t, dir, tc.name+".ad1", patched)

			c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer c.Close()

			wantPath := tc.wantRoot + "/Windows/System32/Tasks/UpdateTask"
			var matched ad1.Entry
			var gotPaths []string
			found := false
			if err := c.Walk(func(e ad1.Entry) error {
				gotPaths = append(gotPaths, e.Path)
				if e.Path == wantPath {
					matched = e
					found = true
				}
				return nil
			}); err != nil {
				t.Fatalf("Walk(%q): %v", tc.rawRoot, err)
			}
			if !found {
				t.Fatalf("expected normalized path %q, got %v", wantPath, gotPaths)
			}
			var buf bytes.Buffer
			if _, err := c.Extract(matched, &buf); err != nil {
				t.Fatalf("Extract: %v", err)
			}
			if buf.String() != payload {
				t.Errorf("extracted payload = %q, want %q", buf.String(), payload)
			}
		})
	}
}

func TestWalk_CustomContentPhysicalDriveRejectsUnsafeNames(t *testing.T) {
	for _, bad := range []struct {
		name      string
		rawDir    string
		childFile string
	}{
		{"traversal_in_label", `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:.. [NTFS]`, "ok.txt"},
		{"slash_in_label", `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:a/b [NTFS]`, "ok.txt"},
		{"backslash_in_label", `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:a\b [NTFS]`, "ok.txt"},
		{"nul_in_label", "\\\\.\\PHYSICALDRIVE0:Partition 2 [40095MB]:a\x00 [NTFS]", "ok.txt"},
		{"unknown_fs_tag", `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:Data [EVIL]`, "ok.txt"},
		{"non_physicaldrive_device", `\\.\COM1:Partition 1 [10MB]:Data [NTFS]`, "ok.txt"},
		{"missing_drive_number", `\\.\PHYSICALDRIVE:Partition 1 [10MB]:Data [NTFS]`, "ok.txt"},
		{"extra_colon_segment", `\\.\PHYSICALDRIVE0:Partition 1 [10MB]:Data [NTFS]:extra`, "ok.txt"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			dir := t.TempDir()
			placeholder := strings.Repeat("Q", len(bad.rawDir))
			img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
				{Path: placeholder + "/" + bad.childFile, Data: []byte("x")},
			}, 0)
			if err != nil {
				t.Fatalf("ad1gen.BuildVersion: %v", err)
			}
			patched := append([]byte(nil), img...)
			idx := bytes.Index(patched, []byte(placeholder))
			if idx < 0 {
				t.Fatalf("placeholder not found")
			}
			copy(patched[idx:idx+len(placeholder)], bad.rawDir)
			p := writeTemp(t, dir, bad.name+".ad1", patched)

			c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer c.Close()

			err = c.Walk(func(e ad1.Entry) error { return nil })
			if !errors.Is(err, ad1.ErrCorrupt) {
				t.Fatalf("Walk(%q): got %v, want ad1.ErrCorrupt", bad.rawDir, err)
			}
		})
	}

	// Child filenames containing slashes must still be rejected even beneath a
	// valid normalized physical-drive root.
	t.Run("slash_in_child_filename_rejected", func(t *testing.T) {
		dir := t.TempDir()
		rawRoot := `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:NONAME [NTFS]`
		rootPlaceholder := strings.Repeat("R", len(rawRoot))
		childPlaceholder := "CHILD_10_X"
		badChild := "bad\\ev.txt"
		img, err := ad1gen.BuildVersion(3, "Custom Content Image([Multi])", []ad1gen.File{
			{Path: rootPlaceholder + "/" + childPlaceholder, Data: []byte("x")},
		}, 0)
		if err != nil {
			t.Fatalf("ad1gen.BuildVersion: %v", err)
		}
		patched := append([]byte(nil), img...)
		rIdx := bytes.Index(patched, []byte(rootPlaceholder))
		copy(patched[rIdx:rIdx+len(rootPlaceholder)], rawRoot)
		cIdx := bytes.Index(patched, []byte(childPlaceholder))
		copy(patched[cIdx:cIdx+len(childPlaceholder)], badChild)
		p := writeTemp(t, dir, "bad_child.ad1", patched)

		c, err := ad1.Open([]string{p}, ad1.DefaultLimits)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer c.Close()

		err = c.Walk(func(e ad1.Entry) error { return nil })
		if !errors.Is(err, ad1.ErrCorrupt) {
			t.Fatalf("Walk with backslash in child filename: got %v, want ad1.ErrCorrupt", err)
		}
	})
}

func TestOpen_NoSegmentsIsRejected(t *testing.T) {
	_, err := ad1.Open(nil, ad1.DefaultLimits)
	if err == nil {
		t.Fatal("Open with no segment paths: got nil error")
	}
}

func keysOf(m map[string]ad1.Entry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
