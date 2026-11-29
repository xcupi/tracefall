package memory

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The synthetic kernel image below is built from fixed field values so the
// test computes its expectations from the fixture, not from the production
// code that parses it.
const (
	testGUIDData1 uint32 = 0x3A4B5C6D
	testGUIDData2 uint16 = 0x7E8F
	testGUIDData3 uint16 = 0x9012
	// testGUIDString is the 32-character upper-case hex form Volatility uses
	// in an ISF file name: data1, data2, data3 then the eight trailing bytes.
	testGUIDString = "3A4B5C6D7E8F90123456789ABCDEF012"
	testPDBName    = "ntkrnlmp.pdb"
)

var testGUIDData4 = [8]byte{0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x12}

type rsdsFixture struct {
	name string
	age  uint32
	at   int
	guid [16]byte
}

func fixtureGUID() [16]byte {
	var g [16]byte
	binary.LittleEndian.PutUint32(g[0:], testGUIDData1)
	binary.LittleEndian.PutUint16(g[4:], testGUIDData2)
	binary.LittleEndian.PutUint16(g[6:], testGUIDData3)
	copy(g[8:], testGUIDData4[:])
	return g
}

func le16At(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
func le32At(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }

func writeRSDSAt(b []byte, f rsdsFixture) {
	copy(b[f.at:], "RSDS")
	copy(b[f.at+4:], f.guid[:])
	le32At(b, f.at+20, f.age)
	copy(b[f.at+24:], f.name)
	b[f.at+24+len(f.name)] = 0
}

// buildKernelPE lays out a minimal but structurally valid PE32+ image whose
// debug directory (data directory 6) is a CodeView entry pointing at each
// RSDS record. Section virtual addresses and raw offsets coincide, as they do
// for a loaded kernel image in a raw physical dump.
func buildKernelPE(t *testing.T, records []rsdsFixture) []byte {
	return buildKernelPEAt(t, 0, records)
}

// buildKernelPEAt places the image at peAt so a test can exercise the record's
// physical offset not being page-aligned (the normal case: an RSDS record sits
// inside a section, not at a page boundary).
func buildKernelPEAt(t *testing.T, peAt int, records []rsdsFixture) []byte {
	t.Helper()
	const (
		lfanew   = 0x80
		optSize  = 0xF0
		sectOff  = lfanew + 24 + optSize
		sectRaw  = 0x1000
		imgSize  = 0x3000
		debugRVA = 0x1000
	)
	b := make([]byte, peAt+imgSize)
	copy(b[peAt:], "MZ")
	le32At(b, peAt+0x3c, lfanew)
	copy(b[peAt+lfanew:], "PE\x00\x00")
	le16At(b, peAt+lfanew+4, 0x8664)   // IMAGE_FILE_MACHINE_AMD64
	le16At(b, peAt+lfanew+6, 1)        // NumberOfSections
	le16At(b, peAt+lfanew+20, optSize) // SizeOfOptionalHeader
	le16At(b, peAt+lfanew+22, 0x0022)  // executable, large address aware
	opt := peAt + lfanew + 24
	le16At(b, opt, 0x20b)      // PE32+
	le32At(b, opt+56, imgSize) // SizeOfImage
	le32At(b, opt+108, 16)     // NumberOfRvaAndSizes
	dd := opt + 112 + 6*8      // debug directory entry
	le32At(b, dd, debugRVA)
	le32At(b, dd+4, uint32(28*len(records)))
	copy(b[peAt+sectOff:], ".rdata")
	le32At(b, peAt+sectOff+8, imgSize)  // VirtualSize
	le32At(b, peAt+sectOff+12, 0x1000)  // VirtualAddress
	le32At(b, peAt+sectOff+16, imgSize) // SizeOfRawData
	le32At(b, peAt+sectOff+20, 0x1000)  // PointerToRawData
	for i, r := range records {
		e := peAt + debugRVA + i*28
		if e+28 > len(b) {
			t.Fatalf("debug entry %d does not fit in the image", i)
		}
		le32At(b, e+12, 2) // IMAGE_DEBUG_TYPE_CODEVIEW
		le32At(b, e+16, uint32(24+len(r.name)+1))
		le32At(b, e+20, uint32(r.at-peAt)) // AddressOfRawData (RVA)
		le32At(b, e+24, uint32(r.at-peAt)) // PointerToRawData
	}
	for _, r := range records {
		if r.at+24+len(r.name)+1 > len(b) {
			t.Fatalf("record at %#x does not fit in the image", r.at)
		}
		writeRSDSAt(b, r)
	}
	return b
}

func testKernelRecord(name string, age uint32, at int) rsdsFixture {
	return rsdsFixture{name: name, age: age, at: at, guid: fixtureGUID()}
}

func findCandidate(t *testing.T, cands []KernelPDB, name string) KernelPDB {
	t.Helper()
	for _, c := range cands {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no candidate for %s in %+v", name, cands)
	return KernelPDB{}
}

func TestLocateKernelPDB_FindsTheRecordInsideAPEDebugDirectory(t *testing.T) {
	at := 0x2000
	img := buildKernelPE(t, []rsdsFixture{testKernelRecord(testPDBName, 1, at)})

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: int64(len(img))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %+v, want exactly one", cands)
	}
	c := cands[0]
	if c.Name != testPDBName {
		t.Errorf("name = %q, want %q", c.Name, testPDBName)
	}
	wantGUID := fmt.Sprintf("%08X%04X%04X%s", testGUIDData1, testGUIDData2, testGUIDData3, strings.ToUpper(fmt.Sprintf("%X", testGUIDData4)))
	if c.GUID != wantGUID {
		t.Errorf("guid = %q, want %q", c.GUID, wantGUID)
	}
	if c.Age != 1 {
		t.Errorf("age = %d, want 1", c.Age)
	}
	wantKey := testPDBName + "/" + wantGUID + "1"
	if c.Key != wantKey {
		t.Errorf("isf key = %q, want %q", c.Key, wantKey)
	}
	if c.Occurrences != 1 || c.Offset != int64(at) {
		t.Errorf("occurrences/offset = %d/%#x, want 1/%#x", c.Occurrences, c.Offset, at)
	}
	if c.Unvalidated {
		t.Errorf("a record referenced by a PE debug directory must be validated: %+v", c)
	}
	if c.Validation != "pe_debug_directory" {
		t.Errorf("validation = %q, want pe_debug_directory", c.Validation)
	}
	if c.PEImageOffset != 0 || c.DebugDirectoryOffset != 0x1000 {
		t.Errorf("pe/debug offsets = %#x/%#x, want 0/0x1000", c.PEImageOffset, c.DebugDirectoryOffset)
	}
}

// TestLocateKernelPDB_FindsAPEHeaderWhenTheRecordIsNotPageAligned covers the
// ordinary case: an RSDS record lives inside a section, so its offset is not a
// multiple of 4 KiB. A PE search that stepped on offsets relative to its read
// block instead of absolute page boundaries found nothing here (it was the
// real evidence that exposed it).
func TestLocateKernelPDB_FindsAPEHeaderWhenTheRecordIsNotPageAligned(t *testing.T) {
	const peAt = 0x234000
	at := peAt + 0x2010
	img := buildKernelPEAt(t, peAt, []rsdsFixture{testKernelRecord(testPDBName, 1, at)})

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: int64(len(img))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %+v, want one", cands)
	}
	c := cands[0]
	if c.Unvalidated || c.Validation != "pe_debug_directory" {
		t.Fatalf("record at %#x was not corroborated by the PE at %#x: %+v", at, peAt, c)
	}
	if c.PEImageOffset != peAt || c.DebugDirectoryOffset != peAt+0x1000 {
		t.Errorf("pe/debug offsets = %#x/%#x, want %#x/%#x", c.PEImageOffset, c.DebugDirectoryOffset, peAt, peAt+0x1000)
	}
}

func TestLocateKernelPDB_FlagsAStrayRSDSRecordAsUnvalidated(t *testing.T) {
	img := make([]byte, 0x10000)
	writeRSDSAt(img, testKernelRecord("ntoskrnl.pdb", 2, 0x8000))

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: int64(len(img))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %+v, want one", cands)
	}
	c := cands[0]
	if c.Name != "ntoskrnl.pdb" || c.Age != 2 {
		t.Errorf("candidate = %+v", c)
	}
	if !c.Unvalidated {
		t.Error("an RSDS record with no PE header anywhere near it must be marked unvalidated")
	}
	if c.Validation != "none" {
		t.Errorf("validation = %q, want none", c.Validation)
	}
}

func TestLocateKernelPDB_CountsEveryOccurrenceAndSamplesOffsets(t *testing.T) {
	img := make([]byte, 0x4000)
	writeRSDSAt(img, testKernelRecord(testPDBName, 1, 0x100))
	writeRSDSAt(img, testKernelRecord(testPDBName, 1, 0x2000))

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: int64(len(img))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %+v, want one de-duplicated candidate", cands)
	}
	c := cands[0]
	if c.Occurrences != 2 {
		t.Errorf("occurrences = %d, want 2", c.Occurrences)
	}
	if len(c.Offsets) != 2 || c.Offsets[0] != 0x100 || c.Offsets[1] != 0x2000 {
		t.Errorf("offsets = %#x, want [0x100 0x2000]", c.Offsets)
	}
	if c.Offset != 0x100 {
		t.Errorf("first offset = %#x, want 0x100", c.Offset)
	}
}

func TestLocateKernelPDB_IgnoresOtherModulesAndNormalisesNameCase(t *testing.T) {
	img := make([]byte, 0x4000)
	writeRSDSAt(img, rsdsFixture{name: "kernel32.pdb", age: 1, at: 0x100, guid: fixtureGUID()})
	writeRSDSAt(img, rsdsFixture{name: "ntkrnlmp.pdb", age: 1, at: 0x1000, guid: fixtureGUID()})
	writeRSDSAt(img, rsdsFixture{name: "NTOSKRNL.PDB", age: 3, at: 0x2000, guid: fixtureGUID()})
	writeRSDSAt(img, rsdsFixture{name: "ntkrnlmp.pdb.bak", age: 1, at: 0x3000, guid: fixtureGUID()})

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: int64(len(img))}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 2 {
		t.Fatalf("candidates = %+v, want the two kernel PDBs", cands)
	}
	if c := findCandidate(t, cands, "ntoskrnl.pdb"); c.Age != 3 {
		t.Errorf("ntoskrnl candidate = %+v", c)
	}
}

func TestLocateKernelPDB_OnlyReadsTheGivenExtents(t *testing.T) {
	img := make([]byte, 0x4000)
	writeRSDSAt(img, testKernelRecord(testPDBName, 1, 0x180))
	writeRSDSAt(img, testKernelRecord("ntkrnlpa.pdb", 5, 0x3000))

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{{Off: 0, Len: 0x1000}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].Name != testPDBName {
		t.Fatalf("candidates = %+v, want only the record inside the extent", cands)
	}
}

func TestLocateKernelPDB_MergesOverlappingExtentsWithoutDoubleCounting(t *testing.T) {
	img := make([]byte, 0x1000)
	writeRSDSAt(img, testKernelRecord(testPDBName, 1, 0x200))

	cands, err := LocateKernelPDB(bytesReaderAt(img), []Extent{
		{Off: 0x100, Len: 0x300},
		{Off: 0x0, Len: 0x200},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || cands[0].Occurrences != 1 {
		t.Fatalf("candidates = %+v, want one occurrence", cands)
	}
}

func TestLocateKernelPDB_ReportsReadFailures(t *testing.T) {
	_, err := LocateKernelPDB(failingReaderAt{}, []Extent{{Off: 0, Len: 0x1000}})
	if err == nil {
		t.Fatal("a read failure must be reported, not treated as a clean image with no record")
	}
}

func TestLocateKernelPDB_NoExtentsMeansNothingIsRead(t *testing.T) {
	cands, err := LocateKernelPDB(bytesReaderAt(make([]byte, 16)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("candidates = %+v, want none", cands)
	}
}

func bytesReaderAt(b []byte) io.ReaderAt { return strings.NewReader(string(b)) }

type failingReaderAt struct{}

func (failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	return 0, errors.New("synthetic read failure")
}

// ---- SymbolAvailable -------------------------------------------------------

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testKernelPDB() KernelPDB {
	return KernelPDB{
		Name: testPDBName,
		GUID: testGUIDString,
		Age:  1,
		Key:  testPDBName + "/" + testGUIDString + "1",
	}
}

func TestSymbolAvailable_FindsTheInstalledISFUnderWindows(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Join(dir, "windows", testPDBName, testGUIDString+"1.json.xz")
	writeFile(t, want)

	got, ok := SymbolAvailable([]string{dir}, testKernelPDB())
	if !ok || got != want {
		t.Fatalf("SymbolAvailable = %q/%v, want %q/true", got, ok, want)
	}
}

func TestSymbolAvailable_AcceptsPlainJSONAndTheHyphenatedName(t *testing.T) {
	k := testKernelPDB()
	for _, name := range []string{testGUIDString + "1.json", testGUIDString + "-1.json.xz"} {
		dir := t.TempDir()
		want := filepath.Join(dir, "windows", testPDBName, name)
		writeFile(t, want)
		if got, ok := SymbolAvailable([]string{dir}, k); !ok || got != want {
			t.Errorf("%s: SymbolAvailable = %q/%v, want %q/true", name, got, ok, want)
		}
	}
}

func TestSymbolAvailable_AcceptsADirectoryThatIsItselfTheWindowsDirectory(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Join(dir, testPDBName, testGUIDString+"1.json.xz")
	writeFile(t, want)

	if got, ok := SymbolAvailable([]string{dir}, testKernelPDB()); !ok || got != want {
		t.Fatalf("SymbolAvailable = %q/%v, want %q/true", got, ok, want)
	}
}

func TestSymbolAvailable_FindsTheISFInsideAZipSymbolPack(t *testing.T) {
	dir := t.TempDir()
	pack := filepath.Join(dir, "windows.zip")
	f, err := os.Create(pack)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("windows/" + testPDBName + "/" + testGUIDString + "1.json.xz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	got, ok := SymbolAvailable([]string{dir}, testKernelPDB())
	if !ok || !strings.HasPrefix(got, pack+"!windows/"+testPDBName+"/") {
		t.Fatalf("SymbolAvailable = %q/%v, want the entry inside %s", got, ok, pack)
	}
}

func TestSymbolAvailable_ReportsAbsenceForAnotherBuild(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "windows", testPDBName, "00000000000000000000000000000000-1.json.xz"))

	other := testKernelPDB()
	if got, ok := SymbolAvailable([]string{dir}, other); ok {
		t.Fatalf("SymbolAvailable found %q for a build it does not contain", got)
	}
	if got, ok := SymbolAvailable(nil, other); ok {
		t.Fatalf("SymbolAvailable found %q with no symbol directories", got)
	}
}

// ---- Identification error messages ----------------------------------------

// fakeSymbolVol is a stand-in for vol whose windows.info always fails the way
// Volatility does when the kernel layer cannot be built.
const fakeSymbolVol = `#!/bin/sh
if [ "$1" = "-h" ]; then
  echo "Volatility 3 Framework 2.99.0"
  echo "    windows.info.Info"
  exit 0
fi
echo "Unable to validate the plugin requirements: ['plugins.Info.kernel.layer_name', 'plugins.Info.kernel.symbol_table_name']" >&2
exit 1
`

func symbolRunner(t *testing.T, symbolDirs []string) *Runner {
	t.Helper()
	vol := filepath.Join(t.TempDir(), "vol")
	if err := os.WriteFile(vol, []byte(fakeSymbolVol), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := NewRunner(Config{Vol: vol, SymbolDirs: symbolDirs, CacheDir: t.TempDir(), Timeout: 30 * time.Second, AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func writeTempImage(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mem.raw")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIdentify_SymbolFailureNamesTheMissingPDBAndHowToConvertIt(t *testing.T) {
	img := writeTempImage(t, buildKernelPE(t, []rsdsFixture{testKernelRecord(testPDBName, 1, 0x2000)}))
	dir := t.TempDir()
	r := symbolRunner(t, []string{dir})

	_, err := Identify(context.Background(), r, img)
	if err == nil {
		t.Fatal("Identify succeeded against a fake vol that always fails")
	}
	if !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	msg := err.Error()
	for _, want := range []string{testPDBName, testGUIDString, "age 1", "TRACEFALL_VOLATILITY_SYMBOLS", "memory-symbols convert"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message does not mention %q: %s", want, msg)
		}
	}
	if !strings.Contains(msg, dir) {
		t.Errorf("message does not say where the symbols were looked for: %s", msg)
	}
}

func TestIdentify_SymbolFailureWithNoPDBRecordSaysItIsProbablyNotWindows(t *testing.T) {
	img := writeTempImage(t, make([]byte, 0x4000))
	r := symbolRunner(t, []string{t.TempDir()})

	_, err := Identify(context.Background(), r, img)
	if err == nil || !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "no kernel PDB record") {
		t.Errorf("message does not say no kernel PDB record was found: %s", msg)
	}
	if !strings.Contains(msg, "not a supported Windows memory image") {
		t.Errorf("message does not name the other explanation (not a Windows image): %s", msg)
	}
}

func TestIdentify_SymbolFailureSaysWhenTheTableIsActuallyInstalled(t *testing.T) {
	img := writeTempImage(t, buildKernelPE(t, []rsdsFixture{testKernelRecord(testPDBName, 1, 0x2000)}))
	dir := t.TempDir()
	isf := filepath.Join(dir, "windows", testPDBName, testGUIDString+"1.json.xz")
	writeFile(t, isf)
	r := symbolRunner(t, []string{dir})

	_, err := Identify(context.Background(), r, img)
	if err == nil || !errors.Is(err, ErrSymbols) {
		t.Fatalf("err = %v, want ErrSymbols", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, isf) {
		t.Errorf("message does not name the installed table it found: %s", msg)
	}
	if strings.Contains(msg, "are not installed in TRACEFALL_VOLATILITY_SYMBOLS") {
		t.Errorf("message claims symbols are missing even though they are installed: %s", msg)
	}
}

// TestLocateKernelPDBFile_ScansOnlyTheRequestedPrefix pins what the CLI and
// the diagnosis scan: a bounded prefix of a file, with the byte count reported
// so a partial scan is never presented as a complete one.
func TestLocateKernelPDBFile_ScansOnlyTheRequestedPrefix(t *testing.T) {
	img := buildKernelPE(t, []rsdsFixture{testKernelRecord(testPDBName, 1, 0x2000)})
	p := writeTempImage(t, img)

	cands, scanned, err := LocateKernelPDBFile(p, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 0 {
		t.Fatalf("candidates = %+v, want none in the scanned prefix", cands)
	}
	if scanned != 0x1000 {
		t.Errorf("scanned = %#x, want 0x1000", scanned)
	}
	cands, scanned, err = LocateKernelPDBFile(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 1 || scanned != int64(len(img)) {
		t.Fatalf("candidates/scanned = %+v/%d, want one/%d", cands, scanned, len(img))
	}
}

// The JSON shape the CLI promise is checked here so a tag change cannot
// silently rename a field an operator scripts against.
func TestKernelPDB_JSONFieldNames(t *testing.T) {
	b, err := json.Marshal(testKernelPDB())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"pdb_name", "guid", "age", "isf_key", "occurrences", "offset", "offsets", "unvalidated"} {
		if _, ok := m[k]; !ok {
			t.Errorf("JSON lacks %q: %s", k, b)
		}
	}
}
