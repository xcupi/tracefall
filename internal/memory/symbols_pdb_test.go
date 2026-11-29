package memory

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A PDB 7.00 (MSF) file carries its own symbol identity: the info stream
// (stream 1) holds a version, a signature, the age and the 16-byte GUID. That
// pair is what Volatility keys an ISF table by, so the converter must read it
// from the file instead of guessing it from an argument or a file name.
//
// These tests build that structure byte by byte; they never download a PDB.

const testPDBPageSize = 512

func pdbGUIDBytes(t *testing.T, guidHex string) []byte {
	t.Helper()
	if len(guidHex) != 32 {
		t.Fatalf("test GUID %q is not 32 hex characters", guidHex)
	}
	raw, err := hex.DecodeString(guidHex)
	if err != nil {
		t.Fatalf("test GUID %q: %v", guidHex, err)
	}
	// On disk a GUID is three little-endian fields followed by eight bytes;
	// formatGUID renders it back to the canonical 32 upper-case characters.
	g := make([]byte, 16)
	binary.LittleEndian.PutUint32(g[0:], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(g[4:], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(g[6:], binary.BigEndian.Uint16(raw[6:8]))
	copy(g[8:], raw[8:])
	return g
}

// syntheticPDB builds a minimal but structurally valid MSF 7.00 file: a header,
// a block map, a directory, a 64-byte info stream carrying the GUID and a
// 64-byte DBI header carrying the age. The info stream's own age field is
// deliberately different from the DBI age, the way a real PDB can differ, so a
// reader that takes the wrong one is caught.
func syntheticPDB(t *testing.T, guidHex string, age uint32) []byte {
	t.Helper()
	const (
		blockMapPage = 1
		dirPage      = 2
		infoPage     = 3
		dbiPage      = 4
		numPages     = 5
		streamLen    = 64
		dirBytes     = 4 + 4*4 + 2*4 // stream count, four sizes, two block numbers
		constInfoAge = 99            // never the age reported to a caller
	)
	b := make([]byte, numPages*testPDBPageSize)
	copy(b, "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00")
	le32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	le32(32, testPDBPageSize)
	le32(36, 0xFFFFFFFF)
	le32(40, numPages)
	le32(44, dirBytes)
	le32(48, 0)
	le32(52, blockMapPage)
	le32(blockMapPage*testPDBPageSize, dirPage)

	dir := dirPage * testPDBPageSize
	le32(dir, 4)            // streams 0..3: old directory, info, unused, DBI
	le32(dir+4, 0)          // stream 0
	le32(dir+8, streamLen)  // stream 1: info
	le32(dir+12, 0)         // stream 2
	le32(dir+16, streamLen) // stream 3: DBI
	le32(dir+20, infoPage)  // stream 1's first block
	le32(dir+24, dbiPage)   // stream 3's first block

	info := infoPage * testPDBPageSize
	le32(info, 20000404)
	le32(info+4, 0x5EED0000)
	le32(info+8, constInfoAge)
	copy(b[info+12:], pdbGUIDBytes(t, guidHex))

	dbi := dbiPage * testPDBPageSize
	le32(dbi, 0xFFFFFFFF) // magic
	le32(dbi+4, 19990903) // version
	le32(dbi+8, age)
	return b
}

func writeSyntheticPDB(t *testing.T, name, guidHex string, age uint32) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, syntheticPDB(t, guidHex, age), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadPDBIdentity_ReadsGUIDAndAgeFromTheInfoStream(t *testing.T) {
	const guid = "0A1B2C3D4E5F60718293A4B5C6D7E8F9"
	p := writeSyntheticPDB(t, "ntkrnlmp.pdb", guid, 26)
	id, err := ReadPDBIdentity(p)
	if err != nil {
		t.Fatalf("ReadPDBIdentity: %v", err)
	}
	if id.GUID != guid {
		t.Errorf("GUID = %q, want %q (upper-case, no hyphens)", id.GUID, guid)
	}
	if id.Age != 26 {
		t.Errorf("age = %d, want 26", id.Age)
	}
	if id.Name != "ntkrnlmp.pdb" {
		t.Errorf("name = %q, want the PDB file's base name", id.Name)
	}
}

func TestReadPDBIdentity_RejectsWhatIsNotAPDB700(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "ntkrnlmp.pdb")
	if err := os.WriteFile(junk, []byte("synthetic"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := ReadPDBIdentity(junk)
	if err == nil {
		t.Fatal("a file without the MSF signature was accepted as a PDB")
	}
	if !strings.Contains(err.Error(), "MSF") {
		t.Errorf("error does not say why the file is not a PDB: %v", err)
	}

	short := filepath.Join(dir, "short.pdb")
	if err := os.WriteFile(short, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPDBIdentity(short); err == nil {
		t.Error("an empty file was accepted as a PDB")
	}
}

func TestReadPDBIdentity_RejectsABadPageSize(t *testing.T) {
	b := syntheticPDB(t, "0A1B2C3D4E5F60718293A4B5C6D7E8F9", 1)
	binary.LittleEndian.PutUint32(b[32:], 999)
	p := filepath.Join(t.TempDir(), "ntkrnlmp.pdb")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPDBIdentity(p); err == nil {
		t.Fatal("a PDB with a page size that is not a power of two was accepted")
	}
}

func TestReadPDBIdentity_RejectsAPDBWithoutADBIStream(t *testing.T) {
	b := syntheticPDB(t, "0A1B2C3D4E5F60718293A4B5C6D7E8F9", 1)
	// Blank the DBI stream (stream 3) size; the age then has no source.
	binary.LittleEndian.PutUint32(b[2*testPDBPageSize+16:], 0)
	p := filepath.Join(t.TempDir(), "ntkrnlmp.pdb")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := ReadPDBIdentity(p)
	if err == nil {
		t.Fatal("a PDB without a DBI header was accepted")
	}
	if !strings.Contains(err.Error(), "DBI") {
		t.Errorf("error does not name the missing DBI stream: %v", err)
	}
}

// TestRealReadPDBIdentity reads the identity of a real Microsoft PDB. It is
// skipped unless TRACEFALL_REAL_PDB points at one; the file is opened
// read-only and is never copied. Nothing here needs the network.
func TestRealReadPDBIdentity(t *testing.T) {
	pdb := os.Getenv("TRACEFALL_REAL_PDB")
	if pdb == "" {
		t.Skip("set TRACEFALL_REAL_PDB to a local Microsoft PDB to run this test")
	}
	id, err := ReadPDBIdentity(pdb)
	if err != nil {
		t.Fatalf("ReadPDBIdentity(%s): %v", pdb, err)
	}
	if len(id.GUID) != 32 {
		t.Errorf("GUID = %q, want 32 hex characters", id.GUID)
	}
	for _, c := range id.GUID {
		if c >= 'a' && c <= 'f' {
			t.Errorf("GUID = %q, want upper-case hex like Volatility writes", id.GUID)
			break
		}
	}
	if id.Name != filepath.Base(pdb) {
		t.Errorf("name = %q, want %q", id.Name, filepath.Base(pdb))
	}
	t.Logf("real PDB identity: name=%s guid=%s age=%d", id.Name, id.GUID, id.Age)
	if want := os.Getenv("TRACEFALL_REAL_PDB_GUID"); want != "" && !strings.EqualFold(want, id.GUID) {
		t.Errorf("GUID = %q, want the expected %q", id.GUID, want)
	}
}
