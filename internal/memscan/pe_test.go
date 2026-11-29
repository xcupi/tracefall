package memscan

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// peFixture is a hand-built, syntactically valid PE32+ image: two sections, a
// SizeOfImage, a debug directory pointing at a CodeView RSDS record with a PDB
// path. Nothing in it is executable as a program -- the test asserts that the
// scanner reports metadata and never treats the bytes as code.
const (
	peELfanew   = 0x80
	peSizeImage = 0x12000
	peCompile   = 0x5f000000 // 2020-07-03T05:46:40Z
	peDebugRVA  = 0x2000
	peDebugRaw  = 0x430
)

func buildPE(t testing.TB, img []byte, off int) {
	t.Helper()
	pe := make([]byte, 0x460)
	put := func(at int, b ...byte) { copy(pe[at:], b) }
	u16 := func(at int, v uint16) { binary.LittleEndian.PutUint16(pe[at:], v) }
	u32 := func(at int, v uint32) { binary.LittleEndian.PutUint32(pe[at:], v) }

	// DOS header.
	put(0x00, 'M', 'Z')
	u32(0x3c, peELfanew)
	// PE signature and COFF file header.
	put(peELfanew, 'P', 'E', 0, 0)
	u16(peELfanew+4, 0x8664) // Machine: AMD64
	u16(peELfanew+6, 2)      // NumberOfSections
	u32(peELfanew+8, peCompile)
	u16(peELfanew+20, 0xF0)   // SizeOfOptionalHeader
	u16(peELfanew+22, 0x0022) // Characteristics: executable, large address aware

	// PE32+ optional header.
	opt := peELfanew + 24
	u16(opt, 0x20b)
	u32(opt+56, peSizeImage)
	u32(opt+108, 16) // NumberOfRvaAndSizes
	// Data directory index 6: the debug directory.
	u32(opt+112+6*8, peDebugRVA)
	u32(opt+112+6*8+4, 28)

	// Section headers.
	sec := opt + 0xF0
	copy(pe[sec:], []byte(".text"))
	u32(sec+8, 0x1000)  // VirtualSize
	u32(sec+12, 0x1000) // VirtualAddress
	u32(sec+16, 0x200)  // SizeOfRawData
	u32(sec+20, 0x200)  // PointerToRawData
	sec2 := sec + 40
	copy(pe[sec2:], []byte(".rdata"))
	u32(sec2+8, 0x1000)
	u32(sec2+12, peDebugRVA)
	u32(sec2+16, 0x200)
	u32(sec2+20, 0x400)

	// Debug directory entry (CodeView).
	u32(0x400, 2) // IMAGE_DEBUG_TYPE_CODEVIEW
	u32(0x404, 0x30)
	u32(0x408, peDebugRVA)
	u32(0x40c, peDebugRaw)

	// RSDS record: GUID, age, NUL-terminated PDB path.
	copy(pe[peDebugRaw:], []byte("RSDS"))
	copy(pe[peDebugRaw+4:], []byte{
		0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
	})
	u32(peDebugRaw+20, 3)
	copy(pe[peDebugRaw+24:], []byte(`C:\build\payload.pdb`))

	putAt(t, img, off, pe)
}

// TestPEHeaderMetadataAndCompileTime covers the PE requirement: machine,
// compile timestamp in Extra (never as the event time), section count and
// names, image size, and the PDB path from the RSDS record.
func TestPEHeaderMetadataAndCompileTime(t *testing.T) {
	const size = 1 << 16
	const peOff = 0x1000
	img := imageBuffer(size, 0)
	buildPE(t, img, peOff)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})
	pes := eventsOfType(evs, EventPEHeader)
	if len(pes) != 1 {
		t.Fatalf("PE headers = %d, want 1", len(pes))
	}
	e := pes[0]
	wantCompile := time.Unix(peCompile, 0).UTC()

	if e.Extra["physical_offset"] != itoa(peOff) {
		t.Errorf("physical_offset = %s, want %d", e.Extra["physical_offset"], peOff)
	}
	if e.Extra["pe_machine"] != "0x8664" || e.Extra["pe_machine_name"] != "amd64" {
		t.Errorf("machine = %q/%q, want 0x8664/amd64", e.Extra["pe_machine"], e.Extra["pe_machine_name"])
	}
	if e.Extra["pe_sections"] != "2" {
		t.Errorf("pe_sections = %q, want 2", e.Extra["pe_sections"])
	}
	if e.Extra["pe_section_names"] != ".text,.rdata" {
		t.Errorf("pe_section_names = %q, want .text,.rdata", e.Extra["pe_section_names"])
	}
	if e.Extra["pe_size_of_image"] != itoa(peSizeImage) {
		t.Errorf("pe_size_of_image = %q, want %d", e.Extra["pe_size_of_image"], peSizeImage)
	}
	if e.Extra["compile_timestamp"] != wantCompile.Format(time.RFC3339) {
		t.Errorf("compile_timestamp = %q, want %q", e.Extra["compile_timestamp"], wantCompile.Format(time.RFC3339))
	}
	if e.Extra["compile_timestamp_unix"] != itoa(peCompile) {
		t.Errorf("compile_timestamp_unix = %q, want %d", e.Extra["compile_timestamp_unix"], peCompile)
	}
	// The event time is the snapshot, not the compile time: a build date is
	// not evidence of when the bytes were in memory.
	if !e.Timestamp.Equal(snapshotTime) {
		t.Fatalf("event timestamp = %v, want the snapshot %v (the compile time belongs in Extra)", e.Timestamp, snapshotTime)
	}
	if e.Extra["timestamp_basis"] != "memory_snapshot" {
		t.Errorf("timestamp_basis = %q, want memory_snapshot", e.Extra["timestamp_basis"])
	}
	if e.Extra["pdb_path"] != `C:\build\payload.pdb` {
		t.Errorf("pdb_path = %q", e.Extra["pdb_path"])
	}
	if e.Extra["pdb_age"] != "3" {
		t.Errorf("pdb_age = %q, want 3", e.Extra["pdb_age"])
	}
	if got := e.Extra["pdb_guid"]; len(got) != 36 || !strings.HasPrefix(got, "44332211-6655-8877-") {
		t.Errorf("pdb_guid = %q, want a formatted GUID", got)
	}
	if e.ArtifactType != model.ArtifactMemoryAnalysis || e.Parser != Name {
		t.Errorf("provenance = %q/%q", e.ArtifactType, e.Parser)
	}
	// No byte of the PE may be carried on the event.
	for k, v := range e.Extra {
		if len(v) > 512 {
			t.Errorf("Extra[%q] is %d bytes; the scanner must not retain image bytes", k, len(v))
		}
	}
	if rep.Counts[EventPEHeader] != 1 {
		t.Errorf("counts = %d", rep.Counts[EventPEHeader])
	}
}

// TestPEHeaderRejectsImplausibleCandidates: MZ appears constantly in memory,
// so the parser must demand a coherent header before claiming a PE.
func TestPEHeaderRejectsImplausibleCandidates(t *testing.T) {
	const size = 1 << 16
	img := imageBuffer(size, 0)
	// 1. MZ with no PE signature where e_lfanew points.
	putAt(t, img, 0x1000, []byte{'M', 'Z'})
	binary.LittleEndian.PutUint32(img[0x103c:], 0x80)
	// 2. MZ with e_lfanew far outside the readable window.
	putAt(t, img, 0x2000, []byte{'M', 'Z'})
	binary.LittleEndian.PutUint32(img[0x203c:], 0xfffffff0)
	// 3. Structurally valid headers with an unknown machine type.
	buildPE(t, img, 0x3000)
	binary.LittleEndian.PutUint16(img[0x3000+peELfanew+4:], 0x1234)
	// 4. Zero sections.
	buildPE(t, img, 0x4000)
	binary.LittleEndian.PutUint16(img[0x4000+peELfanew+6:], 0)
	// 5. A non-PE32/PE32+ optional-header magic.
	buildPE(t, img, 0x5000)
	binary.LittleEndian.PutUint16(img[0x5000+peELfanew+24:], 0x9999)

	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	if got := len(eventsOfType(evs, EventPEHeader)); got != 0 {
		var offs []string
		for _, e := range eventsOfType(evs, EventPEHeader) {
			offs = append(offs, e.Extra["physical_offset"])
		}
		t.Fatalf("%d implausible MZ candidates were reported as PE headers at %v", got, offs)
	}
}

// TestPEHeaderCap proves the default 20,000 ceiling is configurable and that
// reaching it is reported instead of silently truncating.
func TestPEHeaderCap(t *testing.T) {
	const size = 1 << 18
	img := imageBuffer(size, 0)
	buildPE(t, img, 0x1000)
	buildPE(t, img, 0x8000)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{MaxPEHeaders: 1})
	if got := len(eventsOfType(evs, EventPEHeader)); got != 1 {
		t.Fatalf("PE headers = %d, want 1 with a cap of 1", got)
	}
	if !rep.Capped[EventPEHeader] {
		t.Fatal("Capped[memory_pe_header] = false after hitting the ceiling")
	}
}
