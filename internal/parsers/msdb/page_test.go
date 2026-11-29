package msdb

import "testing"

func TestPageHeaderReadsTheDocumentedFields(t *testing.T) {
	rec := buildPrimaryRecord([]byte{1, 2, 3, 4}, 1, nil, nil)
	page := buildPage(t, 7, 1, 0, 256, 34, 8, [][]byte{rec}, 9)

	h, err := parsePageHeader(page, 7)
	if err != nil {
		t.Fatalf("parsePageHeader: %v", err)
	}
	if h.number != 7 || h.fileID != 1 {
		t.Fatalf("page identity = %d/%d, want 7/1", h.number, h.fileID)
	}
	if h.typ != 1 || h.level != 0 || h.indexID != 256 || h.objID != 34 {
		t.Fatalf("type/level/index/object = %d/%d/%d/%d", h.typ, h.level, h.indexID, h.objID)
	}
	if h.slotCnt != 1 || h.pminlen != 8 || h.nextPage != 9 {
		t.Fatalf("slotCnt/pminlen/next = %d/%d/%d", h.slotCnt, h.pminlen, h.nextPage)
	}
	if int(h.freeData) != 96+len(rec) {
		t.Fatalf("freeData = %d, want %d", h.freeData, 96+len(rec))
	}
	if h.checksumProtected() {
		t.Fatal("a page with flagBits 0 must not claim checksum protection")
	}
}

func TestPageHeaderRejectsAForeignPage(t *testing.T) {
	if _, err := parsePageHeader(make([]byte, pageSize), 0); err == nil {
		t.Fatal("an all-zero page was accepted")
	}
	page := buildPage(t, 3, 1, 0, 0, 5, 4, nil, 0)
	page[0] = 2 // unsupported header version
	if _, err := parsePageHeader(page, 3); err == nil {
		t.Fatal("header version 2 was accepted")
	}
	page = buildPage(t, 3, 1, 0, 0, 5, 4, nil, 0)
	if _, err := parsePageHeader(page, 4); err == nil {
		t.Fatal("a page whose own id disagrees with its position was accepted")
	}
}

func TestPageSlotsAreBoundedByTheSlotCount(t *testing.T) {
	r1 := buildPrimaryRecord([]byte{1, 0, 0, 0}, 1, nil, nil)
	r2 := buildPrimaryRecord([]byte{2, 0, 0, 0}, 1, nil, nil)
	page := buildPage(t, 2, 1, 0, 0, 34, 8, [][]byte{r1, r2}, 0)
	h, err := parsePageHeader(page, 2)
	if err != nil {
		t.Fatal(err)
	}
	slots, err := pageSlots(page, h)
	if err != nil {
		t.Fatalf("pageSlots: %v", err)
	}
	if len(slots) != 2 || slots[0].off != 96 || slots[1].off != 96+len(r1) {
		t.Fatalf("slots = %+v", slots)
	}
	binaryPutUint16(page[pageSize-2:], 9000) // slot 0 points outside the page
	if _, err := pageSlots(page, h); err == nil {
		t.Fatal("an out-of-range slot offset was accepted")
	}
}

func TestPrimaryRecordSplitsFixedNullBitmapAndVariables(t *testing.T) {
	// 5 columns: int, varchar, int (NULL), varchar, int.
	fixed := append(putInt(7), putInt(0)...)
	fixed = append(fixed, putInt(9)...)
	nullmap := []byte{0b00000100} // column 3 is NULL (bit 2)
	rec := buildPrimaryRecord(fixed, 5, nullmap, [][]byte{putNVarChar("alpha"), putNVarChar("beta")})

	r, err := parsePrimaryRecord(rec, 0)
	if err != nil {
		t.Fatalf("parsePrimaryRecord: %v", err)
	}
	if r.ncols != 5 || r.typ != 0 || r.status&0x20 == 0 {
		t.Fatalf("record header = %+v", r)
	}
	if len(r.fixed) != 12 {
		t.Fatalf("fixed length = %d, want 12", len(r.fixed))
	}
	if len(r.vars) != 2 || string(r.vars[0]) != utf16le("alpha") || string(r.vars[1]) != utf16le("beta") {
		t.Fatalf("variable values = %q", r.vars)
	}
	if r.nullmap[0]&0b100 == 0 {
		t.Fatal("null bitmap was not preserved")
	}
}

func TestPrimaryRecordFlagsAComplexVariableValue(t *testing.T) {
	fixed := putInt(1)
	rec := buildPrimaryRecord(fixed, 2, nil, [][]byte{putNVarChar("x")})
	// Set the complex bit on the single variable-length entry.
	off := 4 + len(fixed) + 2 + 1 + 2
	bits := readLE16(rec[off:])
	putLE16(rec[off:], bits|0x8000)
	r, err := parsePrimaryRecord(rec, 0)
	if err != nil {
		t.Fatalf("parsePrimaryRecord: %v", err)
	}
	if len(r.complex) != 1 || !r.complex[0] {
		t.Fatalf("complex flags = %v", r.complex)
	}
}

func TestPrimaryRecordRejectsATruncatedLength(t *testing.T) {
	fixed := putInt(1)
	rec := buildPrimaryRecord(fixed, 1, nil, nil)
	putLE16(rec[2:], 6000) // fixed data longer than the record
	if _, err := parsePrimaryRecord(rec, 0); err == nil {
		t.Fatal("an impossible fixed length was accepted")
	}
}

func TestRecordTypeSeparatesLiveFromGhost(t *testing.T) {
	live := buildPrimaryRecord(putInt(1), 1, nil, nil)
	if typ := recordType(live[0]); typ != 0 {
		t.Fatalf("live record type = %d", typ)
	}
	ghost := append([]byte(nil), live...)
	ghost[0] = 0x10 | (6 << 1) // ghost data record
	if typ := recordType(ghost[0]); typ != 6 {
		t.Fatalf("ghost record type = %d", typ)
	}
	if !isGhost(ghost[0]) {
		t.Fatal("a ghost data record was not recognised")
	}
}

func TestDatetimeDecodesTheLocalReading(t *testing.T) {
	// 2023-07-06 06:29:10 = 45111 days after 1900-01-01, 23350 s = 7,005,000 ticks.
	got, ok := decodeDatetimeLocal(putDateTime(7005000, 45111))
	if !ok || got != "2023-07-06 06:29:10.000" {
		t.Fatalf("decodeDatetimeLocal = %q, %v", got, ok)
	}
	if _, ok := decodeDatetimeLocal([]byte{1, 2, 3}); ok {
		t.Fatal("a 3-byte value was accepted as datetime")
	}
	if _, ok := decodeDatetimeLocal(putDateTime(30000000, 45111)); ok {
		t.Fatal("an impossible tick count was accepted")
	}
}

func binaryPutUint16(b []byte, v uint16) { b[0] = byte(v); b[1] = byte(v >> 8) }
func putLE16(b []byte, v uint16)         { binaryPutUint16(b, v) }
func readLE16(b []byte) uint16           { return uint16(b[0]) | uint16(b[1])<<8 }
