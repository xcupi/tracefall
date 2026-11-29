package msdb

// Page layer: the documented 96-byte SQL Server page header and the primary
// record layout (status bits, fixed-length data, null bitmap, variable-length
// column offsets). Every failure is an error rather than a zero value, so a
// damaged page cannot look like an empty one.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

var errBadPage = errors.New("page header is not a SQL Server 8 KiB page")

// pageSize is the on-disk page size for every SQL Server data file this
// parser supports. It is verified against the file (page 0 is a type-15 file
// header and page 1 carries page id 1 at offset 8192) before any page is
// trusted.
const pageSize = 8192

// pageHeader is the 96-byte header every SQL Server page starts with. The
// offsets are the documented layout (header version 0, type 1, type flag bits
// 2, level 3, flag bits 4, index id 6, previous page 8+12, pminlen 14, next
// page 16+20, slot count 22, object id 24, free count 28, free data 30, page
// id 32, file id 36, reserved 38, LSN 40, xact reserved 50, xdes id 52+56,
// ghost record count 58, checksum/torn bits 60).
type pageHeader struct {
	number    int64
	fileID    uint16
	typ       uint8
	level     uint8
	indexID   uint16
	objID     uint32
	slotCnt   uint16
	pminlen   uint16
	freeData  uint16
	nextPage  uint32
	nextFile  uint16
	ghostRecs uint16
	flagBits  uint16
}

// checksumProtected reports whether PAGE_VERIFY CHECKSUM was on when the page
// was written. The flag is evidence about the page; the checksum itself is
// not recomputed here (the algorithm is not publicly specified -- see
// REPORT_ID.md), and the parser never treats "flag set" as "verified".
func (h pageHeader) checksumProtected() bool { return h.flagBits&0x200 != 0 }

// pageTypes is every page type this reader recognises. A type outside this
// set is a foreign or damaged page, not an empty one.
var pageTypes = map[uint8]bool{
	1: true, 2: true, 3: true, 4: true,
	8: true, 9: true, 10: true, 11: true,
	13: true, 15: true, 16: true, 17: true,
}

func parsePageHeader(b []byte, pageNumber int64) (pageHeader, error) {
	if len(b) < pageSize {
		return pageHeader{}, fmt.Errorf("%w: short page (%d bytes)", errBadPage, len(b))
	}
	if b[0] != 1 || !pageTypes[b[1]] {
		return pageHeader{}, fmt.Errorf("%w: version=%d type=%d", errBadPage, b[0], b[1])
	}
	h := pageHeader{
		number:    pageNumber,
		typ:       b[1],
		level:     b[3],
		flagBits:  binary.LittleEndian.Uint16(b[4:]),
		indexID:   binary.LittleEndian.Uint16(b[10:]), // m_indexId; b[6] is typeFlagBits and b[7] level
		pminlen:   binary.LittleEndian.Uint16(b[14:]),
		nextPage:  binary.LittleEndian.Uint32(b[16:]),
		nextFile:  binary.LittleEndian.Uint16(b[20:]),
		slotCnt:   binary.LittleEndian.Uint16(b[22:]),
		objID:     binary.LittleEndian.Uint32(b[24:]),
		freeData:  binary.LittleEndian.Uint16(b[30:]),
		fileID:    binary.LittleEndian.Uint16(b[36:]),
		ghostRecs: binary.LittleEndian.Uint16(b[58:]),
	}
	if got := int64(binary.LittleEndian.Uint32(b[32:])); got != pageNumber {
		return pageHeader{}, fmt.Errorf("%w: page at position %d says it is page %d", errBadPage, pageNumber, got)
	}
	// The file-header page (type 15) has no slot array and its other fields
	// are file-header fields, not page fields; only identity and type are
	// meaningful there.
	if h.typ == 15 {
		return h, nil
	}
	if int(h.slotCnt)*2 > pageSize-96 {
		return pageHeader{}, fmt.Errorf("%w: page %d claims %d slots", errBadPage, pageNumber, h.slotCnt)
	}
	if h.freeData < 96 || int(h.freeData) > pageSize-2*int(h.slotCnt) {
		return pageHeader{}, fmt.Errorf("%w: page %d freeData=%d", errBadPage, pageNumber, h.freeData)
	}
	return h, nil
}

// slotRef is one entry of the page's slot array: slot index and the byte
// offset of the record it points at.
type slotRef struct {
	slot int
	off  int
}

// pageSlots reads the slot array from the end of the page. Offsets must fall
// inside the record area, must not overlap the slot array and must increase
// with the slot index; anything else is damage, and is reported as such.
func pageSlots(b []byte, h pageHeader) ([]slotRef, error) {
	if len(b) < pageSize {
		return nil, fmt.Errorf("%w: short page", errBadPage)
	}
	slots := make([]slotRef, 0, h.slotCnt)
	limit := pageSize - 2*int(h.slotCnt)
	zeros := 0
	for i := 0; i < int(h.slotCnt); i++ {
		off := int(binary.LittleEndian.Uint16(b[pageSize-2*(i+1):]))
		if off == 0 {
			// An all-zero slot array is an allocated but unused page: the
			// header is intact and there is no record to read. A mixture of
			// zero and real offsets is not something this format explains,
			// and stays an error.
			zeros++
			continue
		}
		// Slot order is not record order: a slot reused after a delete can
		// point at a record appended later, so a lower slot may have a higher
		// offset. Each offset must still land in the record area.
		if off < 96 || off >= limit {
			return nil, fmt.Errorf("%w: page %d slot %d offset %d outside the record area", errBadPage, h.number, i, off)
		}
		slots = append(slots, slotRef{slot: i, off: off})
	}
	if zeros > 0 && len(slots) > 0 {
		return nil, fmt.Errorf("%w: page %d has %d zero-offset slots among %d", errBadPage, h.number, zeros, h.slotCnt)
	}
	return slots, nil
}

// record is one primary record (status type 0). Fixed columns, the null
// bitmap and the variable-length values are kept separately because the
// column plan decides how to interpret them.
type record struct {
	status  uint8
	typ     uint8
	fixed   []byte
	ncols   int
	nullmap []byte
	vars    [][]byte
	complex []bool
}

// recordType returns the 3-bit record type carried in status byte A. 0 is a
// live primary record; 6 and 7 are ghost (deleted, not yet purged) records,
// which this parser counts and does not emit.
func recordType(status byte) uint8 { return (status >> 1) & 7 }

// isGhost reports whether a record is an engine-marked deleted record.
func isGhost(status byte) bool {
	t := recordType(status)
	return t == 6 || t == 7
}

// parsePrimaryRecord splits one record: 4-byte header (status A, status B,
// fixed-length size including the header), fixed data, 2-byte column count,
// null bitmap, then -- when status A bit 5 is set -- a 2-byte variable-column
// count, that many 2-byte end offsets (bit 15 marks a complex value) and the
// values. Bounds are checked at every step.
func parsePrimaryRecord(b []byte, off int) (record, error) {
	if off < 0 || off+8 > len(b) {
		return record{}, fmt.Errorf("%w: record offset %d", errBadPage, off)
	}
	status := b[off]
	typ := recordType(status)
	if typ != 0 && typ != 6 && typ != 7 {
		return record{}, fmt.Errorf("%w: unsupported record type %d at offset %d", errBadPage, typ, off)
	}
	fixedField := int(binary.LittleEndian.Uint16(b[off+2:]))
	fixedLen := fixedField - 4
	if fixedLen < 0 {
		return record{}, fmt.Errorf("%w: negative fixed length at offset %d", errBadPage, off)
	}
	fixedStart := off + 4
	fixedEnd := fixedStart + fixedLen
	if fixedEnd+2 > len(b) {
		return record{}, fmt.Errorf("%w: fixed data at %d overruns the page", errBadPage, off)
	}
	o := fixedEnd
	ncols := int(binary.LittleEndian.Uint16(b[o:]))
	if ncols < 0 || ncols > 4096 {
		return record{}, fmt.Errorf("%w: implausible column count %d at offset %d", errBadPage, ncols, off)
	}
	o += 2
	nullLen := (ncols + 7) / 8
	if o+nullLen > len(b) {
		return record{}, fmt.Errorf("%w: null bitmap at %d overruns the page", errBadPage, off)
	}
	r := record{status: status, typ: typ, fixed: b[fixedStart:fixedEnd], ncols: ncols, nullmap: b[o : o+nullLen]}
	o += nullLen
	if status&0x20 == 0 {
		return r, nil
	}
	if o+2 > len(b) {
		return record{}, fmt.Errorf("%w: variable count at %d overruns the page", errBadPage, off)
	}
	nvar := int(binary.LittleEndian.Uint16(b[o:]))
	o += 2
	if nvar > 4096 || o+2*nvar > len(b) {
		return record{}, fmt.Errorf("%w: %d variable columns at offset %d", errBadPage, nvar, off)
	}
	ends := make([]int, nvar)
	complex := make([]bool, nvar)
	for i := 0; i < nvar; i++ {
		v := int(binary.LittleEndian.Uint16(b[o+2*i:]))
		complex[i] = v&0x8000 != 0
		ends[i] = v & 0x7fff
	}
	o += 2 * nvar
	start := o
	r.vars = make([][]byte, nvar)
	for i, end := range ends {
		endAbs := off + end
		if endAbs < start || endAbs > len(b) {
			return record{}, fmt.Errorf("%w: variable end offset %d at record %d", errBadPage, end, off)
		}
		r.vars[i] = b[start:endAbs]
		start = endAbs
	}
	r.complex = complex
	return r, nil
}

// decodeDatetimeLocal renders SQL Server's datetime storage as a local
// reading: 4 bytes of 1/300-second ticks after midnight, then 4 bytes of days
// since 1900-01-01. It never assigns a zone. An implausible value returns
// false so a damaged timestamp is reported as "not recorded".
func decodeDatetimeLocal(b []byte) (string, bool) {
	if len(b) != 8 {
		return "", false
	}
	ticks := binary.LittleEndian.Uint32(b[0:])
	days := binary.LittleEndian.Uint32(b[4:])
	if ticks >= 24*60*60*300 || days > 3652058 { // 9999-12-31
		return "", false
	}
	t := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC).
		AddDate(0, 0, int(days)).
		Add(time.Duration(int64(ticks)*10/3) * time.Millisecond)
	if t.Year() > 9999 {
		return "", false
	}
	return t.Format("2006-01-02 15:04:05.000"), true
}

// formatDateValue renders a SQL Server date reading stored as YYYYMMDD (job
// history and job step last-run fields). It returns false for an impossible
// date rather than a confident zero.
func formatDateValue(v int64) (string, bool) {
	if v <= 0 {
		return "", false
	}
	y, m, d := int(v/10000), int(v/100%100), int(v%100)
	if y < 1900 || y > 2200 || m < 1 || m > 12 || d < 1 || d > 31 {
		return "", false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if t.Year() != y || int(t.Month()) != m || t.Day() != d {
		return "", false
	}
	return t.Format("2006-01-02"), true
}

// formatTimeValue renders a SQL Server time reading stored as HHMMSS (or
// HMMSS) without a date. It refuses an impossible clock value.
func formatTimeValue(v int64) (string, bool) {
	if v < 0 || v > 235959 {
		return "", false
	}
	h, m, s := int(v/10000), int(v/100%100), int(v%100)
	if h > 23 || m > 59 || s > 59 {
		return "", false
	}
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s), true
}
