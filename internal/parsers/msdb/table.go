package msdb

// Table layer: one decoded row as a name-indexed set of cells, plus the
// accessors the event builders use. Values are decoded from the bytes the
// page holds; a NULL is reported as absent, never as an empty string or zero.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"
)

// tableData is one table's discovered layout and the pages that hold it.
type tableData struct {
	name     string
	obj      dbObject
	cols     []column
	layout   columnLayout
	indexID  int
	rowsetID int64
	auid     int64
	auObj    uint32
	pages    []int64
	d        *dbReader
	byName   map[string]int
}

func (t *tableData) buildIndex() {
	t.byName = make(map[string]int, len(t.cols))
	for i, c := range t.cols {
		t.byName[c.Name] = i
	}
}

// tableStats is the row-level census of one table scan.
type tableStats struct {
	pages       int
	pagesFailed int
	rows        int
	ghosts      int
	failed      int
}

// scanTable decodes every live record on the table's pages. A damaged record
// or page is counted and skipped; the caller turns those counters into
// coverage, so nothing disappears silently.
func (d *dbReader) scanTable(t *tableData, fn func(page int64, slot int, r row) error) (tableStats, error) {
	var st tableStats
	for _, p := range t.pages {
		b, h, err := d.readPage(p)
		if err != nil {
			st.pagesFailed++
			continue
		}
		st.pages++
		slots, err := pageSlots(b, h)
		if err != nil {
			st.pagesFailed++
			continue
		}
		for _, s := range slots {
			rec, err := parsePrimaryRecord(b, s.off)
			if err != nil {
				st.failed++
				continue
			}
			if isGhost(rec.status) {
				st.ghosts++
				continue
			}
			if rec.typ != 0 {
				st.failed++
				continue
			}
			r, err := decodeRow(t, rec, p, s.slot)
			if err != nil {
				st.failed++
				continue
			}
			st.rows++
			if err := fn(p, s.slot, r); err != nil {
				return st, err
			}
		}
	}
	return st, nil
}

// row is one decoded record: one cell per discovered column.
type row struct {
	t      *tableData
	cells  []cell
	page   int64
	slot   int
	record record
}

type cell struct {
	null    bool
	raw     []byte
	complex bool
	bit     bool
}

func decodeRow(t *tableData, rec record, page int64, slot int) (row, error) {
	lay := t.layout
	if len(rec.fixed) < lay.fixedTotal {
		return row{}, fmt.Errorf("%w: fixed data %d < planned %d", errBadLayout, len(rec.fixed), lay.fixedTotal)
	}
	r := row{t: t, cells: make([]cell, len(lay.columns)), page: page, slot: slot, record: rec}
	nullAt := func(colIdx int) bool {
		if colIdx < 0 || colIdx/8 >= len(rec.nullmap) {
			return true
		}
		return rec.nullmap[colIdx/8]&(1<<uint(colIdx%8)) != 0
	}
	for k, ci := range lay.fixedCols {
		c := lay.columns[ci]
		if c.XType == 104 {
			continue
		}
		w, err := fixedWidth(c)
		if err != nil {
			return row{}, err
		}
		at := lay.fixedAt[k]
		if at+w > len(rec.fixed) {
			return row{}, fmt.Errorf("%w: column %q overruns fixed data", errBadLayout, c.Name)
		}
		r.cells[ci] = cell{raw: rec.fixed[at : at+w], null: nullAt(ci)}
	}
	for k, ci := range lay.bitCols {
		v := false
		if lay.bitsReadable {
			idx := k
			bit := 0
			if lay.bitPacked {
				idx, bit = k/8, k%8
			} else {
				bit = 0
			}
			at := lay.bitAt + idx
			if at < len(rec.fixed) {
				v = rec.fixed[at]&(1<<uint(bit)) != 0
			}
		}
		r.cells[ci] = cell{null: !lay.bitsReadable || nullAt(ci), bit: v, raw: []byte{0}}
		if v {
			r.cells[ci].raw[0] = 1
		}
	}
	for j, ci := range lay.varCols {
		if j >= len(rec.vars) {
			r.cells[ci] = cell{null: true}
			continue
		}
		// A null variable column has a zero-length slot. Some system tables
		// set a null bit on a slot that still carries bytes
		// (backupmediafamily.physical_device_name on the 2019 file does this
		// on every row); the bytes are the evidence, so they win. Fixed
		// columns keep the bitmap's verdict: their slot always holds bytes.
		r.cells[ci] = cell{raw: rec.vars[j], complex: rec.complex[j], null: nullAt(ci) && len(rec.vars[j]) == 0}
	}
	return r, nil
}

func (r row) index(name string) (column, cell, bool) {
	i, ok := r.t.byName[name]
	if !ok {
		return column{}, cell{}, false
	}
	return r.t.cols[i], r.cells[i], true
}

// has reports whether the table has a column with this name.
func (r row) has(name string) bool {
	_, ok := r.t.byName[name]
	return ok
}

// bytes resolves a cell's bytes, following a row-overflow or LOB pointer when
// the value does not live in the record. A NULL is not an empty value.
func (r row) bytes(name string) ([]byte, bool, error) {
	_, cell, ok := r.index(name)
	if !ok || cell.null {
		return nil, false, nil
	}
	if cell.complex {
		b, err := r.t.d.resolveComplex(cell.raw)
		return b, err == nil, err
	}
	return cell.raw, true, nil
}

// Text decodes a character column. nvarchar/nchar/ntext are UTF-16LE;
// varchar/char/text are single-byte code-page text, which for the values msdb
// stores (object types, names, SQL text) is ASCII-compatible; the high bytes
// are preserved rather than guessed at. An odd-length Unicode value is not
// text and is reported as not recorded.
func (r row) Text(name string) (string, bool) {
	c, ok := r.column(name)
	if !ok {
		return "", false
	}
	b, ok, err := r.bytes(name)
	if err != nil || !ok {
		return "", false
	}
	switch c.XType {
	case 175, 167, 35: // char, varchar, text
		return strings.TrimRight(string(b), "\x00 "), true
	}
	if len(b)%2 != 0 {
		return "", false
	}
	return strings.TrimRight(decodeUTF16(b), "\x00"), true
}

// column returns a column's metadata by name.
func (r row) column(name string) (column, bool) {
	i, ok := r.t.byName[name]
	if !ok {
		return column{}, false
	}
	return r.t.cols[i], true
}

// Bytes returns a binary column's bytes (GUIDs, SIDs, package data).
func (r row) Bytes(name string) ([]byte, bool) {
	b, ok, err := r.bytes(name)
	if err != nil || !ok {
		return nil, false
	}
	return b, true
}

// Int decodes the integer types this parser reads. A numeric/decimal column
// is not an integer here and is reported as not read.
func (r row) Int(name string) (int64, bool) {
	c, cell, ok := r.index(name)
	if !ok || cell.null || len(cell.raw) == 0 {
		return 0, false
	}
	switch c.XType {
	case 48:
		return int64(cell.raw[0]), true
	case 52:
		if len(cell.raw) < 2 {
			return 0, false
		}
		return int64(int16(binary.LittleEndian.Uint16(cell.raw))), true
	case 56:
		if len(cell.raw) < 4 {
			return 0, false
		}
		return int64(int32(binary.LittleEndian.Uint32(cell.raw))), true
	case 127:
		if len(cell.raw) < 8 {
			return 0, false
		}
		return int64(binary.LittleEndian.Uint64(cell.raw)), true
	}
	return 0, false
}

// Bit decodes a bit column. false is returned when the bit block could not be
// interpreted, so a missing value is not reported as "false".
func (r row) Bit(name string) (bool, bool) {
	_, cell, ok := r.index(name)
	if !ok || cell.null {
		return false, false
	}
	return cell.bit, true
}

// GUID renders a uniqueidentifier the way SQL Server does: the first three
// groups little-endian, then the remaining bytes in order.
func (r row) GUID(name string) (string, bool) {
	b, ok := r.Bytes(name)
	if !ok || len(b) != 16 {
		return "", false
	}
	return formatGUID(b), true
}

// DateTime renders a datetime column as a local reading.
func (r row) DateTime(name string) (string, bool) {
	c, cell, ok := r.index(name)
	if !ok || cell.null || len(cell.raw) != 8 || c.XType != 61 {
		return "", false
	}
	return decodeDatetimeLocal(cell.raw)
}

// LocalDate renders an int column that holds YYYYMMDD.
func (r row) LocalDate(name string) (string, bool) {
	v, ok := r.Int(name)
	if !ok {
		return "", false
	}
	return formatDateValue(v)
}

// LocalTime renders an int column that holds HHMMSS.
func (r row) LocalTime(name string) (string, bool) {
	v, ok := r.Int(name)
	if !ok {
		return "", false
	}
	return formatTimeValue(v)
}

// RawHex renders a binary column as 0x-prefixed hex, for a SID or a hash.
func (r row) RawHex(name string) (string, bool) {
	b, ok := r.Bytes(name)
	if !ok || len(b) == 0 {
		return "", false
	}
	return "0x" + strings.ToUpper(hex.EncodeToString(b)), true
}

func formatGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%s",
		binary.LittleEndian.Uint32(b[0:]),
		binary.LittleEndian.Uint16(b[4:]),
		binary.LittleEndian.Uint16(b[6:]),
		binary.BigEndian.Uint16(b[8:]),
		hex.EncodeToString(b[10:16]))
}

// decodeUTF16 decodes little-endian UTF-16 without inventing replacement
// characters: an unpaired surrogate yields U+FFFD, which is what it is.
func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
