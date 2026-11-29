package msdb

// Column plan: turns the column rows discovered in syscolpars plus a page's
// pminlen into the physical layout of a record -- fixed offsets, the
// variable-length order and the size of the bit block. Nothing here assumes a
// SQL Server version: the total fixed size must equal pminlen-4, or the plan
// is refused.

import (
	"errors"
	"fmt"
	"sort"
)

// errBadLayout reports a table whose discovered columns do not add up to the
// page's own pminlen. It is a hard error for that table, never a reason to
// guess an offset.
var errBadLayout = errors.New("column layout does not match pminlen")

// column is one syscolpars row: the catalogue's own description of a column.
type column struct {
	Name   string
	ColID  int32
	XType  byte
	Length int16
	Prec   byte
	Scale  byte
	Status int32
}

// columnLayout is the physical plan derived from a table's columns.
type columnLayout struct {
	columns      []column
	fixedCols    []int // indexes into columns, in physical order
	fixedAt      []int // byte offset of each fixed column (bits: first bit column)
	varCols      []int // indexes into columns, in variable-length order
	bitCols      []int // indexes into columns that are bit columns
	bitBytes     int
	bitAt        int
	bitPacked    bool
	bitsReadable bool
	fixedTotal   int
	// absent lists catalogue columns that the record's measured fixed
	// length does not hold (an engine-version difference in a system table).
	absent []string
}

// Variable-length system types. char, nchar and binary are fixed-length in a
// record even though their lengths are declared; only these move to the
// variable-length section.
func isVariableType(xt byte) bool {
	switch xt {
	case 165, 167, 231, 99, 35, 34, 241: // varbinary, varchar, nvarchar, ntext, text, image, xml
		return true
	}
	return false
}

// numericWidth is the on-disk size of a numeric/decimal column by precision.
func numericWidth(prec byte) int {
	switch {
	case prec <= 9:
		return 5
	case prec <= 19:
		return 9
	case prec <= 28:
		return 13
	default:
		return 17
	}
}

// fixedWidth returns the fixed width of a column, or an error for a type this
// reader cannot size. Bit columns are handled separately.
func fixedWidth(c column) (int, error) {
	switch c.XType {
	case 48: // tinyint
		return 1, nil
	case 52: // smallint
		return 2, nil
	case 56, 59, 58: // int, real, smalldatetime
		return 4, nil
	case 60, 61, 62, 127, 189: // money, datetime, datetime, bigint, timestamp
		return 8, nil
	case 36: // uniqueidentifier
		return 16, nil
	case 106, 108: // decimal, numeric
		return numericWidth(c.Prec), nil
	case 175, 173: // char, binary: fixed at the declared length
		return int(c.Length), nil
	case 239: // nchar
		return int(c.Length) * 2, nil
	}
	return 0, fmt.Errorf("%w: column %q has unsupported type %d", errBadLayout, c.Name, c.XType)
}

// planColumns lays out a table's columns. cols is sorted by colid; the plan
// keeps that order. pminlen is the page header's fixed-length size, which
// includes the 4-byte record header.
func planColumns(pminlen int, cols []column) (columnLayout, error) {
	ordered := append([]column(nil), cols...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ColID < ordered[j].ColID })

	lay := columnLayout{columns: ordered}
	nonBit := 0
	for _, c := range ordered {
		if c.XType == 104 {
			lay.bitCols = append(lay.bitCols, indexOfColumn(ordered, c.ColID))
			continue
		}
		if isVariableType(c.XType) {
			lay.varCols = append(lay.varCols, indexOfColumn(ordered, c.ColID))
			continue
		}
		w, err := fixedWidth(c)
		if err != nil {
			return columnLayout{}, err
		}
		nonBit += w
	}
	wantFixed := pminlen - 4
	bitBytes := wantFixed - nonBit
	if bitBytes < 0 {
		return columnLayout{}, fmt.Errorf("%w: %d fixed bytes needed, pminlen=%d", errBadLayout, nonBit, pminlen)
	}
	if len(lay.bitCols) == 0 && bitBytes != 0 {
		return columnLayout{}, fmt.Errorf("%w: %d unexplained fixed bytes", errBadLayout, bitBytes)
	}
	lay.bitBytes = bitBytes
	nbits := len(lay.bitCols)
	if nbits > 0 {
		switch {
		case bitBytes == (nbits+7)/8:
			lay.bitsReadable = true
			lay.bitPacked = true
		case bitBytes == nbits:
			lay.bitsReadable = true
		default:
			// A block size the documented layout does not explain (for
			// example three bytes for eleven bits): the plan is still
			// usable for every other column, but bit values are not read.
			lay.bitsReadable = false
		}
	}

	offset := 0
	bitPlaced := false
	for _, c := range ordered {
		i := indexOfColumn(ordered, c.ColID)
		if c.XType == 104 {
			if !bitPlaced {
				lay.bitAt = offset
				offset += bitBytes
				bitPlaced = true
			}
			lay.fixedAt = append(lay.fixedAt, lay.bitAt)
			lay.fixedCols = append(lay.fixedCols, i)
			continue
		}
		if isVariableType(c.XType) {
			continue
		}
		w, err := fixedWidth(c)
		if err != nil {
			return columnLayout{}, err
		}
		lay.fixedAt = append(lay.fixedAt, offset)
		lay.fixedCols = append(lay.fixedCols, i)
		offset += w
	}
	lay.fixedTotal = offset
	if offset != wantFixed {
		return columnLayout{}, fmt.Errorf("%w: laid out %d bytes, pminlen-4=%d", errBadLayout, offset, wantFixed)
	}
	return lay, nil
}

// planColumnsForRecord plans a table against the fixed-data size a real record
// on its page carries. The record is authoritative: a catalogue can list a
// trailing column the record does not store (sysallocunits.dbfragid is one on
// the SQL Server 2019 file), and the honest response is to plan without it and
// say so, not to shift every other column by four bytes. Only trailing fixed
// columns are dropped, and only when the result fits exactly.
func planColumnsForRecord(fixedLen int, cols []column) (columnLayout, error) {
	attempt := append([]column(nil), cols...)
	var dropped []string
	for {
		lay, err := planColumns(4+fixedLen, attempt)
		if err == nil {
			lay.absent = dropped
			return lay, nil
		}
		idx := -1
		for i := len(attempt) - 1; i >= 0; i-- {
			if attempt[i].XType == 104 || isVariableType(attempt[i].XType) {
				continue
			}
			idx = i
			break
		}
		if idx < 0 {
			return columnLayout{}, err
		}
		dropped = append([]string{attempt[idx].Name}, dropped...)
		attempt = append(attempt[:idx], attempt[idx+1:]...)
	}
}

// virtualFixed is the fixed-data size of a table that has no record to
// measure: the non-bit widths plus the documented packed bit block. It is used
// only for empty tables, whose layout cannot affect a decoded row.
func virtualFixed(cols []column) int {
	total, bits := 0, 0
	for _, c := range cols {
		if c.XType == 104 {
			bits++
			continue
		}
		if isVariableType(c.XType) {
			continue
		}
		if w, err := fixedWidth(c); err == nil {
			total += w
		}
	}
	if bits > 0 {
		total += (bits + 7) / 8
	}
	return total
}

func indexOfColumn(cols []column, id int32) int {
	for i, c := range cols {
		if c.ColID == id {
			return i
		}
	}
	return -1
}

// fixedOffset returns the byte offset of a column's fixed data within the
// record, or false for a variable-length column.
func (l columnLayout) fixedOffset(colID int32) (int, bool) {
	for i, ci := range l.fixedCols {
		if l.columns[ci].ColID == colID {
			return l.fixedAt[i], true
		}
	}
	return 0, false
}

// columnByName returns the column with the given name, for schema-driven
// event building.
func (l columnLayout) columnByName(name string) (column, int, bool) {
	for i, c := range l.columns {
		if c.Name == name {
			return c, i, true
		}
	}
	return column{}, 0, false
}
