package msdb

// Test fixtures are built as real 8 KiB pages and real primary records, so
// the reader is exercised through the same bytes a data file holds rather
// than through an in-memory shortcut. The synthetic MDF has a boot page, the
// four catalogue tables this parser bootstraps from, and the Agent tables it
// reads.

import (
	"encoding/binary"
	"testing"
)

// buildPage assembles one 8192-byte page with a documented header and the
// given primary records, in slot order.
func buildPage(t *testing.T, number int, typ, level uint8, indexID uint16, objID uint32, pminlen uint16, recs [][]byte, next uint32) []byte {
	t.Helper()
	b := make([]byte, pageSize)
	b[0] = 1
	b[1] = typ
	b[3] = level
	binary.LittleEndian.PutUint16(b[10:], indexID)
	binary.LittleEndian.PutUint16(b[14:], pminlen)
	binary.LittleEndian.PutUint32(b[16:], next)
	binary.LittleEndian.PutUint16(b[22:], uint16(len(recs)))
	binary.LittleEndian.PutUint32(b[24:], objID)
	binary.LittleEndian.PutUint32(b[32:], uint32(number))
	binary.LittleEndian.PutUint16(b[36:], 1)
	off := 96
	for i, rec := range recs {
		copy(b[off:], rec)
		binary.LittleEndian.PutUint16(b[pageSize-2*(i+1):], uint16(off))
		off += len(rec)
	}
	binary.LittleEndian.PutUint16(b[30:], uint16(off))
	binary.LittleEndian.PutUint16(b[28:], uint16(pageSize-2*len(recs)-off))
	return b
}

// buildPrimaryRecord emits a primary record: status byte A (null bitmap and
// variable-length bits set), fixed data, column count, null bitmap and the
// variable-length offset array followed by the values.
func buildPrimaryRecord(fixed []byte, ncols int, nullmap []byte, vars [][]byte) []byte {
	status := byte(0x10)
	if vars != nil {
		status |= 0x20
	}
	out := []byte{status, 0}
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:], uint16(4+len(fixed)))
	out = append(out, hdr[0], hdr[1])
	out = append(out, fixed...)
	var n [2]byte
	binary.LittleEndian.PutUint16(n[:], uint16(ncols))
	out = append(out, n[0], n[1])
	nm := nullmap
	if len(nm) == 0 {
		nm = make([]byte, (ncols+7)/8)
	}
	out = append(out, nm...)
	if vars == nil {
		return out
	}
	binary.LittleEndian.PutUint16(n[:], uint16(len(vars)))
	out = append(out, n[0], n[1])
	base := len(out) + 2*len(vars)
	cur := base
	var e [2]byte
	for _, v := range vars {
		cur += len(v)
		binary.LittleEndian.PutUint16(e[:], uint16(cur))
		out = append(out, e[0], e[1])
	}
	for _, v := range vars {
		out = append(out, v...)
	}
	return out
}

// putDateTime writes a SQL Server datetime: 4 bytes of 1/300-second ticks
// followed by 4 bytes of days since 1900-01-01.
func putDateTime(ticks uint32, days int32) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:], ticks)
	binary.LittleEndian.PutUint32(b[4:], uint32(days))
	return b
}

func putInt(v int32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, uint32(v))
	return b
}

func putSmall(v int16) []byte {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, uint16(v))
	return b
}

func putGUID(seed byte) []byte {
	b := make([]byte, 16)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func putNVarChar(s string) []byte {
	r := make([]byte, 0, len(s)*2)
	for _, c := range s {
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], uint16(c))
		r = append(r, p[0], p[1])
	}
	return r
}

func utf16le(s string) string { return string(putNVarChar(s)) }
