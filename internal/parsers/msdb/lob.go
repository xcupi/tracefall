package msdb

// LOB layer: nvarchar(max)/varbinary(max)/image values that do not fit in the
// record are stored behind a 16-byte text pointer or an in-row overflow
// pointer, and the bytes live in text-mix pages as small-root, data or
// internal/large-root structures. Every hop is bounds-checked and the whole
// read is bounded: a chain that loops or grows beyond maxLOB is an error, not
// a memory exhaustion.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// maxLOB bounds one value. The largest SSIS package observed in the case is
// about 2 MB; 64 MiB leaves ample room while keeping a corrupt pointer chain
// from consuming the worker's memory.
const maxLOB = 64 << 20

var errBadLOB = errors.New("LOB structure is not readable")

// resolveComplex turns a complex variable-length payload into the value's
// bytes. Two on-disk forms occur: a 16-byte text pointer (value stored in text
// pages) and an in-row overflow pointer whose chunks name text records.
func (d *dbReader) resolveComplex(payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty complex value", errBadLOB)
	}
	// In-row overflow pointer: type 4 in the first byte, chunks of 12 bytes
	// from offset 12 (length, page, file, slot).
	if payload[0] == 4 && len(payload) >= 12 {
		var out []byte
		for off := 12; off+12 <= len(payload); off += 12 {
			length := int(binary.LittleEndian.Uint32(payload[off:]))
			page := binary.LittleEndian.Uint32(payload[off+4:])
			slot := binary.LittleEndian.Uint16(payload[off+10:])
			if length == 0 && page == 0 {
				break
			}
			chunk, err := d.readLOBRecord(page, slot)
			if err != nil {
				return nil, err
			}
			out = append(out, chunk...)
			if len(out) > maxLOB {
				return nil, fmt.Errorf("%w: value exceeds %d bytes", errBadLOB, maxLOB)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: overflow pointer has no chunks", errBadLOB)
		}
		return out, nil
	}
	// Text pointer: 16 bytes, page id at 8, file id at 12, slot at 14.
	if len(payload) == 16 {
		page := binary.LittleEndian.Uint32(payload[8:])
		slot := binary.LittleEndian.Uint16(payload[14:])
		return d.readLOBRecord(page, slot)
	}
	return nil, fmt.Errorf("%w: %d-byte complex payload", errBadLOB, len(payload))
}

// readLOBRecord reads one text-mix record and returns the data of its LOB
// structure, following internal/large-root nodes.
func (d *dbReader) readLOBRecord(page uint32, slot uint16) ([]byte, error) {
	return d.readLOBAt(page, slot, 0, 0)
}

func (d *dbReader) readLOBAt(page uint32, slot uint16, depth int, total int) ([]byte, error) {
	if depth > 8 {
		return nil, fmt.Errorf("%w: LOB tree is deeper than 8 levels", errBadLOB)
	}
	b, h, err := d.readPage(int64(page))
	if err != nil {
		return nil, err
	}
	if h.typ != 3 {
		return nil, fmt.Errorf("%w: page %d is type %d, not a text-mix page", errBadLOB, page, h.typ)
	}
	slots, err := pageSlots(b, h)
	if err != nil {
		return nil, err
	}
	if int(slot) >= len(slots) {
		return nil, fmt.Errorf("%w: page %d has no slot %d", errBadLOB, page, slot)
	}
	rec, err := parsePrimaryRecord(b, slots[slot].off)
	if err != nil {
		return nil, err
	}
	fx := rec.fixed
	if len(fx) < 10 {
		return nil, fmt.Errorf("%w: text record is %d bytes", errBadLOB, len(fx))
	}
	typ := binary.LittleEndian.Uint16(fx[8:])
	switch typ {
	case 3: // DATA
		return fx[10:], nil
	case 0: // SMALL_ROOT
		if len(fx) < 16 {
			return nil, fmt.Errorf("%w: small root is %d bytes", errBadLOB, len(fx))
		}
		n := int(binary.LittleEndian.Uint16(fx[10:]))
		if 16+n > len(fx) {
			return nil, fmt.Errorf("%w: small root length %d exceeds %d bytes", errBadLOB, n, len(fx))
		}
		return fx[16 : 16+n], nil
	case 5: // LARGE_ROOT_YUKON: pointers of 12 bytes from 20
		if len(fx) < 20 {
			return nil, fmt.Errorf("%w: large root is %d bytes", errBadLOB, len(fx))
		}
		cur := int(binary.LittleEndian.Uint16(fx[12:]))
		var out []byte
		for i := 0; i < cur; i++ {
			at := 20 + 12*i
			if at+12 > len(fx) {
				return nil, fmt.Errorf("%w: large root pointer %d overruns", errBadLOB, i)
			}
			childPage := binary.LittleEndian.Uint32(fx[at+4:])
			childSlot := binary.LittleEndian.Uint16(fx[at+10:])
			chunk, err := d.readLOBAt(childPage, childSlot, depth+1, total)
			if err != nil {
				return nil, err
			}
			out = append(out, chunk...)
			total += len(chunk)
			if total > maxLOB {
				return nil, fmt.Errorf("%w: value exceeds %d bytes", errBadLOB, maxLOB)
			}
		}
		return out, nil
	case 2: // INTERNAL: pointers of 16 bytes from 16
		if len(fx) < 16 {
			return nil, fmt.Errorf("%w: internal node is %d bytes", errBadLOB, len(fx))
		}
		cur := int(binary.LittleEndian.Uint16(fx[12:]))
		var out []byte
		for i := 0; i < cur; i++ {
			at := 16 + 16*i
			if at+16 > len(fx) {
				return nil, fmt.Errorf("%w: internal pointer %d overruns", errBadLOB, i)
			}
			childPage := binary.LittleEndian.Uint32(fx[at+8:])
			childSlot := binary.LittleEndian.Uint16(fx[at+14:])
			chunk, err := d.readLOBAt(childPage, childSlot, depth+1, total)
			if err != nil {
				return nil, err
			}
			out = append(out, chunk...)
			total += len(chunk)
			if total > maxLOB {
				return nil, fmt.Errorf("%w: value exceeds %d bytes", errBadLOB, maxLOB)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: unknown LOB structure type %d", errBadLOB, typ)
}
