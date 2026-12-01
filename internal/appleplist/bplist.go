package appleplist

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
	"unicode/utf16"
)

const (
	bplistHeaderSize  = 8
	bplistTrailerSize = 32
	bplistMinSize     = bplistHeaderSize + bplistTrailerSize
)

type bplistDecoder struct {
	data              []byte
	offsets           []uint64
	offsetTableOffset uint64
	numObjects        uint64
	objectRefSize     int
	visiting          map[uint64]bool
	expanded          uint64
	maxExpanded       uint64
}

func parseBinary(data []byte) (any, error) {
	if len(data) < bplistMinSize {
		return nil, fmt.Errorf("%w: binary plist too short (%d bytes)", ErrInvalidFormat, len(data))
	}
	if !bytes.Equal(data[:bplistHeaderSize], bplistMagic) {
		return nil, fmt.Errorf("%w: invalid binary plist magic", ErrInvalidFormat)
	}

	trailerStart := uint64(len(data) - bplistTrailerSize)
	trailer := data[trailerStart:]

	offsetIntSize := int(trailer[6])
	objectRefSize := int(trailer[7])
	if !isValidIntWidth(offsetIntSize) {
		return nil, fmt.Errorf("%w: invalid offsetIntSize %d", ErrInvalidFormat, offsetIntSize)
	}
	if !isValidIntWidth(objectRefSize) {
		return nil, fmt.Errorf("%w: invalid objectRefSize %d", ErrInvalidFormat, objectRefSize)
	}

	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if numObjects == 0 {
		return nil, fmt.Errorf("%w: zero objects in binary plist", ErrInvalidFormat)
	}
	if numObjects > MaxObjects {
		return nil, fmt.Errorf("%w: %d objects (limit %d)", ErrMaxObjects, numObjects, MaxObjects)
	}
	if topObject >= numObjects {
		return nil, fmt.Errorf("%w: topObject %d >= numObjects %d", ErrInvalidFormat, topObject, numObjects)
	}
	if offsetTableOffset < bplistHeaderSize || offsetTableOffset > trailerStart {
		return nil, fmt.Errorf("%w: offsetTableOffset %d out of range [%d, %d]", ErrInvalidFormat, offsetTableOffset, bplistHeaderSize, trailerStart)
	}

	// numObjects <= MaxObjects (200000) and offsetIntSize <= 8, so this cannot overflow.
	tableBytes := numObjects * uint64(offsetIntSize)
	if tableBytes > trailerStart-offsetTableOffset {
		return nil, fmt.Errorf("%w: offset table overflows trailer boundary", ErrInvalidFormat)
	}

	offsets := make([]uint64, numObjects)
	pos := offsetTableOffset
	for i := uint64(0); i < numObjects; i++ {
		off := readBigEndianUint(data[pos : pos+uint64(offsetIntSize)])
		if off < bplistHeaderSize || off >= offsetTableOffset {
			return nil, fmt.Errorf("%w: object %d offset %d out of range [%d, %d)", ErrInvalidFormat, i, off, bplistHeaderSize, offsetTableOffset)
		}
		offsets[i] = off
		pos += uint64(offsetIntSize)
	}

	dec := &bplistDecoder{
		data:              data,
		offsets:           offsets,
		offsetTableOffset: offsetTableOffset,
		numObjects:        numObjects,
		objectRefSize:     objectRefSize,
		visiting:          make(map[uint64]bool, 16),
		maxExpanded:       uint64(MaxObjects) * 4,
	}

	return dec.decodeObject(topObject, 0)
}

func isValidIntWidth(n int) bool {
	return n == 1 || n == 2 || n == 4 || n == 8
}

func readBigEndianUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}

func (d *bplistDecoder) decodeObject(ref uint64, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("%w: depth %d exceeds %d", ErrMaxDepth, depth, MaxDepth)
	}
	if ref >= d.numObjects {
		return nil, fmt.Errorf("%w: object ref %d out of range [0, %d)", ErrInvalidFormat, ref, d.numObjects)
	}
	if d.visiting[ref] {
		return nil, fmt.Errorf("%w: object ref %d", ErrCyclicRef, ref)
	}

	d.expanded++
	if d.expanded > d.maxExpanded {
		return nil, fmt.Errorf("%w: expanded object references exceed limit %d", ErrMaxObjects, d.maxExpanded)
	}

	d.visiting[ref] = true
	defer delete(d.visiting, ref)

	off := d.offsets[ref]
	if off < bplistHeaderSize || off >= d.offsetTableOffset {
		return nil, fmt.Errorf("%w: object offset %d out of bounds", ErrInvalidFormat, off)
	}

	marker := d.data[off]
	objType := marker & 0xF0
	objInfo := marker & 0x0F
	pos := off + 1

	switch objType {
	case 0x00:
		switch objInfo {
		case 0x00, 0x0F:
			return nil, nil
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		default:
			return nil, fmt.Errorf("%w: unknown simple marker 0x%02x", ErrInvalidFormat, marker)
		}

	case 0x10:
		return d.decodeInt(pos, objInfo)

	case 0x20:
		return d.decodeReal(pos, objInfo)

	case 0x30:
		if objInfo != 0x03 {
			return nil, fmt.Errorf("%w: invalid date marker 0x%02x", ErrInvalidFormat, marker)
		}
		if d.offsetTableOffset-pos < 8 {
			return nil, fmt.Errorf("%w: truncated date object", ErrInvalidFormat)
		}
		bits := binary.BigEndian.Uint64(d.data[pos : pos+8])
		sec := math.Float64frombits(bits)
		return cocoaSecondsToTime(sec), nil

	case 0x40:
		count, nextPos, err := d.readCount(pos, objInfo)
		if err != nil {
			return nil, err
		}
		if count > d.offsetTableOffset-nextPos {
			return nil, fmt.Errorf("%w: data length %d exceeds bounds", ErrInvalidFormat, count)
		}
		out := make([]byte, count)
		copy(out, d.data[nextPos:nextPos+count])
		return out, nil

	case 0x50, 0x70:
		// 0x5n: ASCII string; 0x7n: UTF-8 string (CoreFoundation extension).
		count, nextPos, err := d.readCount(pos, objInfo)
		if err != nil {
			return nil, err
		}
		if count > d.offsetTableOffset-nextPos {
			return nil, fmt.Errorf("%w: string length %d exceeds bounds", ErrInvalidFormat, count)
		}
		return string(d.data[nextPos : nextPos+count]), nil

	case 0x60:
		count, nextPos, err := d.readCount(pos, objInfo)
		if err != nil {
			return nil, err
		}
		if count > (d.offsetTableOffset-nextPos)/2 {
			return nil, fmt.Errorf("%w: UTF-16BE string length %d exceeds bounds", ErrInvalidFormat, count)
		}
		u16 := make([]uint16, count)
		for i := uint64(0); i < count; i++ {
			idx := nextPos + i*2
			u16[i] = binary.BigEndian.Uint16(d.data[idx : idx+2])
		}
		return string(utf16.Decode(u16)), nil

	case 0x80:
		size := uint64(objInfo) + 1
		if size > d.offsetTableOffset-pos {
			return nil, fmt.Errorf("%w: UID size %d exceeds bounds", ErrInvalidFormat, size)
		}
		b := d.data[pos : pos+size]
		if size > 8 {
			for _, hi := range b[:size-8] {
				if hi != 0 {
					return nil, fmt.Errorf("%w: UID value overflows uint64", ErrInvalidFormat)
				}
			}
			b = b[size-8:]
		}
		return UID(readBigEndianUint(b)), nil

	case 0xA0, 0xC0:
		// 0xAn: Array; 0xCn: Set (both decoded as []any).
		count, nextPos, err := d.readCount(pos, objInfo)
		if err != nil {
			return nil, err
		}
		if count > MaxObjects {
			return nil, fmt.Errorf("%w: array count %d exceeds limit %d", ErrMaxObjects, count, MaxObjects)
		}
		refSize := uint64(d.objectRefSize)
		if count > (d.offsetTableOffset-nextPos)/refSize {
			return nil, fmt.Errorf("%w: array refs (%d) exceed bounds", ErrInvalidFormat, count)
		}
		arr := make([]any, count)
		p := nextPos
		for i := uint64(0); i < count; i++ {
			elemRef := readBigEndianUint(d.data[p : p+refSize])
			p += refSize
			val, err := d.decodeObject(elemRef, depth+1)
			if err != nil {
				return nil, err
			}
			arr[i] = val
		}
		return arr, nil

	case 0xD0:
		count, nextPos, err := d.readCount(pos, objInfo)
		if err != nil {
			return nil, err
		}
		if count > MaxObjects {
			return nil, fmt.Errorf("%w: dict count %d exceeds limit %d", ErrMaxObjects, count, MaxObjects)
		}
		refSize := uint64(d.objectRefSize)
		if count > (d.offsetTableOffset-nextPos)/(2*refSize) {
			return nil, fmt.Errorf("%w: dict refs (%d pairs) exceed bounds", ErrInvalidFormat, count)
		}
		keysPos := nextPos
		valsPos := nextPos + count*refSize
		m := make(map[string]any, count)
		for i := uint64(0); i < count; i++ {
			kRef := readBigEndianUint(d.data[keysPos+i*refSize : keysPos+(i+1)*refSize])
			vRef := readBigEndianUint(d.data[valsPos+i*refSize : valsPos+(i+1)*refSize])
			kVal, err := d.decodeObject(kRef, depth+1)
			if err != nil {
				return nil, err
			}
			vVal, err := d.decodeObject(vRef, depth+1)
			if err != nil {
				return nil, err
			}
			m[stringifyKey(kVal)] = vVal
		}
		return m, nil

	default:
		return nil, fmt.Errorf("%w: unsupported object marker 0x%02x", ErrInvalidFormat, marker)
	}
}

func (d *bplistDecoder) decodeInt(pos uint64, objInfo byte) (int64, error) {
	if objInfo > 4 {
		return 0, fmt.Errorf("%w: unsupported integer width exponent %d", ErrInvalidFormat, objInfo)
	}
	size := uint64(1) << objInfo
	if size > d.offsetTableOffset-pos {
		return 0, fmt.Errorf("%w: truncated %d-byte integer", ErrInvalidFormat, size)
	}
	b := d.data[pos : pos+size]
	switch size {
	case 1:
		return int64(b[0]), nil
	case 2:
		return int64(binary.BigEndian.Uint16(b)), nil
	case 4:
		return int64(binary.BigEndian.Uint32(b)), nil
	case 8:
		return int64(binary.BigEndian.Uint64(b)), nil
	case 16:
		hi := int64(binary.BigEndian.Uint64(b[0:8]))
		lo := binary.BigEndian.Uint64(b[8:16])
		if hi == 0 && lo <= math.MaxInt64 {
			return int64(lo), nil
		}
		if hi == -1 && lo >= (1<<63) {
			return int64(lo), nil
		}
		if hi < 0 {
			return math.MinInt64, nil
		}
		return math.MaxInt64, nil
	default:
		return 0, fmt.Errorf("%w: invalid integer width %d", ErrInvalidFormat, size)
	}
}

func (d *bplistDecoder) decodeReal(pos uint64, objInfo byte) (float64, error) {
	switch objInfo {
	case 2:
		if d.offsetTableOffset-pos < 4 {
			return 0, fmt.Errorf("%w: truncated float32", ErrInvalidFormat)
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(d.data[pos : pos+4]))), nil
	case 3:
		if d.offsetTableOffset-pos < 8 {
			return 0, fmt.Errorf("%w: truncated float64", ErrInvalidFormat)
		}
		return math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8])), nil
	default:
		return 0, fmt.Errorf("%w: unsupported real width exponent %d", ErrInvalidFormat, objInfo)
	}
}

func (d *bplistDecoder) readCount(pos uint64, objInfo byte) (uint64, uint64, error) {
	if objInfo < 0x0F {
		return uint64(objInfo), pos, nil
	}
	if pos >= d.offsetTableOffset {
		return 0, 0, fmt.Errorf("%w: truncated extended count marker", ErrInvalidFormat)
	}
	intMarker := d.data[pos]
	pos++
	if intMarker&0xF0 != 0x10 {
		return 0, 0, fmt.Errorf("%w: extended count expected int marker, got 0x%02x", ErrInvalidFormat, intMarker)
	}
	intExp := intMarker & 0x0F
	if intExp > 3 {
		return 0, 0, fmt.Errorf("%w: unsupported extended count width exponent %d", ErrInvalidFormat, intExp)
	}
	size := uint64(1) << intExp
	if size > d.offsetTableOffset-pos {
		return 0, 0, fmt.Errorf("%w: truncated extended count integer", ErrInvalidFormat)
	}
	b := d.data[pos : pos+size]
	var count uint64
	switch size {
	case 1:
		count = uint64(b[0])
	case 2:
		count = uint64(binary.BigEndian.Uint16(b))
	case 4:
		count = uint64(binary.BigEndian.Uint32(b))
	case 8:
		v := int64(binary.BigEndian.Uint64(b))
		if v < 0 {
			return 0, 0, fmt.Errorf("%w: negative extended count %d", ErrInvalidFormat, v)
		}
		count = uint64(v)
	}
	return count, pos + size, nil
}

func stringifyKey(k any) string {
	switch x := k.(type) {
	case nil:
		return ""
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case UID:
		return strconv.FormatUint(uint64(x), 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

// EncodeBinary encodes v into a deterministic Apple binary property list v00
// (bplist00). Supported Go types: nil, bool, signed/unsigned integers,
// float32/float64, time.Time, []byte, string (ASCII and UTF-16BE), UID,
// []any, []string, map[string]any, and map[string]string.
func EncodeBinary(v any) ([]byte, error) {
	enc := &bplistEncoder{}
	if _, err := enc.flatten(v, 0); err != nil {
		return nil, err
	}

	numObjects := uint64(len(enc.nodes))
	objRefSize := minIntWidth(numObjects)

	// Header + encoded objects.
	buf := make([]byte, 0, 128)
	buf = append(buf, bplistMagic...)

	offsets := make([]uint64, numObjects)
	for i, n := range enc.nodes {
		offsets[i] = uint64(len(buf))
		buf = appendEncodedNode(buf, n, objRefSize)
		if len(buf) > MaxPlistBytes {
			return nil, fmt.Errorf("%w: encoded binary plist exceeds %d bytes", ErrTooLarge, MaxPlistBytes)
		}
	}

	offsetTableOffset := uint64(len(buf))
	offsetIntSize := minIntWidth(offsetTableOffset)

	for _, off := range offsets {
		buf = appendBigEndianUint(buf, off, offsetIntSize)
	}

	var trailer [bplistTrailerSize]byte
	trailer[6] = byte(offsetIntSize)
	trailer[7] = byte(objRefSize)
	binary.BigEndian.PutUint64(trailer[8:16], numObjects)
	binary.BigEndian.PutUint64(trailer[16:24], 0) // topObject is always index 0
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	buf = append(buf, trailer[:]...)

	if len(buf) > MaxPlistBytes {
		return nil, fmt.Errorf("%w: encoded binary plist exceeds %d bytes", ErrTooLarge, MaxPlistBytes)
	}
	return buf, nil
}

type encNodeKind uint8

const (
	encNull encNodeKind = iota
	encBool
	encInt
	encUint64High // uint64 > math.MaxInt64 (encoded as 16-byte signed)
	encFloat32
	encFloat64
	encDate
	encData
	encString
	encUID
	encArray
	encDict
)

type encNode struct {
	kind     encNodeKind
	boolVal  bool
	intVal   int64
	uintVal  uint64
	f32Val   float32
	f64Val   float64
	timeVal  time.Time
	bytesVal []byte
	strVal   string
	refs     []uint64 // elements for array; keys followed by values for dict
}

type bplistEncoder struct {
	nodes []encNode
}

func (e *bplistEncoder) addNode(n encNode) (uint64, error) {
	if len(e.nodes) >= MaxObjects {
		return 0, fmt.Errorf("%w: cannot encode more than %d objects", ErrMaxObjects, MaxObjects)
	}
	idx := uint64(len(e.nodes))
	e.nodes = append(e.nodes, n)
	return idx, nil
}

func (e *bplistEncoder) flatten(v any, depth int) (uint64, error) {
	if depth > MaxDepth {
		return 0, fmt.Errorf("%w: depth %d exceeds %d", ErrMaxDepth, depth, MaxDepth)
	}

	switch x := v.(type) {
	case nil:
		return e.addNode(encNode{kind: encNull})
	case bool:
		return e.addNode(encNode{kind: encBool, boolVal: x})
	case int:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case int8:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case int16:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case int32:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case int64:
		return e.addNode(encNode{kind: encInt, intVal: x})
	case uint:
		if uint64(x) > math.MaxInt64 {
			return e.addNode(encNode{kind: encUint64High, uintVal: uint64(x)})
		}
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case uint8:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case uint16:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case uint32:
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case uint64:
		if x > math.MaxInt64 {
			return e.addNode(encNode{kind: encUint64High, uintVal: x})
		}
		return e.addNode(encNode{kind: encInt, intVal: int64(x)})
	case float32:
		return e.addNode(encNode{kind: encFloat32, f32Val: x})
	case float64:
		return e.addNode(encNode{kind: encFloat64, f64Val: x})
	case time.Time:
		return e.addNode(encNode{kind: encDate, timeVal: x})
	case []byte:
		cp := make([]byte, len(x))
		copy(cp, x)
		return e.addNode(encNode{kind: encData, bytesVal: cp})
	case string:
		return e.addNode(encNode{kind: encString, strVal: x})
	case UID:
		return e.addNode(encNode{kind: encUID, uintVal: uint64(x)})
	case []any:
		idx, err := e.addNode(encNode{kind: encArray})
		if err != nil {
			return 0, err
		}
		refs := make([]uint64, len(x))
		for i, elem := range x {
			r, err := e.flatten(elem, depth+1)
			if err != nil {
				return 0, err
			}
			refs[i] = r
		}
		e.nodes[idx].refs = refs
		return idx, nil
	case []string:
		idx, err := e.addNode(encNode{kind: encArray})
		if err != nil {
			return 0, err
		}
		refs := make([]uint64, len(x))
		for i, s := range x {
			r, err := e.flatten(s, depth+1)
			if err != nil {
				return 0, err
			}
			refs[i] = r
		}
		e.nodes[idx].refs = refs
		return idx, nil
	case map[string]any:
		idx, err := e.addNode(encNode{kind: encDict})
		if err != nil {
			return 0, err
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		refs := make([]uint64, len(keys)*2)
		for i, k := range keys {
			kr, err := e.flatten(k, depth+1)
			if err != nil {
				return 0, err
			}
			vr, err := e.flatten(x[k], depth+1)
			if err != nil {
				return 0, err
			}
			refs[i] = kr
			refs[len(keys)+i] = vr
		}
		e.nodes[idx].refs = refs
		return idx, nil
	case map[string]string:
		idx, err := e.addNode(encNode{kind: encDict})
		if err != nil {
			return 0, err
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		refs := make([]uint64, len(keys)*2)
		for i, k := range keys {
			kr, err := e.flatten(k, depth+1)
			if err != nil {
				return 0, err
			}
			vr, err := e.flatten(x[k], depth+1)
			if err != nil {
				return 0, err
			}
			refs[i] = kr
			refs[len(keys)+i] = vr
		}
		e.nodes[idx].refs = refs
		return idx, nil
	default:
		return 0, fmt.Errorf("appleplist: unsupported type for binary encoding: %T", v)
	}
}

func appendEncodedNode(buf []byte, n encNode, refSize int) []byte {
	switch n.kind {
	case encNull:
		return append(buf, 0x00)
	case encBool:
		if n.boolVal {
			return append(buf, 0x09)
		}
		return append(buf, 0x08)
	case encInt:
		return appendEncodedInt(buf, n.intVal)
	case encUint64High:
		buf = append(buf, 0x14, 0, 0, 0, 0, 0, 0, 0, 0)
		return binary.BigEndian.AppendUint64(buf, n.uintVal)
	case encFloat32:
		buf = append(buf, 0x22)
		return binary.BigEndian.AppendUint32(buf, math.Float32bits(n.f32Val))
	case encFloat64:
		buf = append(buf, 0x23)
		return binary.BigEndian.AppendUint64(buf, math.Float64bits(n.f64Val))
	case encDate:
		buf = append(buf, 0x33)
		sec := float64(n.timeVal.Unix()-MacEpochUnixOffset) + float64(n.timeVal.Nanosecond())/1e9
		return binary.BigEndian.AppendUint64(buf, math.Float64bits(sec))
	case encData:
		buf = appendTypeAndCount(buf, 0x40, uint64(len(n.bytesVal)))
		return append(buf, n.bytesVal...)
	case encString:
		if isPureASCII(n.strVal) {
			buf = appendTypeAndCount(buf, 0x50, uint64(len(n.strVal)))
			return append(buf, n.strVal...)
		}
		u16 := utf16.Encode([]rune(n.strVal))
		buf = appendTypeAndCount(buf, 0x60, uint64(len(u16)))
		for _, cu := range u16 {
			buf = binary.BigEndian.AppendUint16(buf, cu)
		}
		return buf
	case encUID:
		w := minIntWidth(n.uintVal)
		buf = append(buf, 0x80|byte(w-1))
		return appendBigEndianUint(buf, n.uintVal, w)
	case encArray:
		buf = appendTypeAndCount(buf, 0xA0, uint64(len(n.refs)))
		for _, r := range n.refs {
			buf = appendBigEndianUint(buf, r, refSize)
		}
		return buf
	case encDict:
		count := uint64(len(n.refs) / 2)
		buf = appendTypeAndCount(buf, 0xD0, count)
		for _, r := range n.refs {
			buf = appendBigEndianUint(buf, r, refSize)
		}
		return buf
	default:
		return append(buf, 0x00)
	}
}

func appendEncodedInt(buf []byte, v int64) []byte {
	switch {
	case v < 0:
		// Per Apple CFBinaryPList spec, negative integers are always 8-byte signed.
		buf = append(buf, 0x13)
		return binary.BigEndian.AppendUint64(buf, uint64(v))
	case v <= 0xFF:
		return append(buf, 0x10, byte(v))
	case v <= 0xFFFF:
		buf = append(buf, 0x11)
		return binary.BigEndian.AppendUint16(buf, uint16(v))
	case v <= 0xFFFFFFFF:
		buf = append(buf, 0x12)
		return binary.BigEndian.AppendUint32(buf, uint32(v))
	default:
		buf = append(buf, 0x13)
		return binary.BigEndian.AppendUint64(buf, uint64(v))
	}
}

func appendTypeAndCount(buf []byte, typeNibble byte, count uint64) []byte {
	if count < 0x0F {
		return append(buf, typeNibble|byte(count))
	}
	buf = append(buf, typeNibble|0x0F)
	switch {
	case count <= 0xFF:
		return append(buf, 0x10, byte(count))
	case count <= 0xFFFF:
		buf = append(buf, 0x11)
		return binary.BigEndian.AppendUint16(buf, uint16(count))
	case count <= 0xFFFFFFFF:
		buf = append(buf, 0x12)
		return binary.BigEndian.AppendUint32(buf, uint32(count))
	default:
		buf = append(buf, 0x13)
		return binary.BigEndian.AppendUint64(buf, count)
	}
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func minIntWidth(maxVal uint64) int {
	switch {
	case maxVal <= 0xFF:
		return 1
	case maxVal <= 0xFFFF:
		return 2
	case maxVal <= 0xFFFFFFFF:
		return 4
	default:
		return 8
	}
}

func appendBigEndianUint(buf []byte, v uint64, width int) []byte {
	switch width {
	case 1:
		return append(buf, byte(v))
	case 2:
		return binary.BigEndian.AppendUint16(buf, uint16(v))
	case 4:
		return binary.BigEndian.AppendUint32(buf, uint32(v))
	default:
		return binary.BigEndian.AppendUint64(buf, v)
	}
}
