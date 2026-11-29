package mssqlxe

// Native pure-Go reader for SQL Server Extended Events (.xel) files.
//
// There is no public specification of the .xel layout. Every structure below
// was derived black-box from real engine/component-written files and is
// accepted only because its decoded output was compared, event by event and
// value by value, with Microsoft's own XELite 2024.2.5.1 reading of the same
// files (see docs/xel-native-reader.md). Anything the comparison did not
// cover fails closed instead of being guessed: an unknown buffer type, value
// type, layout inconsistency, overrun or trailing byte is an error for the
// whole source, never a silently skipped record.
//
// Bounds: the file is read one buffer at a time (each buffer capped), the
// metadata catalogue is capped, every length is checked against the buffer it
// lives in, and a single event's rendered size is capped. No evidence content
// is executed or interpreted beyond typed value rendering.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ErrXELCorrupt marks a structural failure of a native .xel read: the file is
// truncated, malformed, or uses a layout/value type this reader has not been
// validated on. The source fails as a whole; nothing emitted before the
// failure is complete coverage.
var ErrXELCorrupt = errors.New("mssqlxe: native .xel structure not accepted")

// ErrXELLimit marks a native read stopped by a resource bound (buffer size,
// metadata size, rendered event size). It is a limit, not damage.
var ErrXELLimit = errors.New("mssqlxe: native .xel resource limit reached")

const (
	xelFileHeaderSize = 512
	xelBufferHeader   = 0x20 // fixed prefix every buffer header shares
	xelMetaHeaderLen  = 0x4c
	xelEventHeaderLen = 0x4d
	xelMaxBuffer      = 64 << 20
	xelMaxMetaBytes   = 64 << 20
	xelMaxMetaObjects = 1 << 20
	xelMaxEventRender = 4 << 20
	xelMaxFileSize    = 1 << 30
	xelNativeReader   = "tracefall-native-xel/1"
	xelTicksPerSecond = 10_000_000
	// Non-zero filetime values observed in the five CDC exports (XELite parity
	// proven only inside this window).
	xelFiletimeProvenMin = 134143065122433333
	xelFiletimeProvenMax = 134143534530833333
	xelRecordHeaderLen   = 24
)

// xelBufferChecksum is the buffer checksum XELite verifies: the complement of
// CRC-32 (IEEE) over the LAST 1024 bytes of the buffer's data (all of it when
// shorter). Established black-box on every buffer of the case sample set and
// by XELite's own accept/reject behaviour. It does not cover earlier bytes of
// a longer buffer, so it is a torn-write check, not content integrity.
func xelBufferChecksum(data []byte) uint32 {
	if len(data) > 1024 {
		data = data[len(data)-1024:]
	}
	return ^crc32.ChecksumIEEE(data)
}

func xelErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrXELCorrupt, fmt.Sprintf(format, a...))
}

func xelLimit(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrXELLimit, fmt.Sprintf(format, a...))
}

type xelRef struct {
	Pkg  uint8
	ID   uint16
	Kind uint8
}

const (
	xelKindEvent   = 0x00
	xelKindAction  = 0x10
	xelKindMap     = 0x30
	xelKindType    = 0x60
	xelKindPackage = 0x80
)

type xelType struct {
	name  string
	size  int
	flags uint8
}

type xelMap struct {
	name    string
	size    int
	bitmap  bool
	keys    []uint32
	values  []string
	byKey   map[uint32]string
	signatu string
}

type xelColumn struct {
	ref   xelRef
	name  string
	off   int
	flags uint16
}

type xelEventDef struct {
	pkgName string
	name    string
	uuid    string
	nfix    int
	data    []xelColumn
	baseFT  uint64
	freq    uint64
	sig     string
}

type xelActionDef struct {
	pkgName string
	name    string
	typ     xelRef
	sig     string
}

type xelCatalog struct {
	session    [16]byte
	hasSession bool
	types      map[xelRef]*xelType
	maps       map[xelRef]*xelMap
	events     map[xelRef]*xelEventDef
	actions    map[xelRef]*xelActionDef
	objects    int
	metaBytes  int
}

func newXELCatalog() *xelCatalog {
	return &xelCatalog{types: map[xelRef]*xelType{}, maps: map[xelRef]*xelMap{}, events: map[xelRef]*xelEventDef{}, actions: map[xelRef]*xelActionDef{}}
}

// xelValue is one typed field/action value, rendered as XELite's protocol
// helper renders it: Type is the .NET type name, JSON the JSON value, Text
// the same text the existing reader-protocol decoder stores.
type xelValue struct {
	Name        string
	Type        string
	JSON        json.RawMessage
	Text        string
	ActivityID  string
	ActivitySeq string
	Note        string
}

// xelRow is one decoded event record.
type xelRow struct {
	Ordinal     int64
	Name        string
	Package     string
	UUID        string
	Timestamp   time.Time
	Start, End  int64
	RecordFlags uint16
	Fields      []xelValue
	Actions     []xelValue
	Notes       []string
}

// xelStats is the per-file coverage of a native read.
type xelStats struct {
	Buffers          int
	MetadataBuffers  int
	EventBuffers     int
	ChecksumVerified int
	Events           int64
	UnmappedValues   int64
	NonDefaultFreq   bool
	FileGUID         string
	Session          string
}

type xelBuf struct {
	b   []byte
	o   int
	end int
	at  int64 // absolute file offset of b[0]
}

func (r *xelBuf) need(n int) error {
	if n < 0 || r.o > r.end || r.end-r.o < n {
		return xelErr("structure overruns its buffer at file offset %d", r.at+int64(r.o))
	}
	return nil
}
func (r *xelBuf) u8() (uint8, error) {
	if err := r.need(1); err != nil {
		return 0, err
	}
	v := r.b[r.o]
	r.o++
	return v, nil
}
func (r *xelBuf) u16() (uint16, error) {
	if err := r.need(2); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint16(r.b[r.o:])
	r.o += 2
	return v, nil
}
func (r *xelBuf) u32() (uint32, error) {
	if err := r.need(4); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint32(r.b[r.o:])
	r.o += 4
	return v, nil
}
func (r *xelBuf) u64() (uint64, error) {
	if err := r.need(8); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint64(r.b[r.o:])
	r.o += 8
	return v, nil
}
func (r *xelBuf) raw(n int) ([]byte, error) {
	if err := r.need(n); err != nil {
		return nil, err
	}
	v := r.b[r.o : r.o+n]
	r.o += n
	return v, nil
}

// wstr reads a NUL-terminated UTF-16LE metadata string.
func (r *xelBuf) wstr() (string, error) {
	start := r.o
	for {
		if err := r.need(2); err != nil {
			return "", err
		}
		if r.b[r.o] == 0 && r.b[r.o+1] == 0 {
			s := decodeUTF16(r.b[start:r.o])
			r.o += 2
			return s, nil
		}
		r.o += 2
	}
}
func (r *xelBuf) ref() (xelRef, error) {
	b, err := r.raw(4)
	if err != nil {
		return xelRef{}, err
	}
	return xelRef{Pkg: b[0], ID: binary.LittleEndian.Uint16(b[1:]), Kind: b[3]}, nil
}

// def5 reads an object definition header: flags, package index, id, kind.
func (r *xelBuf) def5(kind uint8) (uint8, xelRef, error) {
	if _, err := r.raw(3); err != nil { // per-object prefix; semantics not established
		return 0, xelRef{}, err
	}
	flags, err := r.u8()
	if err != nil {
		return 0, xelRef{}, err
	}
	ref, err := r.ref()
	if err != nil {
		return 0, xelRef{}, err
	}
	if ref.Kind != kind {
		return 0, xelRef{}, xelErr("metadata object kind %#x where %#x expected at file offset %d", ref.Kind, kind, r.at+int64(r.o)-5)
	}
	return flags, ref, nil
}

func decodeUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	s := string(utf16.Decode(u))
	if len(b)%2 == 1 {
		s += "\uFFFD"
	}
	return s
}

func guidString(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(b[0:]), binary.LittleEndian.Uint16(b[4:]), binary.LittleEndian.Uint16(b[6:]), b[8:10], b[10:16])
}

func (c *xelCatalog) count(n int) error {
	c.objects += n
	if n < 0 || c.objects > xelMaxMetaObjects {
		return xelLimit("metadata catalogue exceeds %d objects", xelMaxMetaObjects)
	}
	return nil
}

// parseMetadata reads every package section of one metadata buffer payload.
func (c *xelCatalog) parseMetadata(b []byte, at int64) error {
	c.metaBytes += len(b)
	if c.metaBytes > xelMaxMetaBytes {
		return xelLimit("metadata exceeds %d bytes", xelMaxMetaBytes)
	}
	p := 0
	for p < len(b) {
		if len(b)-p < 6 {
			return xelErr("truncated metadata section header at file offset %d", at+int64(p))
		}
		if v := binary.LittleEndian.Uint16(b[p:]); v != 10 {
			return xelErr("metadata section version %d at file offset %d", v, at+int64(p))
		}
		n := int(binary.LittleEndian.Uint32(b[p+2:]))
		if n < 6 || n > len(b)-p {
			return xelErr("metadata section length %d out of bounds at file offset %d", n, at+int64(p))
		}
		if err := c.parseSection(b[p:p+n], at+int64(p)); err != nil {
			return err
		}
		p += n
	}
	return nil
}

func (c *xelCatalog) parseSection(b []byte, at int64) error {
	r := &xelBuf{b: b, o: 6, end: len(b), at: at}
	sess, err := r.raw(16)
	if err != nil {
		return err
	}
	var s [16]byte
	copy(s[:], sess)
	if c.hasSession && s != c.session {
		return xelErr("metadata session GUID changes within one file at file offset %d", at)
	}
	c.session, c.hasSession = s, true
	if _, err = r.raw(10); err != nil {
		return err
	}
	baseFT, err := r.u64()
	if err != nil {
		return err
	}
	freq, err := r.u64()
	if err != nil {
		return err
	}
	if freq == 0 {
		return xelErr("zero timestamp frequency at file offset %d", at)
	}
	_, pkgRef, err := r.def5(xelKindPackage)
	if err != nil {
		return err
	}
	pkgName, err := r.wstr()
	if err != nil {
		return err
	}
	if _, err = r.wstr(); err != nil {
		return err
	}
	if _, err = r.raw(32); err != nil { // package GUID, module GUID
		return err
	}
	if z, err := r.u16(); err != nil || z != 0 {
		if err == nil {
			err = xelErr("package %q header pad %d at file offset %d", pkgName, z, at)
		}
		return err
	}
	tab, err := r.u32()
	if err != nil {
		return err
	}
	if tab != 8 {
		return xelErr("package %q object table has %d entries, 8 validated", pkgName, tab)
	}
	if _, err = r.raw(int(tab) * 12); err != nil {
		return err
	}
	// Events.
	n, err := r.u32()
	if err != nil {
		return err
	}
	if err = c.count(int(n)); err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		if err := c.parseEventDef(r, pkgRef.Pkg, pkgName, baseFT, freq); err != nil {
			return err
		}
	}
	// Actions.
	if n, err = r.u32(); err != nil {
		return err
	}
	if err = c.count(int(n)); err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		_, ref, err := r.def5(xelKindAction)
		if err != nil {
			return err
		}
		name, err := r.wstr()
		if err != nil {
			return err
		}
		desc, err := r.wstr()
		if err != nil {
			return err
		}
		typ, err := r.ref()
		if err != nil {
			return err
		}
		tail, err := r.raw(8)
		if err != nil {
			return err
		}
		a := &xelActionDef{pkgName: pkgName, name: name, typ: typ, sig: fmt.Sprintf("%s|%s|%s|%v|%x", pkgName, name, desc, typ, tail)}
		if old, ok := c.actions[ref]; ok && old.sig != a.sig {
			return xelErr("conflicting redefinition of action %v", ref)
		}
		c.actions[ref] = a
	}
	// Maps.
	if n, err = r.u32(); err != nil {
		return err
	}
	if err = c.count(int(n)); err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		flags, ref, err := r.def5(xelKindMap)
		if err != nil {
			return err
		}
		name, err := r.wstr()
		if err != nil {
			return err
		}
		if _, err = r.wstr(); err != nil {
			return err
		}
		size, err := r.u8()
		if err != nil {
			return err
		}
		if size != 1 && size != 2 && size != 4 && size != 8 {
			return xelErr("map %q value size %d", name, size)
		}
		cnt, err := r.u16()
		if err != nil {
			return err
		}
		if err = c.count(int(cnt)); err != nil {
			return err
		}
		m := &xelMap{name: name, size: int(size), bitmap: flags&1 != 0, byKey: map[uint32]string{}}
		var sig strings.Builder
		fmt.Fprintf(&sig, "%s|%d|%d", name, flags, size)
		for j := uint16(0); j < cnt; j++ {
			k, err := r.u32()
			if err != nil {
				return err
			}
			v, err := r.wstr()
			if err != nil {
				return err
			}
			if _, dup := m.byKey[k]; dup {
				return xelErr("map %q repeats key %d", name, k)
			}
			m.keys = append(m.keys, k)
			m.values = append(m.values, v)
			m.byKey[k] = v
			fmt.Fprintf(&sig, "|%d=%s", k, v)
		}
		m.signatu = sig.String()
		if old, ok := c.maps[ref]; ok && old.signatu != m.signatu {
			return xelErr("conflicting redefinition of map %v", ref)
		}
		c.maps[ref] = m
	}
	// Types.
	if n, err = r.u32(); err != nil {
		return err
	}
	if err = c.count(int(n)); err != nil {
		return err
	}
	for i := uint32(0); i < n; i++ {
		flags, ref, err := r.def5(xelKindType)
		if err != nil {
			return err
		}
		name, err := r.wstr()
		if err != nil {
			return err
		}
		if _, err = r.wstr(); err != nil {
			return err
		}
		size, err := r.u8()
		if err != nil {
			return err
		}
		t := &xelType{name: name, size: int(size), flags: flags}
		if old, ok := c.types[ref]; ok && *old != *t {
			return xelErr("conflicting redefinition of type %v", ref)
		}
		c.types[ref] = t
	}
	// Sections are padded to 8 bytes; anything longer is unexplained content.
	if rest := r.end - r.o; rest < 0 || rest >= 8 {
		return xelErr("package %q leaves %d unexplained bytes at file offset %d", pkgName, rest, at+int64(r.o))
	}
	return nil
}

func (c *xelCatalog) parseEventDef(r *xelBuf, pkg uint8, pkgName string, baseFT, freq uint64) error {
	_, ref, err := r.def5(xelKindEvent)
	if err != nil {
		return err
	}
	if ref.Pkg != pkg {
		return xelErr("event package index %d inside package %d", ref.Pkg, pkg)
	}
	name, err := r.wstr()
	if err != nil {
		return err
	}
	desc, err := r.wstr()
	if err != nil {
		return err
	}
	var cnt [4]uint16
	for i := range cnt {
		if cnt[i], err = r.u16(); err != nil {
			return err
		}
	}
	if err = c.count(int(cnt[0]) + int(cnt[1]) + int(cnt[2])); err != nil {
		return err
	}
	e := &xelEventDef{pkgName: pkgName, name: name, nfix: int(cnt[3]), baseFT: baseFT, freq: freq}
	var sig strings.Builder
	fmt.Fprintf(&sig, "%s|%s|%s|%v|%d|%d", pkgName, name, desc, cnt, baseFT, freq)
	for i := 0; i < int(cnt[0]); i++ { // read-only columns
		t, err := r.ref()
		if err != nil {
			return err
		}
		cn, err := r.wstr()
		if err != nil {
			return err
		}
		size := 8
		if t == (xelRef{0, 0x40, xelKindType}) { // guid_ptr: a GUID value
			size = 16
		}
		v, err := r.raw(size)
		if err != nil {
			return err
		}
		if _, err = r.wstr(); err != nil {
			return err
		}
		if cn == "UUID" && size == 16 {
			e.uuid = guidString(v)
		}
		fmt.Fprintf(&sig, "|ro:%v:%s:%x", t, cn, v)
	}
	for i := 0; i < int(cnt[1]); i++ { // customizable columns
		t, err := r.ref()
		if err != nil {
			return err
		}
		cn, err := r.wstr()
		if err != nil {
			return err
		}
		v, err := r.raw(24)
		if err != nil {
			return err
		}
		if _, err = r.wstr(); err != nil {
			return err
		}
		fmt.Fprintf(&sig, "|cu:%v:%s:%x", t, cn, v)
	}
	for i := 0; i < int(cnt[2]); i++ { // data columns
		t, err := r.ref()
		if err != nil {
			return err
		}
		cn, err := r.wstr()
		if err != nil {
			return err
		}
		off, err := r.u16()
		if err != nil {
			return err
		}
		fl, err := r.u16()
		if err != nil {
			return err
		}
		if _, err = r.wstr(); err != nil {
			return err
		}
		e.data = append(e.data, xelColumn{ref: t, name: cn, off: int(off), flags: fl})
		fmt.Fprintf(&sig, "|da:%v:%s:%d:%d", t, cn, off, fl)
	}
	if e.uuid == "" {
		return xelErr("event %s.%s has no UUID column", pkgName, name)
	}
	e.sig = sig.String()
	if old, ok := c.events[ref]; ok && old.sig != e.sig {
		return xelErr("conflicting redefinition of event %v", ref)
	}
	c.events[ref] = e
	return nil
}

// columnSize is the in-payload size of a column: >0 fixed, 0 variable
// (an 8-byte offset/length descriptor at the column offset).
func (c *xelCatalog) columnSize(ref xelRef) (int, error) {
	switch ref.Kind {
	case xelKindType:
		t, ok := c.types[ref]
		if !ok {
			return 0, xelErr("column references undefined type %v", ref)
		}
		return t.size, nil
	case xelKindMap:
		m, ok := c.maps[ref]
		if !ok {
			return 0, xelErr("column references undefined map %v", ref)
		}
		return m.size, nil
	}
	return 0, xelErr("column reference kind %#x", ref.Kind)
}

// validateEvent checks the column layout against the event's declared count
// of fixed columns before any record of it is decoded.
func (c *xelCatalog) validateEvent(e *xelEventDef) error {
	fixed := 0
	seenVar := false
	for _, col := range e.data {
		n, err := c.columnSize(col.ref)
		if err != nil {
			return fmt.Errorf("%w (event %s.%s column %s)", err, e.pkgName, e.name, col.name)
		}
		if n > 0 {
			if seenVar {
				return xelErr("event %s.%s fixed column %s after a variable column", e.pkgName, e.name, col.name)
			}
			fixed++
		} else {
			seenVar = true
		}
	}
	if fixed != e.nfix {
		return xelErr("event %s.%s declares %d fixed columns, layout has %d", e.pkgName, e.name, e.nfix, fixed)
	}
	return nil
}

func jsonString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// render turns raw value bytes of a typed column into the XELite-equivalent
// typed value. Only types compared against XELite are accepted.
func (c *xelCatalog) render(ref xelRef, v []byte, st *xelStats) (xelValue, error) {
	var out xelValue
	str := func(s string) {
		out.Type, out.JSON, out.Text = "System.String", jsonString(s), s
	}
	num := func(typ, s string, quoted bool) {
		out.Type, out.Text = typ, s
		if quoted {
			out.JSON = jsonString(s)
		} else {
			out.JSON = json.RawMessage(s)
		}
	}
	if ref.Kind == xelKindMap {
		m := c.maps[ref]
		if len(v) != m.size {
			return out, xelErr("map %s value of %d bytes, %d declared", m.name, len(v), m.size)
		}
		var k uint64
		for i := len(v) - 1; i >= 0; i-- {
			k = k<<8 | uint64(v[i])
		}
		if !m.bitmap {
			if s, ok := m.byKey[uint32(k)]; ok && k <= math.MaxUint32 {
				str(s)
				return out, nil
			}
			// XELite renders a key absent from the metadata as its decimal
			// value (validated on the synthetic fixture).
			st.UnmappedValues++
			str(strconv.FormatUint(k, 10))
			return out, nil
		}
		// Bitmap: names of every non-zero key fully present, in metadata
		// order; any bit no key explains appends the WHOLE value in decimal;
		// zero renders empty. All three validated against XELite.
		var parts []string
		rest := k
		hasZeroKey := false
		for i, key := range m.keys {
			if key == 0 {
				hasZeroKey = true
				continue
			}
			if uint64(key)&k == uint64(key) {
				parts = append(parts, m.values[i])
				rest &^= uint64(key)
			}
		}
		if rest != 0 {
			st.UnmappedValues++
			parts = append(parts, strconv.FormatUint(k, 10))
		}
		if k == 0 && hasZeroKey {
			out.Note = fmt.Sprintf("bitmap %s value 0 with a zero key in metadata: rendered empty, XELite rendering of this case not validated", m.name)
		}
		str(strings.Join(parts, ","))
		return out, nil
	}
	t := c.types[ref]
	if t.size > 0 && len(v) != t.size {
		return out, xelErr("type %s value of %d bytes, %d declared", t.name, len(v), t.size)
	}
	le := binary.LittleEndian
	switch t.name {
	case "boolean":
		if v[0] > 1 {
			return out, xelErr("boolean value %d", v[0])
		}
		if v[0] == 1 {
			num("System.Boolean", "true", false)
		} else {
			num("System.Boolean", "false", false)
		}
	case "int8":
		num("System.SByte", strconv.FormatInt(int64(int8(v[0])), 10), false)
	case "int16":
		num("System.Int16", strconv.FormatInt(int64(int16(le.Uint16(v))), 10), false)
	case "int32":
		num("System.Int32", strconv.FormatInt(int64(int32(le.Uint32(v))), 10), false)
	case "int64":
		num("System.Int64", strconv.FormatInt(int64(le.Uint64(v)), 10), true)
	case "uint8":
		num("System.Byte", strconv.FormatUint(uint64(v[0]), 10), false)
	case "uint16":
		num("System.UInt16", strconv.FormatUint(uint64(le.Uint16(v)), 10), false)
	case "uint32":
		num("System.UInt32", strconv.FormatUint(uint64(le.Uint32(v)), 10), false)
	case "uint64":
		num("System.UInt64", strconv.FormatUint(le.Uint64(v), 10), true)
	case "float64":
		f := math.Float64frombits(le.Uint64(v))
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return out, xelErr("non-finite float64 value")
		}
		num("System.Double", strconv.FormatFloat(f, 'g', -1, 64), false)
	case "ptr":
		if len(v) != 8 {
			return out, xelErr("ptr of %d bytes", len(v))
		}
		str(fmt.Sprintf("0x%016X", le.Uint64(v)))
	case "guid", "guid_ptr":
		if len(v) != 16 {
			return out, xelErr("%s of %d bytes", t.name, len(v))
		}
		s := guidString(v)
		out.Type, out.JSON, out.Text = "System.Guid", jsonString(s), s
	case "unicode_string", "xml":
		if len(v)%2 != 0 {
			return out, xelErr("%s of odd length %d", t.name, len(v))
		}
		str(decodeUTF16(v))
	case "ansi_string":
		for _, ch := range v {
			if ch >= 0x80 {
				return out, xelErr("ansi_string with non-ASCII byte %#x: code page not validated", ch)
			}
		}
		str(string(v))
	case "callstack":
		if len(v)%8 != 0 {
			return out, xelErr("callstack of %d bytes", len(v))
		}
		var s strings.Builder
		for i := 0; i < len(v); i += 8 {
			fmt.Fprintf(&s, "0x%016X\r\n", le.Uint64(v[i:]))
		}
		str(s.String())
	case "activity_id":
		if len(v) != 20 {
			return out, xelErr("activity_id of %d bytes", len(v))
		}
		g := guidString(v[:16])
		seq := strconv.FormatUint(uint64(le.Uint32(v[16:])), 10)
		s := g + ":" + seq
		out.Type, out.JSON, out.Text = "Microsoft.SqlServer.XEvent.XELite.Internal.XEActivityId", jsonString(s), s
		out.ActivityID, out.ActivitySeq = g, seq
	case "binary_data":
		s := base64.StdEncoding.EncodeToString(v)
		out.Type, out.JSON, out.Text = "System.Byte[]", jsonString(s), s
	case "filetime":
		// Validated only on the five CDC exports (cdc_session time columns):
		// 8-byte little-endian FILETIME, rendered by XELite as a UTC
		// System.DateTimeOffset "O" string. Zero (1601-01-01) and the observed
		// value window are proven; anything else stays refused.
		ft := le.Uint64(v)
		if ft != 0 && (ft < xelFiletimeProvenMin || ft > xelFiletimeProvenMax) {
			return out, xelErr("filetime value %d outside the range validated against XELite", ft)
		}
		tm, err := xelInstant(ft, 0, xelTicksPerSecond, st)
		if err != nil {
			return out, err
		}
		s := xelTimestampText(tm)
		out.Type, out.JSON, out.Text = "System.DateTimeOffset", jsonString(s), s
	default:
		return out, xelErr("value type %q has not been validated against XELite", t.name)
	}
	return out, nil
}

// filetimeToUTC converts a FILETIME plus elapsed ticks at the recorded
// frequency into UTC. Integer arithmetic only.
func xelInstant(baseFT, ticks, freq uint64, st *xelStats) (time.Time, error) {
	var units uint64
	if freq == xelTicksPerSecond {
		units = ticks
	} else {
		st.NonDefaultFreq = true
		x := new(big.Int).Mul(new(big.Int).SetUint64(ticks), big.NewInt(xelTicksPerSecond))
		x.Quo(x, new(big.Int).SetUint64(freq))
		if !x.IsUint64() {
			return time.Time{}, xelErr("timestamp overflow")
		}
		units = x.Uint64()
	}
	total := baseFT + units
	if total < baseFT || total > 2650467743999999999 { // beyond 9999-12-31
		return time.Time{}, xelErr("timestamp out of range")
	}
	const epochDelta = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	d := int64(total) - epochDelta
	return time.Unix(d/xelTicksPerSecond, (d%xelTicksPerSecond)*100).UTC(), nil
}

// xelTimestampText renders an instant as .NET round-trip "O" for a UTC offset.
func xelTimestampText(t time.Time) string {
	t = t.UTC()
	return t.Format("2006-01-02T15:04:05") + fmt.Sprintf(".%07d+00:00", t.Nanosecond()/100)
}

// decodeRecord decodes one event record at b[p:] within an event buffer
// ending at end. It returns the record end.
func (c *xelCatalog) decodeRecord(b []byte, p, end int, at int64, row *xelRow, st *xelStats) (int, error) {
	if end-p < xelRecordHeaderLen {
		return 0, xelErr("truncated event record header at file offset %d", at+int64(p))
	}
	ref := xelRef{Pkg: b[p], ID: binary.LittleEndian.Uint16(b[p+1:]), Kind: b[p+3]}
	if ref.Kind != xelKindEvent {
		return 0, xelErr("event record kind %#x at file offset %d", ref.Kind, at+int64(p))
	}
	def, ok := c.events[ref]
	if !ok {
		return 0, xelErr("event record references undefined event %v at file offset %d", ref, at+int64(p))
	}
	flags := binary.LittleEndian.Uint16(b[p+6:])
	ticks := binary.LittleEndian.Uint64(b[p+12:])
	plen := int(binary.LittleEndian.Uint32(b[p+20:]))
	ps := p + xelRecordHeaderLen
	if plen < 0 || plen > end-ps {
		return 0, xelErr("event payload length %d overruns its buffer at file offset %d", plen, at+int64(p))
	}
	payload := b[ps : ps+plen]
	ts, err := xelInstant(def.baseFT, ticks, def.freq, st)
	if err != nil {
		return 0, err
	}
	*row = xelRow{Name: def.name, Package: def.pkgName, UUID: def.uuid, Timestamp: ts, RecordFlags: flags, Start: at + int64(p)}
	rendered := 0
	for _, col := range def.data {
		n, _ := c.columnSize(col.ref)
		var v []byte
		if n > 0 {
			if col.off < 0 || col.off+n > len(payload) {
				return 0, xelErr("event %s column %s overruns payload at file offset %d", def.name, col.name, at+int64(p))
			}
			v = payload[col.off : col.off+n]
		} else {
			if col.off+8 > len(payload) {
				return 0, xelErr("event %s column %s descriptor overruns payload at file offset %d", def.name, col.name, at+int64(p))
			}
			o := int(binary.LittleEndian.Uint32(payload[col.off:]))
			l := int(binary.LittleEndian.Uint32(payload[col.off+4:]))
			if o < 0 || l < 0 || o > len(payload) || l > len(payload)-o {
				return 0, xelErr("event %s column %s data overruns payload at file offset %d", def.name, col.name, at+int64(p))
			}
			v = payload[o : o+l]
		}
		val, err := c.render(col.ref, v, st)
		if err != nil {
			return 0, fmt.Errorf("%w (event %s column %s at file offset %d)", err, def.name, col.name, at+int64(p))
		}
		val.Name = col.name
		rendered += len(val.JSON) + len(col.name)
		if val.Note != "" {
			row.Notes = append(row.Notes, col.name+": "+val.Note)
		}
		row.Fields = append(row.Fields, val)
	}
	q := ps + plen
	if flags&0x8000 != 0 {
		for {
			if end-q < 8 {
				return 0, xelErr("truncated action list at file offset %d", at+int64(q))
			}
			aref := xelRef{Pkg: b[q], ID: binary.LittleEndian.Uint16(b[q+1:]), Kind: b[q+3]}
			alen := int(binary.LittleEndian.Uint32(b[q+4:]))
			q += 8
			if aref == (xelRef{0, 0, xelKindType}) && alen == 0 {
				break // observed action-list terminator
			}
			if aref.Kind != xelKindAction {
				return 0, xelErr("action list entry kind %#x at file offset %d", aref.Kind, at+int64(q-8))
			}
			ad, ok := c.actions[aref]
			if !ok {
				return 0, xelErr("record references undefined action %v at file offset %d", aref, at+int64(q-8))
			}
			if alen < 0 || alen > end-q {
				return 0, xelErr("action %s length %d overruns buffer at file offset %d", ad.name, alen, at+int64(q-8))
			}
			if _, err := c.columnSize(ad.typ); err != nil {
				return 0, err
			}
			val, err := c.render(ad.typ, b[q:q+alen], st)
			if err != nil {
				return 0, fmt.Errorf("%w (action %s at file offset %d)", err, ad.name, at+int64(q-8))
			}
			val.Name = ad.name
			rendered += len(val.JSON) + len(ad.name)
			if val.Note != "" {
				row.Notes = append(row.Notes, ad.name+": "+val.Note)
			}
			row.Actions = append(row.Actions, val)
			q += alen
		}
	}
	if rendered > xelMaxEventRender {
		return 0, xelLimit("event at file offset %d renders %d bytes (cap %d)", at+int64(p), rendered, xelMaxEventRender)
	}
	row.End = at + int64(q)
	return q, nil
}

// readNativeXEL streams every event of an .xel file in file order. visit is
// called synchronously; the row (and its slices) must not be retained.
func readNativeXEL(ctx context.Context, f io.ReaderAt, size int64, visit func(*xelRow) error) (xelStats, error) {
	var st xelStats
	if size > xelMaxFileSize {
		return st, xelLimit("file of %d bytes exceeds %d", size, xelMaxFileSize)
	}
	if size < xelFileHeaderSize {
		return st, xelErr("file of %d bytes is shorter than the %d-byte header", size, xelFileHeaderSize)
	}
	hdr := make([]byte, 24)
	if _, err := f.ReadAt(hdr, 0); err != nil {
		return st, err
	}
	if binary.LittleEndian.Uint32(hdr) != 0xefab375a {
		return st, xelErr("not an .xel file (signature %x)", hdr[:4])
	}
	if v, hs := binary.LittleEndian.Uint16(hdr[4:]), binary.LittleEndian.Uint16(hdr[6:]); v != 10 || hs != xelFileHeaderSize {
		return st, xelErr("file header version %d / size %d not validated", v, hs)
	}
	st.FileGUID = guidString(hdr[8:24])
	cat := newXELCatalog()
	validated := map[xelRef]bool{}
	var buf []byte
	off := int64(xelFileHeaderSize)
	var ordinal int64
	var row xelRow
	for off < size {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		if size-off < xelBufferHeader {
			return st, xelErr("%d trailing bytes at file offset %d are not a buffer", size-off, off)
		}
		h := make([]byte, xelBufferHeader)
		if _, err := f.ReadAt(h, off); err != nil {
			return st, err
		}
		ver := binary.LittleEndian.Uint16(h[12:])
		typ := binary.LittleEndian.Uint16(h[14:])
		bsize := int64(binary.LittleEndian.Uint32(h[16:]))
		hl := int(binary.LittleEndian.Uint16(h[22:]))
		dl := int64(binary.LittleEndian.Uint32(h[24:]))
		ck := binary.LittleEndian.Uint32(h[28:])
		if ver != 10 {
			return st, xelErr("buffer version %d at file offset %d", ver, off)
		}
		if bsize <= 0 || bsize%512 != 0 || bsize > size-off {
			return st, xelErr("buffer size %d out of bounds at file offset %d (file %d)", bsize, off, size)
		}
		if bsize > xelMaxBuffer {
			return st, xelLimit("buffer of %d bytes at file offset %d exceeds %d", bsize, off, xelMaxBuffer)
		}
		want := xelEventHeaderLen
		if typ == 1 {
			want = xelMetaHeaderLen
		} else if typ != 0 {
			return st, xelErr("buffer type %d at file offset %d not validated", typ, off)
		}
		if hl != want || int64(hl)+dl > bsize {
			return st, xelErr("buffer header/data length %d/%d invalid at file offset %d", hl, dl, off)
		}
		if cap(buf) < int(bsize) {
			buf = make([]byte, bsize)
		}
		b := buf[:bsize]
		if _, err := f.ReadAt(b, off); err != nil {
			return st, err
		}
		data := b[hl : int64(hl)+dl]
		if xelBufferChecksum(data) != ck {
			return st, xelErr("buffer checksum mismatch at file offset %d", off)
		}
		st.ChecksumVerified++
		st.Buffers++
		if typ == 1 {
			st.MetadataBuffers++
			if err := cat.parseMetadata(data, off+int64(hl)); err != nil {
				return st, err
			}
		} else {
			st.EventBuffers++
			if !cat.hasSession {
				return st, xelErr("event buffer at file offset %d precedes any metadata", off)
			}
			var s [16]byte
			copy(s[:], b[0x20:0x30])
			if s != cat.session {
				return st, xelErr("event buffer session GUID differs from metadata at file offset %d", off)
			}
			p, end := hl, hl+int(dl)
			for p < end {
				if err := ctx.Err(); err != nil {
					return st, err
				}
				if end-p < xelRecordHeaderLen {
					return st, xelErr("truncated event record header at file offset %d", off+int64(p))
				}
				ref := xelRef{Pkg: b[p], ID: binary.LittleEndian.Uint16(b[p+1:]), Kind: b[p+3]}
				if !validated[ref] {
					if def, ok := cat.events[ref]; ok {
						if err := cat.validateEvent(def); err != nil {
							return st, err
						}
						validated[ref] = true
					}
				}
				q, err := cat.decodeRecord(b, p, end, off, &row, &st)
				if err != nil {
					return st, err
				}
				ordinal++
				row.Ordinal = ordinal
				st.Events = ordinal
				if err := visit(&row); err != nil {
					return st, err
				}
				p = q
			}
		}
		off += bsize
	}
	if cat.hasSession {
		st.Session = guidString(cat.session[:])
	}
	return st, nil
}

// protocolJSON renders a row exactly in the reader-protocol v1 event shape
// (the same schema the XELite helper emits), keys sorted.
func (r *xelRow) protocolJSON() []byte {
	type tv struct {
		Type             string          `json:"type"`
		Value            json.RawMessage `json:"value"`
		ActivityID       string          `json:"activity_id,omitempty"`
		ActivitySequence string          `json:"activity_sequence,omitempty"`
	}
	group := func(vs []xelValue) map[string]tv {
		m := make(map[string]tv, len(vs))
		for _, v := range vs {
			m[v.Name] = tv{Type: v.Type, Value: v.JSON, ActivityID: v.ActivityID, ActivitySequence: v.ActivitySeq}
		}
		return m
	}
	out := struct {
		Kind    string        `json:"kind"`
		Ordinal string        `json:"ordinal"`
		Name    string        `json:"name"`
		UUID    string        `json:"uuid"`
		Stamp   string        `json:"timestamp"`
		Start   string        `json:"start_offset"`
		End     string        `json:"end_offset"`
		Size    string        `json:"size"`
		Fields  map[string]tv `json:"fields"`
		Actions map[string]tv `json:"actions"`
	}{"event", strconv.FormatInt(r.Ordinal, 10), r.Name, r.UUID, xelTimestampText(r.Timestamp), strconv.FormatInt(r.Start, 10), strconv.FormatInt(r.End, 10), strconv.FormatInt(r.End-r.Start, 10), group(r.Fields), group(r.Actions)}
	b, _ := json.Marshal(out) // encoding/json sorts map keys
	return b
}

// fieldMap merges fields then actions exactly as decode() does for the
// XELite protocol (an action of the same name replaces a field).
func (r *xelRow) fieldMap() map[string]string {
	f := map[string]string{"event_name": r.Name}
	for _, group := range [][]xelValue{r.Fields, r.Actions} {
		for _, v := range group {
			f[v.Name] = v.Text
		}
	}
	return f
}

func (r *xelRow) activity() (string, string) {
	for _, v := range r.Actions {
		if v.Name == "attach_activity_id" && v.ActivityID != "" {
			return v.ActivityID, v.ActivitySeq
		}
	}
	for _, v := range r.Fields {
		if v.Name == "attach_activity_id" && v.ActivityID != "" {
			return v.ActivityID, v.ActivitySeq
		}
	}
	return "", ""
}

func sortedKeys(m map[string]int) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}
