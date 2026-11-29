package mssqlxe

// Synthetic .xel writer for tests. It emits the layout the native reader
// accepts (observed on real files and validated against XELite). The
// committed fixture testdata/native_synthetic.xel was produced by
// TestWriteSyntheticXELFixture and read by Microsoft's XELite 2024.2.5.1
// (testdata/native_synthetic.xelite.jsonl is that reader's output). It
// contains no evidence content.

import (
	"bytes"
	"encoding/binary"
	"math"
	"unicode/utf16"
)

type xw struct{ bytes.Buffer }

func (w *xw) u8(v uint8)   { w.WriteByte(v) }
func (w *xw) u16(v uint16) { binary.Write(w, binary.LittleEndian, v) }
func (w *xw) u32(v uint32) { binary.Write(w, binary.LittleEndian, v) }
func (w *xw) u64(v uint64) { binary.Write(w, binary.LittleEndian, v) }
func (w *xw) wstr(s string) {
	for _, u := range utf16.Encode([]rune(s)) {
		w.u16(u)
	}
	w.u16(0)
}
func (w *xw) ref(pkg uint8, id uint16, kind uint8) { w.u8(pkg); w.u16(id); w.u8(kind) }
func (w *xw) def(pre [3]byte, flags, pkg uint8, id uint16, kind uint8) {
	w.Write(pre[:])
	w.u8(flags)
	w.ref(pkg, id, kind)
}

var synSession = [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0, 0x01}

const synBaseFT = 134370000000000000 // 2026-10-20T...Z

func le16(s string) []byte {
	var b bytes.Buffer
	for _, u := range utf16.Encode([]rune(s)) {
		binary.Write(&b, binary.LittleEndian, u)
	}
	return b.Bytes()
}

type synType struct {
	name, desc string
	id         uint16
	flags      uint8
	size       uint8
}

var synTypes = []synType{
	{"int16", "Signed 16-bit integer", 0x08, 1, 2},
	{"int32", "Signed 32-bit integer", 0x0c, 1, 4},
	{"int64", "Signed 64-bit integer", 0x10, 1, 8},
	{"uint8", "Unsigned 8-bit integer", 0x14, 0, 1},
	{"uint16", "Unsigned 16-bit integer", 0x18, 0, 2},
	{"uint32", "Unsigned 32-bit integer", 0x1c, 0, 4},
	{"uint64", "Unsigned 64-bit integer", 0x20, 0, 8},
	{"float64", "64-bit floating point", 0x28, 2, 8},
	{"ptr", "Pointer value", 0x34, 1, 8},
	{"guid_ptr", "GUID pointer value", 0x40, 5, 8},
	{"ansi_string", "ANSI string (counted)", 0x4c, 0, 0},
	{"unicode_string", "Unicode string (counted)", 0x50, 0, 0},
	{"guid", "GUID", 0x54, 0, 0},
	{"callstack", "16-frame callstack", 0x5c, 0, 0},
	{"activity_id", "Activity ID of an event", 0x60, 0, 20},
	{"boolean", "Boolean value", 0x68, 0, 1},
	{"xml", "Well formed XML fragment", 0x6c, 0, 0},
}

func synTypeID(name string) uint16 {
	for _, t := range synTypes {
		if t.name == name {
			return t.id
		}
	}
	panic(name)
}

// section writes one package section (header + package + lists).
func synSection(pkgIdx uint8, name string, flags uint8, body func(w *xw)) []byte {
	var w xw
	w.u16(10)
	w.u32(0) // patched
	w.Write(synSession[:])
	w.Write([]byte{0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	w.u64(synBaseFT)
	w.u64(10_000_000)
	w.def([3]byte{0x0a, 0, 0}, flags, pkgIdx, 0, 0x80)
	w.wstr(name)
	w.wstr("Synthetic test package " + name)
	w.Write(bytes.Repeat([]byte{byte(pkgIdx + 1)}, 16))
	w.Write(bytes.Repeat([]byte{0x5b}, 16))
	w.u16(0)
	w.u32(8)
	for i, k := range []uint16{0x48, 0x48, 0x38, 0x30, 0x50, 0x60, 0x28, 0x20} {
		w.u32(uint32(i))
		w.u16(0)
		w.u16(k)
		w.u32(64) // per-kind object array size; every synthetic id/4 is below it
	}
	body(&w)
	for w.Len()%8 != 0 {
		w.u8(0)
	}
	b := w.Bytes()
	binary.LittleEndian.PutUint32(b[2:], uint32(len(b)))
	return b
}

type synCol struct {
	pkg  uint8
	id   uint16
	kind uint8
	name string
	off  uint16
	fl   uint16
}

type synEvent struct {
	pkg  uint8
	id   uint16
	name string
	uuid [16]byte
	nfix uint16
	cols []synCol
}

func synEventDef(w *xw, e synEvent) {
	w.def([3]byte{0x0a, 0, 0}, 0, e.pkg, e.id, 0)
	w.wstr(e.name)
	w.wstr("Synthetic event " + e.name)
	w.u16(4)
	w.u16(1)
	w.u16(uint16(len(e.cols)))
	w.u16(e.nfix)
	w.ref(0, 0x40, 0x60)
	w.wstr("UUID")
	w.Write(e.uuid[:])
	w.wstr("Globally Unique ID")
	w.ref(0, 0x14, 0x60)
	w.wstr("VERSION")
	w.u64(1)
	w.wstr("Event schema version")
	w.ref(0, 0x04, 0x30)
	w.wstr("CHANNEL")
	w.u64(3)
	w.wstr("ETW Channel")
	w.ref(e.pkg, 0x00, 0x30)
	w.wstr("KEYWORD")
	w.u64(1)
	w.wstr("Associated Keyword")
	w.ref(0, 0x68, 0x60)
	w.wstr("collect_call_stack")
	w.Write(make([]byte, 16))
	w.u64(1)
	w.wstr("When set to 1, collect_call_stack enables collection of call_stack.")
	for _, c := range e.cols {
		w.ref(c.pkg, c.id, c.kind)
		w.wstr(c.name)
		w.u16(c.off)
		w.u16(c.fl)
		w.wstr("")
	}
}

var synEvAll = synEvent{pkg: 1, id: 0x10, name: "synthetic_all_types", uuid: [16]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xb1, 0xb2, 0xc1, 0xc2, 0xd1, 0xd2, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6}, nfix: 15}
var synEvAct = synEvent{pkg: 1, id: 0x14, name: "synthetic_with_actions", uuid: [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}, nfix: 1}

func init() {
	t := func(name string) (uint8, uint16, uint8) { return 0, synTypeID(name), 0x60 }
	add := func(e *synEvent, name, typ string, off uint16) {
		p, i, k := t(typ)
		e.cols = append(e.cols, synCol{p, i, k, name, off, 0})
	}
	e := &synEvAll
	add(e, "f_int16", "int16", 0)
	add(e, "f_int32", "int32", 2)
	add(e, "f_int64", "int64", 6)
	add(e, "f_uint8", "uint8", 14)
	add(e, "f_uint16", "uint16", 15)
	add(e, "f_uint32", "uint32", 17)
	add(e, "f_uint64", "uint64", 21)
	add(e, "f_float64", "float64", 29)
	add(e, "f_ptr", "ptr", 37)
	add(e, "f_bool", "boolean", 45)
	e.cols = append(e.cols, synCol{1, 0x04, 0x30, "f_valuemap", 46, 0}) // 4-byte value map
	e.cols = append(e.cols, synCol{1, 0x08, 0x30, "f_bitmap", 50, 0})   // 4-byte bitmap
	e.cols = append(e.cols, synCol{1, 0x0c, 0x30, "f_bytemap", 54, 0})  // 1-byte value map
	add(e, "f_activity", "activity_id", 55)
	add(e, "f_int32b", "int32", 75)
	add(e, "f_unicode", "unicode_string", 79)
	add(e, "f_ansi", "ansi_string", 87)
	add(e, "f_guid", "guid", 95)
	add(e, "f_callstack", "callstack", 103)
	add(e, "f_xml", "xml", 111)
	e.cols = append(e.cols, synCol{0, 0x5c, 0x60, "call_stack", 119, 2})
	a := &synEvAct
	add(a, "id", "uint32", 0)
	add(a, "message", "unicode_string", 4)
}

func synMetadata() []byte {
	var meta bytes.Buffer
	meta.Write(synSection(0, "package0", 1, func(w *xw) {
		w.u32(0) // events
		w.u32(1) // actions
		w.def([3]byte{0, 0, 0}, 0, 0, 0, 0x10)
		w.wstr("callstack")
		w.wstr("Collect the current call stack")
		w.ref(0, 0x5c, 0x60)
		w.Write(make([]byte, 8))
		w.u32(1) // maps
		w.def([3]byte{0, 0, 0}, 0, 0, 0x04, 0x30)
		w.wstr("etw_channel")
		w.wstr("ETW channels")
		w.u8(4)
		w.u16(4)
		for i, s := range []string{"Admin", "Analytic", "Debug", "Operational"} {
			w.u32(uint32(i + 1))
			w.wstr(s)
		}
		w.u32(uint32(len(synTypes)))
		for _, ty := range synTypes {
			w.def([3]byte{0, 0, 0}, ty.flags, 0, ty.id, 0x60)
			w.wstr(ty.name)
			w.wstr(ty.desc)
			w.u8(ty.size)
		}
	}))
	meta.Write(synSection(1, "tfsynthetic", 0, func(w *xw) {
		w.u32(2)
		synEventDef(w, synEvAll)
		synEventDef(w, synEvAct)
		w.u32(2) // actions
		w.def([3]byte{0, 0, 2}, 0, 1, 0x08, 0x10)
		w.wstr("session_id")
		w.wstr("Collect session ID")
		w.ref(0, synTypeID("uint16"), 0x60)
		w.Write(make([]byte, 8))
		w.def([3]byte{0, 0, 2}, 0, 1, 0x0c, 0x10)
		w.wstr("sql_text")
		w.wstr("Collect SQL text")
		w.ref(0, synTypeID("unicode_string"), 0x60)
		w.Write(make([]byte, 8))
		w.u32(4) // maps
		maps := []struct {
			id    uint16
			flags uint8
			size  uint8
			name  string
			kv    []struct {
				k uint32
				v string
			}
		}{
			{0x00, 0, 4, "keyword_map", []struct {
				k uint32
				v string
			}{{0, "general"}, {1, "synthetic"}}},
			{0x04, 0, 4, "syn_values", []struct {
				k uint32
				v string
			}{{7, "SEVEN"}, {2, "TWO"}}},
			{0x08, 1, 4, "syn_flags", []struct {
				k uint32
				v string
			}{{1, "FlagOne"}, {2, "FlagTwo"}, {8, "FlagEight"}}},
			{0x0c, 0, 1, "syn_bytes", []struct {
				k uint32
				v string
			}{{0, "ZERO"}, {3, "THREE"}}},
		}
		for _, m := range maps {
			w.def([3]byte{0, 0, 0}, m.flags, 1, m.id, 0x30)
			w.wstr(m.name)
			w.wstr("Synthetic map " + m.name)
			w.u8(m.size)
			w.u16(uint16(len(m.kv)))
			for _, kv := range m.kv {
				w.u32(kv.k)
				w.wstr(kv.v)
			}
		}
		w.u32(0) // types
	}))
	return meta.Bytes()
}

func synBuffer(typ uint16, hl int, data []byte, withSession bool) []byte {
	size := hl + len(data)
	if size%512 != 0 {
		size += 512 - size%512
	}
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b[8:], 0xffffffff)
	binary.LittleEndian.PutUint16(b[12:], 10)
	binary.LittleEndian.PutUint16(b[14:], typ)
	binary.LittleEndian.PutUint32(b[16:], uint32(size))
	binary.LittleEndian.PutUint16(b[22:], uint16(hl))
	binary.LittleEndian.PutUint32(b[24:], uint32(len(data)))
	binary.LittleEndian.PutUint32(b[28:], xelBufferChecksum(data))
	if withSession {
		copy(b[0x20:], synSession[:])
		b[0x4c] = 0xcc
	}
	copy(b[hl:], data)
	return b
}

// synRecordAll builds one synthetic_all_types record for index i.
func synRecordAll(i int) []byte {
	var p xw
	le := binary.LittleEndian
	fixed := make([]byte, 119+8)
	le.PutUint16(fixed[0:], uint16(int16(-1234+i)))
	le.PutUint32(fixed[2:], uint32(int32(-2000000000+i)))
	le.PutUint64(fixed[6:], uint64(int64(-9000000000000000000+int64(i))))
	fixed[14] = uint8(200 + i%50)
	le.PutUint16(fixed[15:], uint16(65000+i%500))
	le.PutUint32(fixed[17:], uint32(4000000000+i))
	le.PutUint64(fixed[21:], uint64(18000000000000000000+uint64(i)))
	le.PutUint64(fixed[29:], math.Float64bits([]float64{0.5, -2.25, 1234.0625, 3.0}[i%4]))
	le.PutUint64(fixed[37:], 0x00007FF900000000+uint64(i))
	fixed[45] = uint8(i % 2)
	le.PutUint32(fixed[46:], []uint32{7, 2, 99}[(i/2)%3])
	le.PutUint32(fixed[50:], []uint32{1 | 8, 2, 1 | 2 | 8, 0, 0x10 | 1, 0x40}[(i/2)%6])
	fixed[54] = []uint8{0, 3, 200}[(i/2)%3]
	copy(fixed[55:71], []byte{0x22, 0x26, 0x9b, 0x32, 0x0b, 0x06, 0x60, 0x47, 0x86, 0x98, 0x46, 0xa4, 0x3e, 0x0b, 0x16, 0x03})
	le.PutUint32(fixed[71:], uint32(i+1))
	le.PutUint32(fixed[75:], uint32(int32(i)))
	uni := le16("Synthetic ü text " + string(rune('A'+i%26)))
	ansi := []byte("ansi frame " + string(rune('a'+i%26)))
	guid := []byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, byte(i)}
	var cs bytes.Buffer
	for f := 0; f < 3; f++ {
		binary.Write(&cs, binary.LittleEndian, uint64(0x00007FFB0D000000+uint64(f*0x100+i)))
	}
	xml := le16("<syn i=\"" + string(rune('0'+i%10)) + "\"/>")
	vars := [][]byte{uni, ansi, guid, cs.Bytes(), xml, nil}
	o := len(fixed) - 8 + 8 // descriptors begin at 79; 6 descriptors end at 127
	o = 79 + 8*len(vars)
	full := make([]byte, 79+8*len(vars))
	copy(full, fixed[:79])
	var data bytes.Buffer
	for k, v := range vars {
		le.PutUint32(full[79+8*k:], uint32(o+data.Len()))
		le.PutUint32(full[79+8*k+4:], uint32(len(v)))
		data.Write(v)
	}
	p.Write(full)
	p.Write(data.Bytes())
	return synRecord(synEvAll, uint64(i)*10_000_123, p.Bytes(), nil)
}

func synRecordAct(i int) []byte {
	var p xw
	le := binary.LittleEndian
	msg := le16("message number " + string(rune('0'+i%10)))
	hdr := make([]byte, 12)
	le.PutUint32(hdr[0:], uint32(i))
	le.PutUint32(hdr[4:], 12)
	le.PutUint32(hdr[8:], uint32(len(msg)))
	p.Write(hdr)
	p.Write(msg)
	var a xw
	a.ref(1, 0x08, 0x10)
	a.u32(2)
	a.u16(uint16(50 + i))
	a.ref(1, 0x0c, 0x10)
	sql := le16("SELECT 1 /* synthetic */\x00")
	a.u32(uint32(len(sql)))
	a.Write(sql)
	a.ref(0, 0x00, 0x10)
	a.u32(16)
	a.u64(0x00007FFB0D6D4FB2)
	a.u64(0x00007FFB0D6D62CA + uint64(i))
	a.ref(0, 0, 0x60) // terminator
	a.u32(0)
	return synRecord(synEvAct, 5_000_000_000+uint64(i)*7, p.Bytes(), a.Bytes())
}

func synRecord(e synEvent, ticks uint64, payload, actions []byte) []byte {
	var w xw
	w.ref(e.pkg, e.id, 0)
	w.u16(10)
	if actions != nil {
		w.u16(0x8000)
	} else {
		w.u16(0)
	}
	w.u32(0)
	w.u64(ticks)
	w.u32(uint32(len(payload)))
	w.Write(payload)
	w.Write(actions)
	return w.Bytes()
}

// buildSyntheticXEL writes n records alternating the two synthetic events,
// perBuffer records per event buffer.
func buildSyntheticXEL(n, perBuffer int) []byte {
	var f bytes.Buffer
	h := make([]byte, 512)
	binary.LittleEndian.PutUint32(h, 0xefab375a)
	binary.LittleEndian.PutUint16(h[4:], 10)
	binary.LittleEndian.PutUint16(h[6:], 512)
	copy(h[8:], []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Write(h)
	f.Write(synBuffer(1, xelMetaHeaderLen, synMetadata(), false))
	var data bytes.Buffer
	inBuf := 0
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			data.Write(synRecordAll(i))
		} else {
			data.Write(synRecordAct(i))
		}
		inBuf++
		if inBuf == perBuffer || i == n-1 {
			f.Write(synBuffer(0, xelEventHeaderLen, data.Bytes(), true))
			data.Reset()
			inBuf = 0
		}
	}
	return f.Bytes()
}
