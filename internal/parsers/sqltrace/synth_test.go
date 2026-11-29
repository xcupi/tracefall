package sqltrace

import (
	"encoding/binary"
	"io"
	"testing"
)

// Synthetic fixtures only: fictional hosts, TEST-NET addresses, values marked
// SYNTHETIC. No real credential or case data enters a test.
const (
	testInstance = `TESTHOST-A\TESTINSTANCE`
	testStart    = "2026-01-02 03:04:05.006"
)

func testSYSTEMTIME(year, month, day, hour, min, sec, ms int) []byte {
	b := make([]byte, 16)
	for i, v := range []int{year, month, 4, day, hour, min, sec, ms} {
		binary.LittleEndian.PutUint16(b[i*2:], uint16(v))
	}
	return b
}

type testRow struct {
	event  uint16
	fields []testField
	nulls  []uint16
}

type testField struct {
	id    uint16
	value []byte
}

func textField(id uint16, s string) testField {
	u := make([]uint16, 0, len(s))
	for _, r := range s {
		u = append(u, uint16(r))
	}
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return testField{id: id, value: b}
}

func intField(id uint16, v uint32) testField {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return testField{id: id, value: b}
}

func timeField(id uint16, b []byte) testField { return testField{id: id, value: b} }

// buildTrace writes a byte-exact synthetic trace: 656-byte header, one
// container record holding the start time, settings block and definitions,
// then the rows.
func buildTrace(t *testing.T, defs map[uint16][]uint16, rows []testRow) []byte {
	t.Helper()
	out := make([]byte, 0x290)
	out[0], out[1] = 0xff, 0xfe
	binary.LittleEndian.PutUint16(out[2:], 0x290)
	binary.LittleEndian.PutUint16(out[4:], 1)
	putUTF16(out[6:], "Microsoft SQL Server")
	binary.LittleEndian.PutUint16(out[0x186:], 0x000f)
	binary.LittleEndian.PutUint16(out[0x188:], 0x114e)
	binary.LittleEndian.PutUint32(out[0x18a:], 1)
	putUTF16(out[0x18e:], testInstance)
	binary.LittleEndian.PutUint16(out[0x28e:], 0x000c)

	payload := []byte{0x0e, 0x00, 0x10}
	payload = append(payload, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)...)
	payload = append(payload, 0xfd, 0xff, 0x1f, 0x01, 0x02, 0x00, 0x00, 0x00)
	payload = append(payload, 0x03, 0x14, 0, 0, 0, 0, 0, 0, 0)
	payload = append(payload, 0x04, 0, 0, 0, 0, 0, 0, 0, 0)
	payload = append(payload, make([]byte, 8)...)
	events := make([]int, 0, len(defs))
	for ev := range defs {
		events = append(events, int(ev))
	}
	sortInts(events)
	for _, ev := range events {
		cols := defs[uint16(ev)]
		payload = append(payload, 0xfc, 0xff, byte(2+2*len(cols)), byte(ev), byte(ev>>8))
		for _, c := range cols {
			payload = append(payload, byte(c), byte(c>>8))
		}
	}
	out = append(out, 0xf6, 0xff, 6, 0xf7, 0xff)
	out = appendU32(out, uint32(len(payload)))
	out = append(out, payload...)

	for _, r := range rows {
		body := make([]byte, 0, 64)
		for _, f := range r.fields {
			body = append(body, byte(f.id), byte(f.id>>8), byte(len(f.value)))
			body = append(body, f.value...)
		}
		if len(r.nulls) > 0 {
			body = append(body, 0xf3, 0xff, byte(2*len(r.nulls)))
			for _, c := range r.nulls {
				body = append(body, byte(c), byte(c>>8))
			}
		}
		out = append(out, 0xf6, 0xff, 6, byte(r.event), byte(r.event>>8))
		out = appendU32(out, uint32(len(body)))
		out = append(out, body...)
	}
	return out
}

func putUTF16(dst []byte, s string) {
	i := 0
	for _, r := range s {
		binary.LittleEndian.PutUint16(dst[i:], uint16(r))
		i += 2
	}
}

func appendU32(b []byte, v uint32) []byte {
	var x [4]byte
	binary.LittleEndian.PutUint32(x[:], v)
	return append(b, x[:]...)
}

func sortInts(v []int) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

func TestReaderParsesHeaderContainerAndRows(t *testing.T) {
	defs := map[uint16][]uint16{
		20: {1, 8, 11, 14, 23, 31},
		46: {3, 14, 34},
	}
	rows := []testRow{
		{event: 20, fields: []testField{
			textField(1, "Login failed for user 'svc_test'."),
			textField(8, "TESTHOST-A"), textField(11, `TESTDOM\svc_test`),
			timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6)), intField(23, 0), intField(31, 18456),
		}},
		{event: 46, fields: []testField{
			intField(3, 1), timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 6, 7)), textField(34, "TEST_TABLE"),
		}, nulls: nil},
	}
	b := buildTrace(t, defs, rows)
	rd, err := newReader(newByteReader(b))
	if err != nil {
		t.Fatalf("newReader: %v", err)
	}
	h := rd.header()
	if h.Size != 0x290 || h.Version != 1 || h.Product != "Microsoft SQL Server" || h.Instance != testInstance {
		t.Fatalf("header = %+v", h)
	}
	cols, ok := rd.columns(20)
	if !ok || len(cols) != 6 || cols[3] != 14 {
		t.Fatalf("columns(20) = %v %v", cols, ok)
	}
	first, err := rd.next()
	if err != nil || first.Event != 20 || len(first.Fields) != 6 || first.Offset != int64(len(b)-sumRowsLen(rows)) {
		t.Fatalf("row1 = %+v err=%v", first, err)
	}
	if got := stringField(first, 8); got != "TESTHOST-A" {
		t.Fatalf("host field = %q", got)
	}
	second, err := rd.next()
	if err != nil || second.Event != 46 || stringField(second, 34) != "TEST_TABLE" {
		t.Fatalf("row2 = %+v err=%v", second, err)
	}
	if _, err := rd.next(); err == nil {
		t.Fatal("expected a clean end of stream")
	}
}

func TestReaderRecordsNullColumns(t *testing.T) {
	defs := map[uint16][]uint16{20: {1, 8, 11, 14}}
	rows := []testRow{{
		event:  20,
		fields: []testField{textField(1, "x"), timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6))},
		nulls:  []uint16{8, 11},
	}}
	rd, err := newReader(newByteReader(buildTrace(t, defs, rows)))
	if err != nil {
		t.Fatalf("newReader: %v", err)
	}
	r, err := rd.next()
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	if len(r.Nulls) != 2 || r.Nulls[0] != 8 || r.Nulls[1] != 11 {
		t.Fatalf("nulls = %v", r.Nulls)
	}
}

func TestReaderRejectsNonTraceBytes(t *testing.T) {
	if _, err := newReader(newByteReader([]byte("PK\x03\x04 this is a zip"))); err == nil {
		t.Fatal("a ZIP was accepted as a trace")
	}
	// Correct BOM, wrong product string.
	b := buildTrace(t, map[uint16][]uint16{20: {1}}, nil)
	copy(b[6:], []byte{0x41, 0x00})
	if _, err := newReader(newByteReader(b)); err == nil {
		t.Fatal("a foreign UTF-16 header was accepted")
	}
}

func TestReaderReportsTruncatedRecord(t *testing.T) {
	b := buildTrace(t, map[uint16][]uint16{20: {1, 14}}, []testRow{{
		event: 20, fields: []testField{textField(1, "x"), timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6))},
	}})
	for cut := 1; cut <= 8; cut++ {
		rd, err := newReader(newByteReader(b[:len(b)-cut]))
		if err != nil {
			continue // header/container damage is legitimate at larger cuts
		}
		if _, err := rd.next(); err == nil {
			t.Fatalf("cut %d bytes: truncated record accepted", cut)
		}
	}
}

func TestReaderRejectsOversizedRecordLength(t *testing.T) {
	b := buildTrace(t, map[uint16][]uint16{20: {1}}, nil)
	start := len(b)
	b = append(b, 0xf6, 0xff, 6, 20, 0, 0xff, 0xff, 0xff, 0x7f)
	_ = start
	if _, err := newReader(newByteReader(b)); err != nil {
		t.Fatalf("newReader: %v", err)
	}
	rd, _ := newReader(newByteReader(b))
	if _, err := rd.next(); err == nil {
		t.Fatal("a 2 GiB record length was accepted")
	}
}

func TestReaderTreatsTrailingZerosAsCleanEOF(t *testing.T) {
	b := buildTrace(t, map[uint16][]uint16{20: {1, 14}}, []testRow{{
		event: 20, fields: []testField{textField(1, "x"), timeField(14, testSYSTEMTIME(2026, 1, 2, 3, 4, 5, 6))},
	}})
	b = append(b, make([]byte, 137)...)
	rd, err := newReader(newByteReader(b))
	if err != nil {
		t.Fatalf("newReader: %v", err)
	}
	if _, err := rd.next(); err != nil {
		t.Fatalf("row: %v", err)
	}
	if _, err := rd.next(); err != io.EOF {
		t.Fatalf("padding end = %v, want io.EOF", err)
	}
	if rd.slack() != 137 {
		t.Fatalf("slack = %d, want 137", rd.slack())
	}
}

func sumRowsLen(rows []testRow) int {
	n := 0
	for _, r := range rows {
		body := 0
		for _, f := range r.fields {
			body += 3 + len(f.value)
		}
		if len(r.nulls) > 0 {
			body += 3 + 2*len(r.nulls)
		}
		n += 9 + body
	}
	return n
}
