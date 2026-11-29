package mssqlxe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"tracefall/internal/parsers"
)

// protoRow is one reader-protocol v1 row (XELite helper or native dump).
type protoRow struct {
	Kind    string                    `json:"kind"`
	Ordinal string                    `json:"ordinal"`
	Name    string                    `json:"name"`
	UUID    string                    `json:"uuid"`
	Stamp   string                    `json:"timestamp"`
	Start   string                    `json:"start_offset"`
	End     string                    `json:"end_offset"`
	Size    string                    `json:"size"`
	Fields  map[string]map[string]any `json:"fields"`
	Actions map[string]map[string]any `json:"actions"`
	Records json.Number               `json:"records"`
	Status  string                    `json:"status"`
	Source  string                    `json:"source_sha256"`
}

func decodeProto(line []byte) (protoRow, error) {
	var r protoRow
	d := json.NewDecoder(bytes.NewReader(line))
	d.UseNumber()
	return r, d.Decode(&r)
}

// sameValue compares two typed protocol values: type name exactly, value
// exactly for strings/bools, numerically (exact rational) for numbers.
func sameValue(a, b map[string]any) string {
	if a["type"] != b["type"] {
		return fmt.Sprintf("type %v vs %v", a["type"], b["type"])
	}
	for _, k := range []string{"activity_id", "activity_sequence"} {
		if fmt.Sprint(a[k]) != fmt.Sprint(b[k]) {
			return fmt.Sprintf("%s %v vs %v", k, a[k], b[k])
		}
	}
	av, bv := a["value"], b["value"]
	an, aok := av.(json.Number)
	bn, bok := bv.(json.Number)
	if aok || bok {
		if !aok || !bok {
			return fmt.Sprintf("value %#v vs %#v", av, bv)
		}
		x, ok1 := new(big.Rat).SetString(an.String())
		y, ok2 := new(big.Rat).SetString(bn.String())
		if !ok1 || !ok2 || x.Cmp(y) != 0 {
			return fmt.Sprintf("number %s vs %s", an, bn)
		}
		return ""
	}
	if fmt.Sprintf("%#v", av) != fmt.Sprintf("%#v", bv) {
		return fmt.Sprintf("value %q vs %q", fmt.Sprint(av), fmt.Sprint(bv))
	}
	return ""
}

func sameGroup(what string, a, b map[string]map[string]any) string {
	if len(a) != len(b) {
		ka, kb := keysOf(a), keysOf(b)
		return fmt.Sprintf("%s keys %v vs %v", what, ka, kb)
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok {
			return fmt.Sprintf("%s %s missing", what, k)
		}
		if d := sameValue(av, bv); d != "" {
			return fmt.Sprintf("%s %s: %s", what, k, d)
		}
	}
	return ""
}

func keysOf(m map[string]map[string]any) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

type parityResult struct {
	Events     int64
	Mismatches int64
	First      []string
}

// compareNativeWithXELite streams the native read of bin and the XELite
// protocol output gt, comparing every event in full. It returns an error
// when the GT is not a complete reading.
func compareNativeWithXELite(t testing.TB, bin, gt string) parityResult {
	t.Helper()
	g, err := os.Open(gt)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	sc := bufio.NewScanner(g)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	if !sc.Scan() {
		t.Fatal("empty ground truth")
	}
	head, err := decodeProto(sc.Bytes())
	if err != nil || head.Kind != "header" {
		t.Fatalf("ground truth header: %v", err)
	}
	f, err := os.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	h := sha256.New()
	io.Copy(h, f)
	if fmt.Sprintf("%x", h.Sum(nil)) != head.Source {
		t.Fatalf("ground truth is for another file")
	}
	var res parityResult
	note := func(s string) {
		res.Mismatches++
		if len(res.First) < 10 {
			res.First = append(res.First, s)
		}
	}
	gtDone := false
	var gtFinal protoRow
	nextGT := func() (protoRow, bool) {
		for !gtDone && sc.Scan() {
			r, err := decodeProto(sc.Bytes())
			if err != nil {
				t.Fatalf("ground truth row: %v", err)
			}
			if r.Kind == "final" {
				gtDone, gtFinal = true, r
				return r, false
			}
			return r, true
		}
		gtDone = true
		return protoRow{}, false
	}
	stats, err := readNativeXEL(context.Background(), f, st.Size(), func(row *xelRow) error {
		res.Events++
		n, err := decodeProto(row.protocolJSON())
		if err != nil {
			return err
		}
		x, ok := nextGT()
		if !ok {
			note(fmt.Sprintf("native event %s has no XELite counterpart", n.Ordinal))
			return nil
		}
		var d []string
		for _, c := range [][3]string{{"ordinal", n.Ordinal, x.Ordinal}, {"name", n.Name, x.Name}, {"uuid", n.UUID, x.UUID}, {"timestamp", n.Stamp, x.Stamp}, {"start", n.Start, x.Start}, {"end", n.End, x.End}, {"size", n.Size, x.Size}} {
			if c[1] != c[2] {
				d = append(d, fmt.Sprintf("%s %q vs %q", c[0], c[1], c[2]))
			}
		}
		if s := sameGroup("field", n.Fields, x.Fields); s != "" {
			d = append(d, s)
		}
		if s := sameGroup("action", n.Actions, x.Actions); s != "" {
			d = append(d, s)
		}
		if len(d) > 0 {
			note(fmt.Sprintf("event %s (%s): %s", x.Ordinal, x.Name, strings.Join(d, "; ")))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("native read failed after %d events: %v", res.Events, err)
	}
	if extra, ok := nextGT(); ok {
		note(fmt.Sprintf("XELite event %s (%s) missing from native read", extra.Ordinal, extra.Name))
	}
	if gtFinal.Kind != "final" || gtFinal.Status != "complete" || gtFinal.Records.String() != fmt.Sprint(stats.Events) {
		note(fmt.Sprintf("XELite final %+v vs native %d events", gtFinal.Records, stats.Events))
	}
	return res
}

func TestNativeXELSyntheticFixtureMatchesXELite(t *testing.T) {
	bin := filepath.Join("testdata", "native_synthetic.xel")
	gt := filepath.Join("testdata", "native_synthetic.xelite.jsonl")
	res := compareNativeWithXELite(t, bin, gt)
	if res.Events == 0 || res.Mismatches != 0 {
		t.Fatalf("synthetic parity: events=%d mismatches=%d %v", res.Events, res.Mismatches, res.First)
	}
	// The committed fixture is the writer's output, byte for byte.
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, buildSyntheticXEL(synFixtureEvents, synFixturePerBuffer)) {
		t.Fatal("testdata/native_synthetic.xel differs from buildSyntheticXEL")
	}
}

const synFixtureEvents, synFixturePerBuffer = 12, 5

// TestWriteSyntheticXELFixture regenerates the synthetic fixture when asked.
func TestWriteSyntheticXELFixture(t *testing.T) {
	out := os.Getenv("TRACEFALL_XEL_WRITE_SYNTHETIC")
	if out == "" {
		t.Skip("TRACEFALL_XEL_WRITE_SYNTHETIC not set")
	}
	if err := os.WriteFile(out, buildSyntheticXEL(synFixtureEvents, synFixturePerBuffer), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeTemp(t testing.TB, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func nativeCount(b []byte) (int64, error) {
	st, err := readNativeXEL(context.Background(), bytes.NewReader(b), int64(len(b)), func(*xelRow) error { return nil })
	return st.Events, err
}

func TestNativeXELTruncationFailsClosed(t *testing.T) {
	full := buildSyntheticXEL(6, 3)
	want, err := nativeCount(full)
	if err != nil || want != 6 {
		t.Fatalf("baseline %d %v", want, err)
	}
	// Buffer boundaries: a file ending exactly there is a complete shorter file.
	bounds := map[int]bool{512: true}
	for off := 512; off < len(full); {
		size := int(leU32(full[off+16:]))
		off += size
		bounds[off] = true
	}
	for n := 0; n < len(full); n++ {
		got, err := nativeCount(full[:n])
		if bounds[n] {
			if err != nil || got > want {
				t.Fatalf("truncation at buffer boundary %d: %d %v", n, got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("truncated file of %d bytes accepted (%d events)", n, got)
		}
		if !errors.Is(err, ErrXELCorrupt) {
			t.Fatalf("truncation %d: unclassified error %v", n, err)
		}
	}
}

func leU32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func TestNativeXELByteFlipsNeverPanicAndStayBounded(t *testing.T) {
	full := buildSyntheticXEL(6, 3)
	for i := 0; i < len(full); i++ {
		for _, x := range []byte{0x01, 0x80, 0xff} {
			b := append([]byte(nil), full...)
			b[i] ^= x
			st, err := readNativeXEL(context.Background(), bytes.NewReader(b), int64(len(b)), func(r *xelRow) error {
				if r.Start < 0 || r.End <= r.Start || r.End > int64(len(b)) {
					return fmt.Errorf("row offsets [%d,%d) outside file", r.Start, r.End)
				}
				return nil
			})
			if err != nil && !errors.Is(err, ErrXELCorrupt) && !errors.Is(err, ErrXELLimit) {
				t.Fatalf("flip %d^%#x: unclassified error %v", i, x, err)
			}
			if st.Events > 6 {
				t.Fatalf("flip %d produced %d events", i, st.Events)
			}
		}
	}
}

func TestNativeXELOversizedLengthsRejected(t *testing.T) {
	full := buildSyntheticXEL(2, 2)
	metaAt := 512
	eventAt := metaAt + int(leU32(full[metaAt+16:]))
	put := func(b []byte, at int, v uint32) {
		b[at], b[at+1], b[at+2], b[at+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	cases := map[string]func(b []byte){
		"buffer size beyond file": func(b []byte) { put(b, eventAt+16, 0x7ffffe00) },
		"buffer size not sector":  func(b []byte) { put(b, eventAt+16, 513) },
		"data length beyond size": func(b []byte) { put(b, eventAt+24, 0xffffffff) },
		"metadata section length": func(b []byte) { put(b, metaAt+xelMetaHeaderLen+2, 0xfffffff0) },
		"payload length":          func(b []byte) { put(b, eventAt+xelEventHeaderLen+20, 0xffffff00) },
		"var descriptor length":   func(b []byte) { put(b, eventAt+xelEventHeaderLen+24+79+4, 0x7fffffff) },
		"var descriptor offset":   func(b []byte) { put(b, eventAt+xelEventHeaderLen+24+79, 0x7fffffff) },
		"unknown buffer type":     func(b []byte) { b[eventAt+14] = 7 },
		"bad signature":           func(b []byte) { b[0] = 0 },
		"undefined event ref":     func(b []byte) { b[eventAt+xelEventHeaderLen+1] = 0x77 },
		"session mismatch":        func(b []byte) { b[eventAt+0x20] ^= 1 },
		"event before metadata":   func(b []byte) { b[metaAt+14] = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b := append([]byte(nil), full...)
			mutate(b)
			if n, err := nativeCount(b); err == nil {
				t.Fatalf("accepted (%d events)", n)
			}
		})
	}
	// A huge declared file is refused before any allocation.
	if _, err := readNativeXEL(context.Background(), bytes.NewReader(full), xelMaxFileSize+1, func(*xelRow) error { return nil }); !errors.Is(err, ErrXELLimit) {
		t.Fatalf("file cap: %v", err)
	}
}

func FuzzNativeXEL(f *testing.F) {
	f.Add(buildSyntheticXEL(4, 2))
	f.Add(buildSyntheticXEL(1, 1)[:900])
	f.Fuzz(func(t *testing.T, b []byte) {
		_, err := readNativeXEL(context.Background(), bytes.NewReader(b), int64(len(b)), func(r *xelRow) error {
			if r.End > int64(len(b)) || r.Start < 0 {
				t.Fatalf("row outside input")
			}
			r.protocolJSON()
			return nil
		})
		if err != nil && !errors.Is(err, ErrXELCorrupt) && !errors.Is(err, ErrXELLimit) {
			t.Fatalf("unclassified error %v", err)
		}
	})
}

func TestNativeXELStreamsBoundedBatchesWithEventShape(t *testing.T) {
	path := writeTemp(t, "system_health_0_1.xel", buildSyntheticXEL(300, 40))
	var batches, events int
	var first, act map[string]string
	cov, err := NewNative().ParseStream(context.Background(), path, parsers.ParseContext{EvidencePath: "MSSQL/Log/system_health_0_1.xel"}, func(b parsers.ParseResult) error {
		batches++
		if len(b.Events) == 0 || len(b.Events) > nativeBatchEvents || len(b.Events) != len(b.Raw) {
			return fmt.Errorf("batch of %d events / %d raw", len(b.Events), len(b.Raw))
		}
		for i, e := range b.Events {
			if e.SourceReference != b.Raw[i].SourceReference {
				return fmt.Errorf("raw pairing broken")
			}
			if first == nil {
				first = e.Extra
			}
			if act == nil && e.Extra["sql_field_event_name"] == "synthetic_with_actions" {
				act = e.Extra
			}
		}
		events += len(b.Events)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if events != 300 || cov.RecordsRead != 300 || cov.Mapped != 300 || cov.LimitReached || batches < 3 {
		t.Fatalf("events=%d batches=%d cov=%+v", events, batches, cov)
	}
	syn := buildSyntheticXEL(1, 1)
	firstRecord := fmt.Sprint(512 + int(leU32(syn[512+16:])) + xelEventHeaderLen)
	for k, v := range map[string]string{"sql_evidence_form": "native_xel_go", "sql_field_event_name": "synthetic_all_types", "sql_xe_start_offset": firstRecord, "sql_field_f_int64": "-9000000000000000000", "sql_field_f_valuemap": "SEVEN", "sql_field_f_bitmap": "FlagOne,FlagEight", "sql_field_f_bool": "false", "sql_xe_package": "tfsynthetic"} {
		if first[k] != v {
			t.Errorf("%s = %q, want %q", k, first[k], v)
		}
	}
	for _, k := range []string{"sql_source_sha256", "sql_xe_end_offset", "sql_xe_size", "sql_record_sha256", "sql_xe_timestamp", "sql_reader"} {
		if first[k] == "" {
			t.Errorf("%s missing", k)
		}
	}
	if act["sql_session_id"] != "51" || act["sql_statement"] != "SELECT 1 /* synthetic */\x00" {
		t.Errorf("action mapping: session=%q statement=%q", act["sql_session_id"], act["sql_statement"])
	}
	joined := strings.Join(cov.Notes, " ")
	if !strings.Contains(joined, "NOT content integrity") || !strings.Contains(joined, "complete read") {
		t.Fatalf("coverage notes: %v", cov.Notes)
	}
}

func TestNativeXELSinkErrorStopsAndReportsPartial(t *testing.T) {
	path := writeTemp(t, "x.xel", buildSyntheticXEL(300, 40))
	stop := errors.New("stop")
	n := 0
	cov, err := NewNative().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		n++
		return stop
	})
	if !errors.Is(err, stop) || n != 1 || cov == nil || !strings.Contains(strings.Join(cov.Notes, " "), "PARTIAL") {
		t.Fatalf("err=%v batches=%d cov=%+v", err, n, cov)
	}
}

func TestNativeXELCollectingPathRefusesPartialSuccess(t *testing.T) {
	path := writeTemp(t, "big.xel", buildSyntheticXEL(maxRecords+1, 500))
	r, err := NewNative().Parse(path)
	if !errors.Is(err, ErrXELLimit) || len(r.Events) != 0 {
		t.Fatalf("err=%v events=%d", err, len(r.Events))
	}
	ok := writeTemp(t, "ok.xel", buildSyntheticXEL(7, 3))
	r, err = NewNative().Parse(ok)
	if err != nil || len(r.Events) != 7 || len(r.Raw) != 7 || r.Coverage == nil || r.Coverage.RecordsRead != 7 {
		t.Fatalf("collect: %v %d", err, len(r.Events))
	}
}

func TestNativeXELRejectsGarbageAndSymlink(t *testing.T) {
	if _, err := NewNative().Parse(fixture(t, "x.xel", "not xel")); !errors.Is(err, ErrXELCorrupt) {
		t.Fatalf("garbage: %v", err)
	}
	real := writeTemp(t, "a.xel", buildSyntheticXEL(2, 2))
	link := filepath.Join(t.TempDir(), "l.xel")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewNative().Parse(link); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestXELEngineSelection(t *testing.T) {
	t.Setenv(xelEngineEnv, "")
	if _, ok := New().(*NativeParser); !ok {
		t.Fatal("native is not the default")
	}
	if _, ok := New().(parsers.StreamingParser); !ok {
		t.Fatal("default .xel parser does not stream")
	}
	t.Setenv(xelEngineEnv, "xelite")
	p := New()
	if _, ok := p.(*Parser); !ok {
		t.Fatal("xelite selection ignored")
	}
	t.Setenv("TRACEFALL_MSSQL_READER", "")
	if _, err := p.Parse(writeTemp(t, "a.xel", buildSyntheticXEL(2, 2))); !errors.Is(err, ErrReaderUnavailable) {
		t.Fatalf("explicit xelite without reader must fail closed, got %v", err)
	}
	t.Setenv(xelEngineEnv, "bogus")
	if _, err := New().Parse(writeTemp(t, "b.xel", buildSyntheticXEL(2, 2))); !errors.Is(err, ErrReaderUnavailable) {
		t.Fatalf("invalid engine: %v", err)
	}
	if own, ok := New().(interface{ OwnSandbox(string) bool }); !ok || own.OwnSandbox("x.xel") {
		t.Fatal("native parser must not claim its own sandbox")
	}
}

func TestNativeXELExportsStillParse(t *testing.T) {
	path := fixture(t, "capture.xel.jsonl", `{"name":"sql_batch_starting","timestamp":"2026-01-02T03:04:05Z","fields":{"statement":"SELECT 1"},"actions":{"session_id":52}}`)
	var got int
	cov, err := NewNative().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		got += len(b.Events)
		return nil
	})
	if err != nil || got != 1 || cov == nil || len(cov.Notes) == 0 {
		t.Fatalf("export stream: %v %d %+v", err, got, cov)
	}
}
