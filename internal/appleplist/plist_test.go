package appleplist

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// buildRawBPlist constructs a raw bplist00 byte slice from pre-encoded object
// bodies and an explicit topObject index. Useful for testing edge cases like
// DAGs, cycles, sets, fill bytes, 16-byte ints, and malformed offsets.
func buildRawBPlist(objects [][]byte, topObject uint64, offsetIntSize, objectRefSize int) []byte {
	var buf bytes.Buffer
	buf.Write(bplistMagic)

	offsets := make([]uint64, len(objects))
	for i, obj := range objects {
		offsets[i] = uint64(buf.Len())
		buf.Write(obj)
	}

	offsetTableOffset := uint64(buf.Len())
	for _, off := range offsets {
		buf.Write(appendBigEndianUint(nil, off, offsetIntSize))
	}

	var trailer [32]byte
	trailer[6] = byte(offsetIntSize)
	trailer[7] = byte(objectRefSize)
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objects)))
	binary.BigEndian.PutUint64(trailer[16:24], topObject)
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	buf.Write(trailer[:])
	return buf.Bytes()
}

func TestBinaryRoundTripAllTypes(t *testing.T) {
	ts := time.Date(2025, 1, 15, 10, 30, 0, 500_000_000, time.UTC)
	cocoaOrigin := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	pre2001 := time.Date(1999, 12, 31, 23, 59, 59, 0, time.UTC)

	longASCII := strings.Repeat("launchd-agent-", 30) // 420 bytes (> 14)
	longUTF16 := strings.Repeat("日本語テスト🔐", 10)        // surrogate pairs + BMP (> 14 code units)
	longData := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 64)

	extArr := make([]any, 20)
	for i := range extArr {
		extArr[i] = int64(i * 100)
	}

	extDict := make(map[string]any, 18)
	for i := 0; i < 18; i++ {
		extDict[strings.Repeat("k", i+1)] = int64(i)
	}

	input := map[string]any{
		"nullVal":     nil,
		"boolTrue":    true,
		"boolFalse":   false,
		"int1Min":     int64(0),
		"int1Max":     int64(255),
		"int2Min":     int64(256),
		"int2Max":     int64(65535),
		"int4Min":     int64(65536),
		"int4Max":     int64(0xFFFFFFFF), // 4294967295 (unsigned 4-byte)
		"int8Pos":     int64(1 << 40),
		"int8Max":     int64(math.MaxInt64),
		"int8Neg":     int64(-42),
		"int8Min":     int64(math.MinInt64),
		"float32Val":  float32(3.5),
		"float64Val":  float64(-12345.6789),
		"dateVal":     ts,
		"dateOrigin":  cocoaOrigin,
		"datePre2001": pre2001,
		"dataEmpty":   []byte{},
		"dataShort":   []byte{1, 2, 3, 4},
		"dataLong":    longData,
		"asciiEmpty":  "",
		"asciiShort":  "com.apple.Safari",
		"asciiLong":   longASCII,
		"utf16Short":  "café ☕",
		"utf16Long":   longUTF16,
		"uid1":        UID(7),
		"uid2":        UID(512),
		"uid4":        UID(70000),
		"uid8":        UID(1 << 40),
		"arrayEmpty":  []any{},
		"arrayExt":    extArr,
		"dictExt":     extDict,
		"nested": map[string]any{
			"args": []any{"/bin/sh", "-c", "id"},
		},
	}

	raw1, err := EncodeBinary(input)
	if err != nil {
		t.Fatalf("EncodeBinary failed: %v", err)
	}
	raw2, err := EncodeBinary(input)
	if err != nil {
		t.Fatalf("second EncodeBinary failed: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("EncodeBinary is not deterministic")
	}

	if !Sniff(raw1) {
		t.Fatalf("Sniff rejected encoded bplist00")
	}

	got, format, err := ParseDict(raw1)
	if err != nil {
		t.Fatalf("ParseDict failed: %v", err)
	}
	if format != FormatBinary {
		t.Fatalf("format = %q, want %q", format, FormatBinary)
	}

	if got["nullVal"] != nil {
		t.Errorf("nullVal = %v, want nil", got["nullVal"])
	}
	if got["boolTrue"] != true || got["boolFalse"] != false {
		t.Errorf("bool mismatch: %v / %v", got["boolTrue"], got["boolFalse"])
	}

	intChecks := map[string]int64{
		"int1Min": 0,
		"int1Max": 255,
		"int2Min": 256,
		"int2Max": 65535,
		"int4Min": 65536,
		"int4Max": 0xFFFFFFFF,
		"int8Pos": 1 << 40,
		"int8Max": math.MaxInt64,
		"int8Neg": -42,
		"int8Min": math.MinInt64,
	}
	for k, want := range intChecks {
		if v, ok := got[k].(int64); !ok || v != want {
			t.Errorf("%s = %#v (%T), want %d", k, got[k], got[k], want)
		}
	}

	if v, ok := got["float32Val"].(float64); !ok || v != 3.5 {
		t.Errorf("float32Val = %#v, want 3.5", got["float32Val"])
	}
	if v, ok := got["float64Val"].(float64); !ok || math.Abs(v-(-12345.6789)) > 1e-9 {
		t.Errorf("float64Val = %#v, want -12345.6789", got["float64Val"])
	}

	if d, ok := got["dateVal"].(time.Time); !ok || d.Sub(ts).Abs() > time.Microsecond {
		t.Errorf("dateVal = %v, want %v", got["dateVal"], ts)
	}
	if d, ok := got["dateOrigin"].(time.Time); !ok || !d.Equal(cocoaOrigin) {
		t.Errorf("dateOrigin = %v, want %v", got["dateOrigin"], cocoaOrigin)
	}
	if d, ok := got["datePre2001"].(time.Time); !ok || !d.Equal(pre2001) {
		t.Errorf("datePre2001 = %v, want %v", got["datePre2001"], pre2001)
	}

	if !bytes.Equal(BytesVal(got, "dataEmpty"), []byte{}) {
		t.Errorf("dataEmpty mismatch")
	}
	if !bytes.Equal(BytesVal(got, "dataShort"), []byte{1, 2, 3, 4}) {
		t.Errorf("dataShort mismatch")
	}
	if !bytes.Equal(BytesVal(got, "dataLong"), longData) {
		t.Errorf("dataLong mismatch")
	}

	if StringVal(got, "asciiEmpty") != "" ||
		StringVal(got, "asciiShort") != "com.apple.Safari" ||
		StringVal(got, "asciiLong") != longASCII ||
		StringVal(got, "utf16Short") != "café ☕" ||
		StringVal(got, "utf16Long") != longUTF16 {
		t.Errorf("string round-trip mismatch")
	}

	if got["uid1"] != UID(7) || got["uid2"] != UID(512) || got["uid4"] != UID(70000) || got["uid8"] != UID(1<<40) {
		t.Errorf("UID round-trip mismatch: %v %v %v %v", got["uid1"], got["uid2"], got["uid4"], got["uid8"])
	}

	if arr := SliceVal(got, "arrayExt"); len(arr) != 20 || arr[19] != int64(1900) {
		t.Errorf("arrayExt mismatch: len=%d", len(arr))
	}
	if dm := DictVal(got, "dictExt"); len(dm) != 18 || IntVal(dm, "kkkkk") != 4 {
		t.Errorf("dictExt mismatch: len=%d", len(dm))
	}
	if args := StringSlice(DictVal(got, "nested"), "args"); len(args) != 3 || args[0] != "/bin/sh" {
		t.Errorf("nested args mismatch: %v", args)
	}
}

func TestBinaryMultiByteRefsAndOffsets(t *testing.T) {
	// > 256 objects forces 2-byte objectRefSize and 2-byte offsetIntSize.
	arr := make([]any, 300)
	for i := range arr {
		arr[i] = strings.Repeat("x", 10)
	}
	raw, err := EncodeBinary(arr)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	val, format, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if format != FormatBinary {
		t.Fatalf("format = %q, want %q", format, FormatBinary)
	}
	gotArr, ok := val.([]any)
	if !ok || len(gotArr) != 300 {
		t.Fatalf("got len %d, want 300", len(gotArr))
	}
	// ParseDict must return ErrNotDict for top-level array.
	if _, _, err := ParseDict(raw); !errors.Is(err, ErrNotDict) {
		t.Fatalf("ParseDict on array: got %v, want ErrNotDict", err)
	}
}

func TestBinarySpecialTypes_SetFillAnd16ByteInt(t *testing.T) {
	// Build a 16-byte integer for -42, +42, >MaxInt64 (clamped), <MinInt64 (clamped),
	// a fill byte (0x0F), and a set (0xC2).
	make16 := func(hi, lo uint64) []byte {
		b := make([]byte, 17)
		b[0] = 0x14
		binary.BigEndian.PutUint64(b[1:9], hi)
		binary.BigEndian.PutUint64(b[9:17], lo)
		return b
	}

	objs := [][]byte{
		// 0: Set with 5 elements [1, 2, 3, 4, 5]
		{0xC5, 1, 2, 3, 4, 5},
		// 1: fill byte -> nil
		{0x0F},
		// 2: 16-byte int +42
		make16(0, 42),
		// 3: 16-byte int -42
		make16(0xFFFFFFFFFFFFFFFF, ^uint64(41)),
		// 4: 16-byte int > MaxInt64 (0x0000..._FFFFFFFFFFFFFFFF) -> clamped to MaxInt64
		make16(0, 0xFFFFFFFFFFFFFFFF),
		// 5: 16-byte int < MinInt64 -> clamped to MinInt64
		make16(0x8000000000000000, 0),
	}

	raw := buildRawBPlist(objs, 0, 1, 1)
	val, format, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if format != FormatBinary {
		t.Fatalf("format = %q, want binary", format)
	}
	arr, ok := val.([]any)
	if !ok || len(arr) != 5 {
		t.Fatalf("expected 5-element slice from set, got %#v", val)
	}
	if arr[0] != nil {
		t.Errorf("fill byte = %#v, want nil", arr[0])
	}
	if arr[1] != int64(42) {
		t.Errorf("16B +42 = %#v", arr[1])
	}
	if arr[2] != int64(-42) {
		t.Errorf("16B -42 = %#v", arr[2])
	}
	if arr[3] != int64(math.MaxInt64) {
		t.Errorf("16B >MaxInt64 = %#v, want MaxInt64", arr[3])
	}
	if arr[4] != int64(math.MinInt64) {
		t.Errorf("16B <MinInt64 = %#v, want MinInt64", arr[4])
	}
}

func TestBinarySharedDAGAllowed(t *testing.T) {
	// Object 0: Dict { "a": obj(3), "b": obj(3) }
	// Object 1: "a"
	// Object 2: "b"
	// Object 3: Array [ obj(4), obj(4) ]
	// Object 4: "shared-value"
	objs := [][]byte{
		{0xD2, 1, 2, 3, 3},
		{0x51, 'a'},
		{0x51, 'b'},
		{0xA2, 4, 4},
		append([]byte{0x5C}, []byte("shared-value")...),
	}
	raw := buildRawBPlist(objs, 0, 1, 1)

	m, format, err := ParseDict(raw)
	if err != nil {
		t.Fatalf("valid DAG bplist should succeed, got: %v", err)
	}
	if format != FormatBinary {
		t.Fatalf("format = %q, want %q", format, FormatBinary)
	}
	a := StringSlice(m, "a")
	b := StringSlice(m, "b")
	if len(a) != 2 || a[0] != "shared-value" || a[1] != "shared-value" {
		t.Fatalf("unexpected a: %v", a)
	}
	if len(b) != 2 || b[0] != "shared-value" || b[1] != "shared-value" {
		t.Fatalf("unexpected b: %v", b)
	}
}

func TestXMLPlistAllTypes(t *testing.T) {
	xmlData := "\xEF\xBB\xBF" + `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- LaunchDaemon fixture -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.example.agent &amp; helper</string>
	<key>RunAtLoad</key>
	<true/>
	<key>Disabled</key>
	<false></false>
	<key>StartInterval</key>
	<integer>3600</integer>
	<key>NegativeInt</key>
	<integer>-99</integer>
	<key>HexInt</key>
	<integer>0x10</integer>
	<key>ThrottleRatio</key>
	<real>0.75</real>
	<key>Created</key>
	<date>2025-01-15T10:30:00Z</date>
	<key>Payload</key>
	<data>
		SGVsbG8s
		IFdvcmxkIQ==
	</data>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/agent</string>
		<string>--daemon</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin</string>
		<key>DEBUG</key>
		<integer>1</integer>
	</dict>
</dict>
</plist>`

	if !Sniff([]byte(xmlData)) {
		t.Fatalf("Sniff rejected valid XML plist with BOM")
	}

	m, format, err := ParseDict([]byte(xmlData))
	if err != nil {
		t.Fatalf("ParseDict XML failed: %v", err)
	}
	if format != FormatXML {
		t.Fatalf("format = %q, want %q", format, FormatXML)
	}

	if got := StringVal(m, "Label"); got != "com.example.agent & helper" {
		t.Errorf("Label = %q", got)
	}
	if !BoolVal(m, "RunAtLoad") || BoolVal(m, "Disabled") {
		t.Errorf("bool mismatch")
	}
	if IntVal(m, "StartInterval") != 3600 || IntVal(m, "NegativeInt") != -99 || IntVal(m, "HexInt") != 16 {
		t.Errorf("int mismatch: %d %d %d", IntVal(m, "StartInterval"), IntVal(m, "NegativeInt"), IntVal(m, "HexInt"))
	}
	if r, ok := m["ThrottleRatio"].(float64); !ok || r != 0.75 {
		t.Errorf("ThrottleRatio = %#v", m["ThrottleRatio"])
	}
	wantDate := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	if !TimeVal(m, "Created").Equal(wantDate) {
		t.Errorf("Created = %v, want %v", TimeVal(m, "Created"), wantDate)
	}
	if string(BytesVal(m, "Payload")) != "Hello, World!" {
		t.Errorf("Payload = %q", string(BytesVal(m, "Payload")))
	}
	args := StringSlice(m, "ProgramArguments")
	if len(args) != 2 || args[0] != "/usr/local/bin/agent" || args[1] != "--daemon" {
		t.Errorf("ProgramArguments = %v", args)
	}
	env := StringMap(m, "EnvironmentVariables")
	if env["PATH"] != "/usr/bin:/bin" || env["DEBUG"] != "1" {
		t.Errorf("EnvironmentVariables = %v", env)
	}
}

func TestXMLPlistMalformedRejected(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"wrong_root", `<?xml version="1.0"?><rss><channel/></rss>`},
		{"unclosed_dict", `<plist><dict><key>a</key><string>b</string></plist>`},
		{"missing_value_for_key", `<plist><dict><key>orphan</key></dict></plist>`},
		{"non_key_in_dict", `<plist><dict><string>oops</string></dict></plist>`},
		{"bad_integer", `<plist><integer>notanint</integer></plist>`},
		{"bad_real", `<plist><real>notareal</real></plist>`},
		{"bad_date", `<plist><date>not-a-date</date></plist>`},
		{"bad_base64", `<plist><data>!!!not-base64!!!</data></plist>`},
		{"unknown_element", `<plist><custom>hi</custom></plist>`},
		{"nested_in_string", `<plist><string><inner/></string></plist>`},
		{"text_in_true", `<plist><true>yes</true></plist>`},
		{"multiple_roots", `<plist><string>a</string><string>b</string></plist>`},
		{"garbage_before_plist", `hello<plist><true/></plist>`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Parse([]byte(tc.body)); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSniff(t *testing.T) {
	positives := []struct {
		name   string
		header []byte
	}{
		{"bplist00", []byte("bplist00\x00\x01\x02")},
		{"xml_doctype_plist", []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"`)},
		{"xml_direct_plist", []byte(`<?xml version="1.0"?><plist version="1.0"><dict/>`)},
		{"doctype_only", []byte(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN">`)},
		{"plist_tag_only", []byte(`<plist version="1.0">`)},
		{"plist_tag_truncated", []byte(`<plist`)},
		{"bom_and_whitespace", []byte("\xEF\xBB\xBF  \n\t <PLIST VERSION=\"1.0\">")},
	}
	for _, tc := range positives {
		t.Run("pos_"+tc.name, func(t *testing.T) {
			if !Sniff(tc.header) {
				t.Errorf("Sniff(%q) = false, want true", tc.header)
			}
		})
	}

	negatives := []struct {
		name   string
		header []byte
	}{
		{"empty", nil},
		{"bplist_truncated", []byte("bplist0")},
		{"generic_xml", []byte(`<?xml version="1.0"?><rss version="2.0"><item>plist</item></rss>`)},
		{"xml_notaplist_tag", []byte(`<?xml version="1.0"?><plistish/>`)},
		{"json", []byte(`{"plist": true, "bplist00": "nope"}`)},
		{"sqlite", []byte("SQLite format 3\x00\x10\x00\x01\x01")},
		{"evtx", []byte("ElfFile\x00\x00\x00\x00\x00\x00\x00\x00\x00")},
		{"elf", []byte("\x7fELF\x02\x01\x01\x00")},
		{"random_bytes", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F'}},
	}
	for _, tc := range negatives {
		t.Run("neg_"+tc.name, func(t *testing.T) {
			if Sniff(tc.header) {
				t.Errorf("Sniff(%q) = true, want false", tc.header)
			}
		})
	}
}

func TestSafetyLimitsAndAntiDoS(t *testing.T) {
	t.Run("truncated_trailer", func(t *testing.T) {
		raw := []byte("bplist00\x00\x01\x02\x03")
		if _, _, err := Parse(raw); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("got %v, want ErrInvalidFormat", err)
		}
	})

	t.Run("oob_object_offset", func(t *testing.T) {
		raw := buildRawBPlist([][]byte{{0x09}}, 0, 1, 1)
		// Corrupt offset table entry (byte 9) to point past offsetTableOffset.
		raw[9] = 0xFE
		if _, _, err := Parse(raw); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("got %v, want ErrInvalidFormat", err)
		}
	})

	t.Run("oob_offset_in_header", func(t *testing.T) {
		raw := buildRawBPlist([][]byte{{0x09}}, 0, 1, 1)
		// Point object 0 into the magic header (< 8).
		raw[9] = 2
		if _, _, err := Parse(raw); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("got %v, want ErrInvalidFormat", err)
		}
	})

	t.Run("oob_child_ref", func(t *testing.T) {
		raw := buildRawBPlist([][]byte{{0xA1, 5}}, 0, 1, 1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("got %v, want ErrInvalidFormat", err)
		}
	})

	t.Run("direct_cyclic_ref", func(t *testing.T) {
		// Object 0 is an array containing a reference to itself (0).
		raw := buildRawBPlist([][]byte{{0xA1, 0}}, 0, 1, 1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrCyclicRef) {
			t.Fatalf("got %v, want ErrCyclicRef", err)
		}
	})

	t.Run("mutual_cyclic_ref", func(t *testing.T) {
		// Dict 0 { "k": Dict 1 }, Dict 1 { "k": Dict 0 }.
		objs := [][]byte{
			{0xD1, 2, 1},
			{0xD1, 2, 0},
			{0x51, 'k'},
		}
		raw := buildRawBPlist(objs, 0, 1, 1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrCyclicRef) {
			t.Fatalf("got %v, want ErrCyclicRef", err)
		}
	})

	t.Run("binary_max_depth", func(t *testing.T) {
		depth := MaxDepth + 2
		objs := make([][]byte, depth+1)
		for i := 0; i < depth; i++ {
			objs[i] = []byte{0xA1, byte(i + 1)}
		}
		objs[depth] = []byte{0x09}
		raw := buildRawBPlist(objs, 0, 2, 1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrMaxDepth) {
			t.Fatalf("got %v, want ErrMaxDepth", err)
		}
	})

	t.Run("xml_max_depth", func(t *testing.T) {
		depth := MaxDepth + 2
		var sb strings.Builder
		sb.WriteString("<plist>")
		for i := 0; i < depth; i++ {
			sb.WriteString("<array>")
		}
		sb.WriteString("<true/>")
		for i := 0; i < depth; i++ {
			sb.WriteString("</array>")
		}
		sb.WriteString("</plist>")

		if _, _, err := Parse([]byte(sb.String())); !errors.Is(err, ErrMaxDepth) {
			t.Fatalf("got %v, want ErrMaxDepth", err)
		}
	})

	t.Run("oversized_payload", func(t *testing.T) {
		big := make([]byte, MaxPlistBytes+1)
		copy(big, bplistMagic)
		if _, _, err := Parse(big); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("got %v, want ErrTooLarge", err)
		}
	})

	t.Run("binary_max_objects_trailer", func(t *testing.T) {
		raw := buildRawBPlist([][]byte{{0x09}}, 0, 1, 1)
		// Overwrite numObjects in trailer to MaxObjects + 1.
		trailerOff := len(raw) - 32
		binary.BigEndian.PutUint64(raw[trailerOff+8:trailerOff+16], MaxObjects+1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrMaxObjects) {
			t.Fatalf("got %v, want ErrMaxObjects", err)
		}
	})

	t.Run("binary_dag_bomb", func(t *testing.T) {
		// 30-level binary tree DAG: 2^30 (~1 billion) expanded references from 31 objects.
		const levels = 30
		objs := make([][]byte, levels+1)
		for i := 0; i < levels; i++ {
			objs[i] = []byte{0xA2, byte(i + 1), byte(i + 1)}
		}
		objs[levels] = []byte{0x09}
		raw := buildRawBPlist(objs, 0, 1, 1)
		if _, _, err := Parse(raw); !errors.Is(err, ErrMaxObjects) {
			t.Fatalf("DAG bomb: got %v, want ErrMaxObjects", err)
		}
	})
}

func TestMacAbsoluteTimeAndUnixTime(t *testing.T) {
	want := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	sec := float64(want.Unix() - MacEpochUnixOffset) // 758629800

	if got := MacAbsoluteTime(sec); !got.Equal(want) {
		t.Errorf("MacAbsoluteTime(sec) = %v, want %v", got, want)
	}

	// Fractional seconds.
	wantFrac := time.Date(2025, 1, 15, 10, 30, 0, 250_000_000, time.UTC)
	if got := MacAbsoluteTime(sec + 0.25); !got.Equal(wantFrac) {
		t.Errorf("MacAbsoluteTime(frac) = %v, want %v", got, wantFrac)
	}

	// Microseconds (> 1e12).
	if got := MacAbsoluteTime(sec * 1e6); got.Sub(want).Abs() > time.Millisecond {
		t.Errorf("MacAbsoluteTime(us) = %v, want %v", got, want)
	}

	// Nanoseconds (> 1e15).
	if got := MacAbsoluteTime(sec * 1e9); got.Sub(want).Abs() > time.Second {
		t.Errorf("MacAbsoluteTime(ns) = %v, want %v", got, want)
	}

	// Zero / NaN / Inf -> zero time.Time{}.
	for _, bad := range []float64{0, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if got := MacAbsoluteTime(bad); !got.IsZero() {
			t.Errorf("MacAbsoluteTime(%v) = %v, want zero", bad, got)
		}
		if got := UnixTimeFloat(bad); !got.IsZero() {
			t.Errorf("UnixTimeFloat(%v) = %v, want zero", bad, got)
		}
	}

	// UnixTimeFloat known value.
	if got := UnixTimeFloat(float64(want.Unix()) + 0.5); !got.Equal(want.Add(500 * time.Millisecond)) {
		t.Errorf("UnixTimeFloat = %v, want %v", got, want.Add(500*time.Millisecond))
	}
}

func TestTypedHelpers(t *testing.T) {
	// Nil map safety.
	if StringVal(nil, "a") != "" || BoolVal(nil, "a") || IntVal(nil, "a") != 0 ||
		StringSlice(nil, "a") != nil || StringMap(nil, "a") != nil ||
		BytesVal(nil, "a") != nil || !TimeVal(nil, "a").IsZero() ||
		SliceVal(nil, "a") != nil || DictVal(nil, "a") != nil {
		t.Fatalf("nil map helpers did not return zero values")
	}

	want := time.Date(2025, 1, 15, 10, 30, 0, 0, time.UTC)
	m := map[string]any{
		"uid":          UID(42),
		"intStr":       "1234",
		"boolInt":      int64(1),
		"boolStr":      "YES",
		"safariDate":   "758629800.0",
		"isoDate":      "2025-01-15T10:30:00Z",
		"cocoaNumDate": float64(758629800),
		"mixedSlice":   []any{"a", int64(5), "b"},
	}

	if IntVal(m, "uid") != 42 {
		t.Errorf("IntVal(UID) = %d", IntVal(m, "uid"))
	}
	if IntVal(m, "intStr") != 1234 {
		t.Errorf("IntVal(str) = %d", IntVal(m, "intStr"))
	}
	if !BoolVal(m, "boolInt") || !BoolVal(m, "boolStr") {
		t.Errorf("BoolVal coercion failed")
	}
	if !TimeVal(m, "safariDate").Equal(want) {
		t.Errorf("TimeVal(safariDate) = %v, want %v", TimeVal(m, "safariDate"), want)
	}
	if !TimeVal(m, "isoDate").Equal(want) {
		t.Errorf("TimeVal(isoDate) = %v, want %v", TimeVal(m, "isoDate"), want)
	}
	if !TimeVal(m, "cocoaNumDate").Equal(want) {
		t.Errorf("TimeVal(cocoaNumDate) = %v, want %v", TimeVal(m, "cocoaNumDate"), want)
	}
	ss := StringSlice(m, "mixedSlice")
	if len(ss) != 2 || ss[0] != "a" || ss[1] != "b" {
		t.Errorf("StringSlice(mixed) = %v", ss)
	}
}
