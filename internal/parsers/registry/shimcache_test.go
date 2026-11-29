package registry_test

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/registry"
	"tracefall/internal/regf/regfgen"
)

// Shimcache (AppCompatCache) tests. All fixtures are synthetic with neutral
// placeholder hostnames and file paths.

type shimEntrySpec struct {
	path      string
	appendNul bool
	lastMod   time.Time
	zeroTime  bool
	flags     uint32
	dataBlob  []byte
}

func encodeUTF16LE(s string, appendNul bool) []byte {
	u16 := utf16.Encode([]rune(s))
	if appendNul {
		u16 = append(u16, 0)
	}
	b := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return b
}

// buildShimcache10ts constructs a valid Windows 10 / Server 2016/2019/2022/2025
// 10ts AppCompatCache binary blob.
func buildShimcache10ts(headerSize uint32, entries []shimEntrySpec) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(hdr[0:4], headerSize)
	buf.Write(hdr)

	for _, e := range entries {
		pathBytes := encodeUTF16LE(e.path, e.appendNul)
		var ft uint64
		if !e.zeroTime {
			ft = filetimeOf(e.lastMod)
		}
		entryDataSize := uint32(2 + len(pathBytes) + 8 + 4 + len(e.dataBlob))

		buf.WriteString("10ts")
		_ = binary.Write(&buf, binary.LittleEndian, e.flags)
		_ = binary.Write(&buf, binary.LittleEndian, entryDataSize)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(pathBytes)))
		buf.Write(pathBytes)
		_ = binary.Write(&buf, binary.LittleEndian, ft)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(e.dataBlob)))
		buf.Write(e.dataBlob)
	}
	return buf.Bytes()
}

func shimcacheControlSet(csName, host string, keyTime time.Time, values ...regfgen.Value) *regfgen.Key {
	appCompat := regfgen.NewKey("AppCompatCache").WithLastWrite(keyTime).WithValues(values...)
	sm := regfgen.NewKey("Session Manager", appCompat)
	children := []*regfgen.Key{sm}
	if host != "" {
		cnLeaf := regfgen.NewKey("ComputerName").WithLastWrite(keyTime).WithValues(
			regfgen.StringValue("ComputerName", host),
		)
		children = append(children, regfgen.NewKey("ComputerName", cnLeaf))
	}
	return regfgen.NewKey(csName, regfgen.NewKey("Control", children...))
}

func shimcacheSystemHive(current uint32, keyTime time.Time, controlSets ...*regfgen.Key) []byte {
	children := append([]*regfgen.Key(nil), controlSets...)
	if current > 0 {
		children = append(children, regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", current)))
	}
	root := regfgen.NewKey("SYSTEM", children...).WithLastWrite(keyTime)
	return regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)
}

func parseShimcacheResult(t *testing.T, hive []byte) ([]model.Event, *model.ParseCoverage) {
	t.Helper()
	path := writeHive(t, "SYSTEM", hive)
	res, err := parser.New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "Windows/System32/config/SYSTEM"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("raw records = %d, events = %d", len(res.Raw), len(res.Events))
	}
	return res.Events, res.Coverage
}

func shimcacheEventsOnly(events []model.Event) []model.Event {
	var out []model.Event
	for _, e := range events {
		if e.EventType == model.EventShimcacheEntry {
			out = append(out, e)
		}
	}
	return out
}

func TestShimcache_EventArtifactTypeRegistered(t *testing.T) {
	types := parser.New().EventArtifactTypes()
	if !slices.Contains(types, model.ArtifactShimcache) {
		t.Errorf("EventArtifactTypes() = %v, missing %q", types, model.ArtifactShimcache)
	}
}

func TestShimcache_10tsHeader0x30AndForensicSemantics(t *testing.T) {
	keyTime := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	t0 := time.Date(2026, 6, 10, 8, 30, 0, 0, time.UTC)
	t1 := time.Date(2026, 6, 11, 14, 45, 12, 0, time.UTC)

	blob := buildShimcache10ts(0x30, []shimEntrySpec{
		{path: `C:\Windows\System32\cmd.exe`, lastMod: t0, dataBlob: []byte{1, 2, 3, 4}},
		{path: `C:\Tools\diag.exe`, lastMod: t1, flags: 1},
	})
	hive := shimcacheSystemHive(1, keyTime, shimcacheControlSet("ControlSet001", "HOST-A", keyTime,
		regfgen.BinaryValue("AppCompatCache", blob),
		regfgen.DWordValue("CacheMainSdb", 1), // unrelated sibling value must be ignored
	))

	events, coverage := parseShimcacheResult(t, hive)
	if coverage != nil && len(coverage.Notes) > 0 {
		t.Errorf("unexpected coverage notes on clean 10ts blob: %v", coverage.Notes)
	}
	got := shimcacheEventsOnly(events)
	if len(got) != 2 {
		t.Fatalf("shimcache_entry count = %d, want 2", len(got))
	}

	wantEvidence := "Windows AppCompatCache recorded this file path; presence alone does not prove execution"
	wantTimestamp := "File LastModified timestamp from NTFS at cache-write time, not execution time"

	checks := []struct {
		pos     string
		path    string
		when    time.Time
		whenStr string
	}{
		{"0", `C:\Windows\System32\cmd.exe`, t0, "2026-06-10T08:30:00Z"},
		{"1", `C:\Tools\diag.exe`, t1, "2026-06-11T14:45:12Z"},
	}

	for i, want := range checks {
		ev := got[i]
		if ev.ArtifactType != model.ArtifactShimcache {
			t.Errorf("[%d] ArtifactType = %q, want %q", i, ev.ArtifactType, model.ArtifactShimcache)
		}
		if ev.EventType != model.EventShimcacheEntry {
			t.Errorf("[%d] EventType = %q, want %q", i, ev.EventType, model.EventShimcacheEntry)
		}
		if ev.Host != "HOST-A" {
			t.Errorf("[%d] Host = %q, want HOST-A", i, ev.Host)
		}
		if !ev.Timestamp.Equal(want.when) {
			t.Errorf("[%d] Timestamp = %v, want %v", i, ev.Timestamp, want.when)
		}
		if ev.FilePath != want.path {
			t.Errorf("[%d] FilePath = %q, want %q", i, ev.FilePath, want.path)
		}
		if ev.Extra["cache_position"] != want.pos {
			t.Errorf("[%d] cache_position = %q, want %q", i, ev.Extra["cache_position"], want.pos)
		}
		if ev.Extra["control_set"] != "ControlSet001" {
			t.Errorf("[%d] control_set = %q, want ControlSet001", i, ev.Extra["control_set"])
		}
		if ev.Extra["file_path"] != want.path {
			t.Errorf("[%d] Extra[file_path] = %q, want %q", i, ev.Extra["file_path"], want.path)
		}
		if ev.Extra["last_modified_utc"] != want.whenStr {
			t.Errorf("[%d] last_modified_utc = %q, want %q", i, ev.Extra["last_modified_utc"], want.whenStr)
		}
		if ev.Extra["evidence_meaning"] != wantEvidence {
			t.Errorf("[%d] evidence_meaning = %q, want %q", i, ev.Extra["evidence_meaning"], wantEvidence)
		}
		if ev.Extra["timestamp_meaning"] != wantTimestamp {
			t.Errorf("[%d] timestamp_meaning = %q, want %q", i, ev.Extra["timestamp_meaning"], wantTimestamp)
		}
		if ev.Extra["shimcache_header_size"] != "0x30" {
			t.Errorf("[%d] shimcache_header_size = %q, want 0x30", i, ev.Extra["shimcache_header_size"])
		}
		// Strict forensic discipline: no process or user fields fabricated.
		if ev.ProcessName != "" || ev.ProcessPath != "" || ev.CommandLine != "" || ev.PID != 0 || ev.PPID != 0 || ev.User != "" {
			t.Errorf("[%d] process/user fields must stay empty: proc=%q path=%q cmd=%q pid=%d ppid=%d user=%q",
				i, ev.ProcessName, ev.ProcessPath, ev.CommandLine, ev.PID, ev.PPID, ev.User)
		}
	}
}

func TestShimcache_10tsHeader0x34AndTrailingNulPath(t *testing.T) {
	keyTime := time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)
	t0 := time.Date(2026, 6, 20, 11, 22, 33, 0, time.UTC)

	blob := buildShimcache10ts(0x34, []shimEntrySpec{
		{path: `C:\Windows\System32\svchost.exe`, appendNul: true, lastMod: t0, dataBlob: []byte{0xde, 0xad, 0xbe, 0xef}},
	})
	hive := shimcacheSystemHive(1, keyTime, shimcacheControlSet("ControlSet001", "HOST-A", keyTime,
		regfgen.BinaryValue("AppCompatCache", blob),
	))

	events, _ := parseShimcacheResult(t, hive)
	got := shimcacheEventsOnly(events)
	if len(got) != 1 {
		t.Fatalf("shimcache_entry count = %d, want 1", len(got))
	}
	if got[0].FilePath != `C:\Windows\System32\svchost.exe` {
		t.Errorf("FilePath = %q, want trailing NUL stripped", got[0].FilePath)
	}
	if got[0].Extra["shimcache_header_size"] != "0x34" {
		t.Errorf("shimcache_header_size = %q, want 0x34", got[0].Extra["shimcache_header_size"])
	}
	if got[0].Extra["shimcache_data_size"] != "4" {
		t.Errorf("shimcache_data_size = %q, want 4", got[0].Extra["shimcache_data_size"])
	}
}

func TestShimcache_SelectCurrentReadsOnlyActiveControlSet(t *testing.T) {
	keyTime := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 2, 2, 0, 0, 0, time.UTC)

	hive := shimcacheSystemHive(2, keyTime,
		shimcacheControlSet("ControlSet001", "HOST-A", keyTime,
			regfgen.BinaryValue("AppCompatCache", buildShimcache10ts(0x34, []shimEntrySpec{
				{path: `C:\Windows\System32\stale.exe`, lastMod: t1},
			})),
		),
		shimcacheControlSet("ControlSet002", "HOST-A", keyTime,
			regfgen.BinaryValue("AppCompatCache", buildShimcache10ts(0x34, []shimEntrySpec{
				{path: `C:\Windows\System32\active.exe`, lastMod: t2},
			})),
		),
	)

	events, _ := parseShimcacheResult(t, hive)
	got := shimcacheEventsOnly(events)
	if len(got) != 1 {
		t.Fatalf("shimcache_entry count = %d, want 1", len(got))
	}
	if got[0].FilePath != `C:\Windows\System32\active.exe` {
		t.Errorf("FilePath = %q, want ControlSet002 entry", got[0].FilePath)
	}
	if got[0].Extra["control_set"] != "ControlSet002" {
		t.Errorf("control_set = %q, want ControlSet002", got[0].Extra["control_set"])
	}
	if got[0].Extra["shimcache_control_set_status"] != "selected" {
		t.Errorf("shimcache_control_set_status = %q, want selected", got[0].Extra["shimcache_control_set_status"])
	}
}

func TestShimcache_UnresolvedSelectQualifiesControlSetsAndPreservesDedup(t *testing.T) {
	keyTime := time.Date(2026, 7, 2, 10, 0, 0, 0, time.UTC)
	sameTime := time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC)
	samePath := `C:\Windows\System32\cmd.exe`

	hive := shimcacheSystemHive(0, keyTime, // Select key omitted -> unresolved
		shimcacheControlSet("ControlSet001", "", keyTime,
			regfgen.BinaryValue("AppCompatCache", buildShimcache10ts(0x34, []shimEntrySpec{
				{path: samePath, lastMod: sameTime},
			})),
		),
		shimcacheControlSet("ControlSet002", "", keyTime,
			regfgen.BinaryValue("AppCompatCache", buildShimcache10ts(0x34, []shimEntrySpec{
				{path: samePath, lastMod: sameTime},
			})),
		),
	)

	events, coverage := parseShimcacheResult(t, hive)
	got := shimcacheEventsOnly(events)
	if len(got) != 2 {
		t.Fatalf("shimcache_entry count = %d, want 2 (one per control set)", len(got))
	}
	if got[0].Extra["control_set"] == got[1].Extra["control_set"] {
		t.Errorf("expected distinct control_set values, got %q and %q", got[0].Extra["control_set"], got[1].Extra["control_set"])
	}
	if got[0].Extra["shimcache_control_set_status"] != "unresolved" || got[1].Extra["shimcache_control_set_status"] != "unresolved" {
		t.Errorf("expected unresolved status, got %q and %q", got[0].Extra["shimcache_control_set_status"], got[1].Extra["shimcache_control_set_status"])
	}
	if got[0].ComputeDedupHash() == got[1].ComputeDedupHash() {
		t.Error("same path and timestamp in different control sets collapsed under ComputeDedupHash")
	}
	if coverage == nil || !strings.Contains(strings.Join(coverage.Notes, " "), "unresolved") {
		t.Errorf("expected unresolved control set coverage note, got %+v", coverage)
	}
}

func TestShimcache_DuplicatePathsAndZeroFiletime(t *testing.T) {
	keyTime := time.Date(2026, 7, 3, 10, 0, 0, 0, time.UTC)
	sameTime := time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC)

	blob := buildShimcache10ts(0x34, []shimEntrySpec{
		{path: `C:\Windows\System32\cmd.exe`, lastMod: sameTime},
		{path: `C:\Windows\System32\cmd.exe`, lastMod: sameTime},
		{path: `C:\Windows\System32\undated.exe`, zeroTime: true},
	})
	hive := shimcacheSystemHive(1, keyTime, shimcacheControlSet("ControlSet001", "HOST-A", keyTime,
		regfgen.BinaryValue("AppCompatCache", blob),
	))

	events, _ := parseShimcacheResult(t, hive)
	got := shimcacheEventsOnly(events)
	if len(got) != 3 {
		t.Fatalf("shimcache_entry count = %d, want 3", len(got))
	}
	if got[0].Extra["cache_position"] != "0" || got[1].Extra["cache_position"] != "1" {
		t.Errorf("cache_position = %q, %q; want 0, 1", got[0].Extra["cache_position"], got[1].Extra["cache_position"])
	}
	if got[0].ComputeDedupHash() == got[1].ComputeDedupHash() {
		t.Error("entries with same path and timestamp at different positions must not collapse")
	}
	if !got[2].Timestamp.IsZero() {
		t.Errorf("zero FILETIME entry got non-zero timestamp %v", got[2].Timestamp)
	}
	if got[2].Extra["last_modified_utc"] != "" {
		t.Errorf("zero FILETIME entry last_modified_utc = %q, want empty", got[2].Extra["last_modified_utc"])
	}
}

func TestShimcache_FailClosedOnCorruptAndTruncatedData(t *testing.T) {
	keyTime := time.Date(2026, 7, 4, 10, 0, 0, 0, time.UTC)
	t0 := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	validOne := buildShimcache10ts(0x34, []shimEntrySpec{
		{path: `C:\Windows\System32\good.exe`, lastMod: t0},
	})
	validPlusTruncatedSecond := append(append([]byte(nil), validOne...), []byte("10ts\x00\x00\x00\x00\x40\x00\x00\x00\x10\x00")...)

	// Header 0x34 with only 50 bytes.
	short0x34 := make([]byte, 50)
	binary.LittleEndian.PutUint32(short0x34[0:4], 0x34)

	// Unsupported legacy Win7 header signature (0xbadc0fee).
	legacyWin7 := make([]byte, 64)
	binary.LittleEndian.PutUint32(legacyWin7[0:4], 0xbadc0fee)

	// Wrong entry magic ("00ts").
	badMagic := make([]byte, 0x30+32)
	binary.LittleEndian.PutUint32(badMagic[0:4], 0x30)
	copy(badMagic[0x30:], "00ts")

	// Huge entry_data_size (0xFFFFFFFF) attempting integer overflow / OOB read.
	hugeEntrySize := make([]byte, 0x30+16)
	binary.LittleEndian.PutUint32(hugeEntrySize[0:4], 0x30)
	copy(hugeEntrySize[0x30:], "10ts")
	binary.LittleEndian.PutUint32(hugeEntrySize[0x30+8:0x30+12], 0xFFFFFFFF)

	// entry_data_size smaller than minimum (4 bytes).
	tinyEntrySize := make([]byte, 0x30+20)
	binary.LittleEndian.PutUint32(tinyEntrySize[0:4], 0x30)
	copy(tinyEntrySize[0x30:], "10ts")
	binary.LittleEndian.PutUint32(tinyEntrySize[0x30+8:0x30+12], 4)

	// Odd path_byte_len (3 bytes for UTF-16LE).
	oddPathLen := make([]byte, 0x30+12+20)
	binary.LittleEndian.PutUint32(oddPathLen[0:4], 0x30)
	copy(oddPathLen[0x30:], "10ts")
	binary.LittleEndian.PutUint32(oddPathLen[0x30+8:0x30+12], 20)
	binary.LittleEndian.PutUint16(oddPathLen[0x30+12:0x30+14], 3)

	// path_byte_len exceeding entry_data_size.
	pathOverflow := make([]byte, 0x30+12+16)
	binary.LittleEndian.PutUint32(pathOverflow[0:4], 0x30)
	copy(pathOverflow[0x30:], "10ts")
	binary.LittleEndian.PutUint32(pathOverflow[0x30+8:0x30+12], 16)
	binary.LittleEndian.PutUint16(pathOverflow[0x30+12:0x30+14], 100)

	// data_size exceeding remaining entry payload (0xFFFFFFFF).
	dataBlobOverflow := make([]byte, 0x30+12+18)
	binary.LittleEndian.PutUint32(dataBlobOverflow[0:4], 0x30)
	copy(dataBlobOverflow[0x30:], "10ts")
	binary.LittleEndian.PutUint32(dataBlobOverflow[0x30+8:0x30+12], 18)
	binary.LittleEndian.PutUint16(dataBlobOverflow[0x30+12:0x30+14], 4) // 2 UTF-16LE chars
	binary.LittleEndian.PutUint16(dataBlobOverflow[0x30+14:0x30+16], 'A')
	binary.LittleEndian.PutUint16(dataBlobOverflow[0x30+16:0x30+18], 'B')
	binary.LittleEndian.PutUint64(dataBlobOverflow[0x30+18:0x30+26], filetimeOf(t0))
	binary.LittleEndian.PutUint32(dataBlobOverflow[0x30+26:0x30+30], 0xFFFFFFFF)

	cases := []struct {
		name       string
		value      regfgen.Value
		wantEvents int
		wantNote   string
	}{
		{"empty binary", regfgen.BinaryValue("AppCompatCache", nil), 0, "empty"},
		{"truncated header < 48B", regfgen.BinaryValue("AppCompatCache", make([]byte, 20)), 0, "truncated"},
		{"truncated 0x34 header", regfgen.BinaryValue("AppCompatCache", short0x34), 0, "truncated"},
		{"unsupported Win7 header", regfgen.BinaryValue("AppCompatCache", legacyWin7), 0, "unsupported"},
		{"bad entry magic", regfgen.BinaryValue("AppCompatCache", badMagic), 0, "unexpected entry signature"},
		{"entry_data_size uint32 overflow", regfgen.BinaryValue("AppCompatCache", hugeEntrySize), 0, "exceeds remaining"},
		{"entry_data_size below minimum", regfgen.BinaryValue("AppCompatCache", tinyEntrySize), 0, "corrupt entry_data_size"},
		{"odd UTF-16LE path_byte_len", regfgen.BinaryValue("AppCompatCache", oddPathLen), 0, "odd UTF-16LE"},
		{"path_byte_len overflows entry", regfgen.BinaryValue("AppCompatCache", pathOverflow), 0, "overflows entry_data_size"},
		{"data_size overflows payload", regfgen.BinaryValue("AppCompatCache", dataBlobOverflow), 0, "data_size"},
		{"non-binary REG_DWORD value", regfgen.DWordValue("AppCompatCache", 42), 0, "REG_BINARY"},
		{"valid first entry + truncated second", regfgen.BinaryValue("AppCompatCache", validPlusTruncatedSecond), 1, "fail-closed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hive := shimcacheSystemHive(1, keyTime, shimcacheControlSet("ControlSet001", "HOST-A", keyTime, tc.value))
			events, coverage := parseShimcacheResult(t, hive)
			got := shimcacheEventsOnly(events)
			if len(got) != tc.wantEvents {
				t.Errorf("shimcache_entry count = %d, want %d", len(got), tc.wantEvents)
			}
			if coverage == nil || !strings.Contains(strings.Join(coverage.Notes, " "), tc.wantNote) {
				t.Errorf("coverage notes = %+v, want substring %q", coverage, tc.wantNote)
			}
		})
	}
}

func TestShimcache_NonSystemHiveIgnored(t *testing.T) {
	keyTime := time.Date(2026, 7, 5, 10, 0, 0, 0, time.UTC)
	blob := buildShimcache10ts(0x34, []shimEntrySpec{
		{path: `C:\Windows\System32\cmd.exe`, lastMod: keyTime},
	})
	hive := regfgen.Build("NTUSER.DAT", regfgen.NewKey("ROOT",
		shimcacheControlSet("ControlSet001", "", keyTime, regfgen.BinaryValue("AppCompatCache", blob)),
		regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1)),
	))
	path := writeHive(t, "NTUSER.DAT", hive)
	res, err := parser.New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "Users/analyst/NTUSER.DAT"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if got := shimcacheEventsOnly(res.Events); len(got) != 0 {
		t.Errorf("NTUSER.DAT emitted %d shimcache entries, want 0", len(got))
	}
}
