package androiddb

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func filepathForTest(t *testing.T, dir, name string) string {
	t.Helper()
	return filepath.Join(dir, name)
}

func writeBytes(path string, b []byte) error {
	return os.WriteFile(path, b, 0600)
}

// --- protobuf fixture builders -------------------------------------------------

func appendTestUvarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func pbTestVarint(num int, v uint64) []byte {
	b := appendTestUvarint(nil, uint64(num)<<3)
	return appendTestUvarint(b, v)
}

func pbTestBytes(num int, payload []byte) []byte {
	b := appendTestUvarint(nil, uint64(num)<<3|2)
	b = appendTestUvarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func pbTestString(num int, s string) []byte { return pbTestBytes(num, []byte(s)) }

// buildTestStringPool emits StringPool as repeated field-2 strings (the wire
// shape this parser consumes).
func buildTestStringPool(strs ...string) []byte {
	var b []byte
	for _, s := range strs {
		b = append(b, pbTestString(2, s)...)
	}
	return b
}

func buildTestUsageStats(name string, idx, off, total, service, visible uint64) []byte {
	var b []byte
	if name != "" {
		b = append(b, pbTestString(1, name)...)
	}
	if idx != 0 {
		b = append(b, pbTestVarint(2, idx)...)
	}
	if off != 0 {
		b = append(b, pbTestVarint(3, off)...)
	}
	if total != 0 {
		b = append(b, pbTestVarint(4, total)...)
	}
	if service != 0 {
		b = append(b, pbTestVarint(8, service)...)
	}
	if visible != 0 {
		b = append(b, pbTestVarint(10, visible)...)
	}
	return b
}

func buildTestInterval(endOffset uint64, pool []byte, entries ...[]byte) []byte {
	var b []byte
	b = append(b, pbTestVarint(1, endOffset)...)
	b = append(b, pbTestBytes(2, pool)...)
	for _, e := range entries {
		b = append(b, pbTestBytes(20, e)...)
	}
	return b
}

func testIntervalMessage() []byte {
	pool := buildTestStringPool(
		"android",
		"com.android.chrome",
		"com.example.stalkerware",
		"com.example.direct",
		"com.example.empty",
	)
	return buildTestInterval(86_400_000, pool,
		buildTestUsageStats("com.android.chrome", 0, 3_600_000, 1_800_000, 120_000, 60_000),
		buildTestUsageStats("", 3, 7_200_000, 0, 0, 0),
		buildTestUsageStats("com.example.empty", 0, 0, 0, 0, 0),
		buildTestUsageStats("", 99, 1_000, 1_000, 0, 0),
		buildTestUsageStats("com.example.direct", 1, 600_000, 1_000, 0, 0),
		buildTestUsageStats("not a package", 0, 5_000, 5_000, 0, 0),
		buildTestUsageStats("com.example.nolast", 0, 0, 5_000, 0, 0),
	)
}

// --- tests ---------------------------------------------------------------------

func TestAndroidDB_UsageStatsProto_DetectConfirm(t *testing.T) {
	p := New()
	good := []string{
		"data/system/usagestats/0/daily/1720708706580",
		"data/system/usagestats/10/weekly/1720708706580",
		"system/usagestats/0/monthly/1720708706580",
		"system/usagestats/0/yearly/1720708706580",
		"usagestats/0/daily/1720708706580",
		`system\usagestats\0\daily\1720708706580`,
	}
	for _, rel := range good {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	bad := []string{
		"data/system/usagestats/0/hourly/1720708706580",
		"data/system/usagestats/0/daily/1720708706580.xml",
		"data/system/usagestats/0/daily/latest",
		"data/system/usagestats/0/daily/123456789",
		"data/system/usagestats/0/daily/1720708706580.bak",
		"data/system/1720708706580",
	}
	for _, rel := range bad {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	msg := testIntervalMessage()
	padded := append(msg, pbTestBytes(31, bytes.Repeat([]byte("p"), 512))...)
	if len(padded) <= parsers.SniffLength {
		t.Fatalf("fixture too small: %d bytes", len(padded))
	}
	if !p.ConfirmContent(msg) {
		t.Error("ConfirmContent(interval proto) = false, want true")
	}
	if !p.ConfirmContent(padded[:parsers.SniffLength]) {
		t.Error("ConfirmContent(interval proto truncated to SniffLength) = false, want true")
	}

	// A pool large enough that the field crosses the sniff window: the visible
	// string prefix must still confirm.
	var strs []string
	for i := 0; i < 200; i++ {
		strs = append(strs, "com.example.padding"+strings.Repeat("x", 40)+".app")
	}
	big := buildTestInterval(86_400_000, buildTestStringPool(strs...), buildTestUsageStats("com.example.app", 0, 1, 1, 0, 0))
	if len(big) <= parsers.SniffLength {
		t.Fatalf("fixture too small: %d bytes", len(big))
	}
	if !p.ConfirmContent(big[:parsers.SniffLength]) {
		t.Error("ConfirmContent(truncated long pool) = false, want true")
	}

	if p.ConfirmContent(pbTestVarint(1, 86_400_000)) {
		t.Error("ConfirmContent(field 1 only) = true, want false")
	}
	if p.ConfirmContent(buildTestInterval(1, buildTestStringPool("android", "settings", "Alarm manager"))) {
		t.Error("ConfirmContent(pool without package names) = true, want false")
	}
	if p.ConfirmContent([]byte("<html><body>not android</body></html>")) {
		t.Error("ConfirmContent(html) = true, want false")
	}
	if p.ConfirmContent(bytes.Repeat([]byte{0xff}, 64)) {
		t.Error("ConfirmContent(garbage) = true, want false")
	}
}

func TestAndroidDB_UsageStatsProto_Parse(t *testing.T) {
	const begin = int64(1720708706580)
	dir := t.TempDir()
	path := filepathForTest(t, dir, "1720708706580")
	if err := writeBytes(path, testIntervalMessage()); err != nil {
		t.Fatal(err)
	}

	p := New()
	evPath := "data/system/usagestats/0/daily/1720708706580"
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("events = %d, want 4: %+v", len(res.Events), res.Events)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("raw = %d", len(res.Raw))
	}

	byPkg := map[string]model.Event{}
	for _, ev := range res.Events {
		byPkg[ev.Extra["package_name"]] = ev
		if ev.EventType != EventAndroidUsageStats {
			t.Errorf("%s event_type = %q", ev.Extra["package_name"], ev.EventType)
		}
		if ev.ArtifactType != model.ArtifactAndroidSystem {
			t.Errorf("%s artifact = %q", ev.Extra["package_name"], ev.ArtifactType)
		}
		if ev.FilePath != evPath {
			t.Errorf("%s file = %q", ev.Extra["package_name"], ev.FilePath)
		}
		if ev.Extra["evidence_meaning"] == "" || ev.Extra["timestamp_meaning"] == "" {
			t.Errorf("%s missing meaning metadata", ev.Extra["package_name"])
		}
		if ev.Extra["interval_type"] != "daily" {
			t.Errorf("%s interval_type = %q", ev.Extra["package_name"], ev.Extra["interval_type"])
		}
	}

	chrome := byPkg["com.android.chrome"]
	if chrome.Extra["total_time_active_ms"] != "1800000" {
		t.Errorf("chrome total = %q", chrome.Extra["total_time_active_ms"])
	}
	wantBegin := time.UnixMilli(begin).UTC().Format(time.RFC3339)
	wantEnd := time.UnixMilli(begin + 86_400_000).UTC().Format(time.RFC3339)
	wantActive := time.UnixMilli(begin + 3_600_000).UTC().Format(time.RFC3339)
	if chrome.Extra["interval_begin_utc"] != wantBegin || chrome.Extra["interval_end_utc"] != wantEnd {
		t.Errorf("chrome interval = %q..%q, want %q..%q", chrome.Extra["interval_begin_utc"], chrome.Extra["interval_end_utc"], wantBegin, wantEnd)
	}
	if chrome.Extra["last_time_active_utc"] != wantActive {
		t.Errorf("chrome last_time_active_utc = %q, want %q", chrome.Extra["last_time_active_utc"], wantActive)
	}
	if !chrome.Timestamp.Equal(time.UnixMilli(begin + 3_600_000).UTC()) {
		t.Errorf("chrome timestamp = %v", chrome.Timestamp)
	}
	if chrome.Extra["last_time_service_used_utc"] != time.UnixMilli(begin+120_000).UTC().Format(time.RFC3339) {
		t.Errorf("chrome last_time_service_used_utc = %q", chrome.Extra["last_time_service_used_utc"])
	}
	if chrome.Extra["last_time_visible_utc"] != time.UnixMilli(begin+60_000).UTC().Format(time.RFC3339) {
		t.Errorf("chrome last_time_visible_utc = %q", chrome.Extra["last_time_visible_utc"])
	}
	if _, ok := chrome.Extra["package_index"]; ok {
		t.Error("direct package name should not record package_index")
	}

	stalker := byPkg["com.example.stalkerware"]
	if stalker.Extra["package_index"] != "3" {
		t.Errorf("stalker package_index = %q (1-indexed resolution)", stalker.Extra["package_index"])
	}
	if stalker.Extra["total_time_active_ms"] != "0" {
		t.Errorf("stalker total = %q", stalker.Extra["total_time_active_ms"])
	}
	if !stalker.Timestamp.Equal(time.UnixMilli(begin + 7_200_000).UTC()) {
		t.Errorf("stalker timestamp = %v", stalker.Timestamp)
	}

	direct := byPkg["com.example.direct"]
	if direct.Extra["package_index"] != "" {
		t.Errorf("direct package_index = %q, want empty", direct.Extra["package_index"])
	}
	if !direct.Timestamp.Equal(time.UnixMilli(begin + 600_000).UTC()) {
		t.Errorf("direct timestamp = %v", direct.Timestamp)
	}

	nolast := byPkg["com.example.nolast"]
	if !nolast.Timestamp.IsZero() {
		t.Errorf("nolast timestamp = %v, want zero", nolast.Timestamp)
	}
	if !strings.Contains(nolast.Extra["timestamp_basis"], "undated") {
		t.Errorf("nolast timestamp_basis = %q", nolast.Extra["timestamp_basis"])
	}
	if nolast.Extra["total_time_active_ms"] != "5000" {
		t.Errorf("nolast total = %q", nolast.Extra["total_time_active_ms"])
	}

	// Every interval type must surface its own name.
	for _, it := range []string{"weekly", "monthly", "yearly"} {
		rel := "data/system/usagestats/0/" + it + "/1720708706580"
		res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: rel})
		if err != nil {
			t.Fatalf("%s: %v", it, err)
		}
		if len(res.Events) != 4 {
			t.Fatalf("%s: events = %d", it, len(res.Events))
		}
		for _, ev := range res.Events {
			if ev.Extra["interval_type"] != it {
				t.Errorf("%s: interval_type = %q", it, ev.Extra["interval_type"])
			}
		}
	}
}

func TestAndroidDB_UsageStatsProto_UTF16Pool(t *testing.T) {
	// Some AOSP builds store pool strings as UTF-16; package-name entries must
	// still resolve.
	pool := buildTestStringPool("ignored")
	var utf16be []byte
	for _, r := range "com.example.utf16" {
		utf16be = append(utf16be, byte(r>>8), byte(r))
	}
	pool = append(pool, pbTestBytes(2, utf16be)...)

	msg := buildTestInterval(3_600_000, pool, buildTestUsageStats("", 2, 1_000, 2_000, 0, 0))
	dir := t.TempDir()
	path := filepathForTest(t, dir, "1720708706580")
	if err := writeBytes(path, msg); err != nil {
		t.Fatal(err)
	}
	p := New()
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/usagestats/0/daily/1720708706580"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d", len(res.Events))
	}
	if got := res.Events[0].Extra["package_name"]; got != "com.example.utf16" {
		t.Errorf("package_name = %q", got)
	}
}

func TestAndroidDB_UsageStatsProto_Truncated(t *testing.T) {
	msg := testIntervalMessage()
	dir := t.TempDir()
	path := filepathForTest(t, dir, "1720708706580")
	if err := writeBytes(path, msg[:len(msg)-3]); err != nil {
		t.Fatal(err)
	}
	p := New()
	if _, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/usagestats/0/daily/1720708706580"}); err == nil {
		t.Fatal("truncated IntervalStatsProto: want error, got nil")
	}
}

func TestAndroidDB_UsageStatsProto_NegativeSignedOffsets(t *testing.T) {
	// Android UsageStatsProto encodes last_time_active_ms = lastTimeUsed - beginTime
	// as a signed int64 varint, so packages used before beginTime (or never used:
	// 0 - beginTime) carry 10-byte two's-complement varints (> math.MaxInt64).
	pool := buildTestStringPool("com.example.old", "com.example.active")
	negOff := int64(-1720708706580)
	oldPkg := append(pbTestVarint(2, 1), pbTestVarint(3, uint64(negOff))...)
	oldPkg = append(oldPkg, pbTestVarint(4, 1500)...)
	activePkg := buildTestUsageStats("", 2, 23654403, 11489, 23689393, 23654648)

	msg := buildTestInterval(25720067, pool, oldPkg, activePkg)
	dir := t.TempDir()
	p := filepathForTest(t, dir, "1720708706580")
	if err := writeBytes(p, msg); err != nil {
		t.Fatal(err)
	}
	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "system/usagestats/0/daily/1720708706580"})
	if err != nil {
		t.Fatalf("ParseWithContext failed on negative signed offset: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events = %d, want 2", len(res.Events))
	}
	var sawOld, sawActive bool
	for _, ev := range res.Events {
		switch ev.Extra["package_name"] {
		case "com.example.old":
			sawOld = true
			if !ev.Timestamp.IsZero() {
				t.Errorf("negative offset package should be undated, got %v", ev.Timestamp)
			}
		case "com.example.active":
			sawActive = true
			if ev.Extra["last_time_active_utc"] != "2024-07-11T21:12:40Z" {
				t.Errorf("active last_time_active_utc = %q, want 2024-07-11T21:12:40Z", ev.Extra["last_time_active_utc"])
			}
		}
	}
	if !sawOld || !sawActive {
		t.Fatalf("missing expected packages: old=%v active=%v", sawOld, sawActive)
	}
}

func buildTestUsageEvent(pkgIdx uint64, timeOff uint64, evType uint64) []byte {
	var b []byte
	if pkgIdx != 0 {
		b = append(b, pbTestVarint(2, pkgIdx)...)
	}
	if timeOff != 0 {
		b = append(b, pbTestVarint(5, timeOff)...)
	}
	if evType != 0 {
		b = append(b, pbTestVarint(7, evType)...)
	}
	return b
}

func TestAndroidDB_UsageStatsProto_EventLogRollup(t *testing.T) {
	const begin = int64(1720708706580)
	pool := buildTestStringPool("com.example.existing", "com.example.eventonly")

	msg := buildTestInterval(86_400_000, pool,
		buildTestUsageStats("", 1, 10_000, 5_000, 0, 0),
	)
	// Field 22 (event_log): two events for existing pkg (idx=1) and one for event-only pkg (idx=2).
	msg = append(msg, pbTestBytes(22, buildTestUsageEvent(1, 20_000, 1))...) // ACTIVITY_RESUMED
	msg = append(msg, pbTestBytes(22, buildTestUsageEvent(1, 35_000, 2))...) // ACTIVITY_PAUSED
	msg = append(msg, pbTestBytes(22, buildTestUsageEvent(2, 50_000, 1))...) // ACTIVITY_RESUMED (no UsageStats entry)

	dir := t.TempDir()
	p := filepathForTest(t, dir, "1720708706580")
	if err := writeBytes(p, msg); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "system/usagestats/0/daily/1720708706580"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events = %d, want 2: %+v", len(res.Events), res.Events)
	}
	byPkg := map[string]model.Event{}
	for _, ev := range res.Events {
		byPkg[ev.Extra["package_name"]] = ev
	}

	ex := byPkg["com.example.existing"]
	if ex.Extra["event_log_count"] != "2" {
		t.Errorf("existing event_log_count = %q, want 2", ex.Extra["event_log_count"])
	}
	wantLast := time.UnixMilli(begin + 35_000).UTC().Format(time.RFC3339)
	if ex.Extra["last_event_time_utc"] != wantLast {
		t.Errorf("existing last_event_time_utc = %q, want %q", ex.Extra["last_event_time_utc"], wantLast)
	}
	if ex.Extra["last_event_type"] != "ACTIVITY_PAUSED" || ex.Extra["last_event_type_code"] != "2" {
		t.Errorf("existing last_event_type = %q (%q)", ex.Extra["last_event_type"], ex.Extra["last_event_type_code"])
	}

	evOnly, ok := byPkg["com.example.eventonly"]
	if !ok {
		t.Fatalf("event-only package missing from results")
	}
	wantEvOnly := time.UnixMilli(begin + 50_000).UTC().Format(time.RFC3339)
	if evOnly.Extra["last_event_time_utc"] != wantEvOnly || evOnly.Extra["last_event_type"] != "ACTIVITY_RESUMED" {
		t.Errorf("event-only rollup unexpected: %+v", evOnly.Extra)
	}
	if !evOnly.Timestamp.Equal(time.UnixMilli(begin + 50_000).UTC()) {
		t.Errorf("event-only timestamp = %v, want %v", evOnly.Timestamp, time.UnixMilli(begin+50_000).UTC())
	}
}
