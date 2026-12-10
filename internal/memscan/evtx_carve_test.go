package memscan

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/evtx"
	"tracefall/internal/evtx/evtxgen"
	"tracefall/internal/model"
)

// nativeSamplePath is the repository's own EVTX fixture. No real event log is
// committed to Tracefall, so this synthetic-but-valid log is what the carving
// test can rely on being present on every checkout.
const nativeSamplePath = "../../testdata/native_samples/Security.evtx"

// sampleChunk returns the single 64 KiB chunk of the repository fixture and
// the records the evtx package reads from the whole file, so the carving test
// can compare against a parse of the same bytes rather than hard-coded values.
func sampleChunk(t *testing.T) ([]byte, []evtx.Record) {
	t.Helper()
	raw, err := os.ReadFile(nativeSamplePath)
	if err != nil {
		t.Fatalf("reading the repository EVTX fixture: %v", err)
	}
	if len(raw) < 4096+65536 {
		t.Fatalf("fixture is %d bytes, want at least one 64 KiB chunk", len(raw))
	}
	f, err := evtx.Open(nativeSamplePath, evtx.DefaultLimits())
	if err != nil {
		t.Fatalf("opening the fixture: %v", err)
	}
	defer f.Close()
	var recs []evtx.Record
	if _, err := f.Walk(func(r evtx.Record) error {
		recs = append(recs, r)
		return nil
	}); err != nil {
		t.Fatalf("walking the fixture: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("the fixture yielded no records; the carving test would prove nothing")
	}
	return raw[4096 : 4096+65536], recs
}

// TestCarveEVTXChunkFromMemory is the end-to-end carving test: a real EVTX
// chunk's bytes are planted in a synthetic image, found by signature, CRC
// checked, parsed with internal/evtx, and every record is emitted with its own
// timestamp and identity.
func TestCarveEVTXChunkFromMemory(t *testing.T) {
	chunk, want := sampleChunk(t)

	const size = 3 << 20
	const chunkOff = int64(1<<20 + 123)
	img := imageBuffer(size, 0)
	putAt(t, img, int(chunkOff), chunk)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})
	got := eventsOfType(evs, EventEVTXRecord)
	if len(got) != len(want) {
		t.Fatalf("carved %d records, want %d", len(got), len(want))
	}
	if rep.Counts[EventEVTXRecord] != len(want) {
		t.Fatalf("counts[%s] = %d, want %d", EventEVTXRecord, rep.Counts[EventEVTXRecord], len(want))
	}

	byID := map[string]model.Event{}
	for _, e := range got {
		byID[e.Extra["evtx_record_id"]] = e
	}
	for _, w := range want {
		id := strconvUint(w.System.EventRecordID)
		e, ok := byID[id]
		if !ok {
			t.Fatalf("record %s was not carved", id)
		}
		if !e.Timestamp.Equal(w.System.TimeCreated.UTC()) {
			t.Errorf("record %s timestamp = %v, want the record's own %v (not the snapshot %v)",
				id, e.Timestamp, w.System.TimeCreated.UTC(), snapshotTime)
		}
		if e.Extra["timestamp_basis"] != "evtx_record" {
			t.Errorf("record %s timestamp_basis = %q, want evtx_record", id, e.Extra["timestamp_basis"])
		}
		if e.EventID != w.System.EventID {
			t.Errorf("record %s EventID = %d, want %d", id, e.EventID, w.System.EventID)
		}
		if e.Provider != w.System.Provider {
			t.Errorf("record %s Provider = %q, want %q", id, e.Provider, w.System.Provider)
		}
		if e.Extra["evtx_channel"] != w.System.Channel {
			t.Errorf("record %s channel = %q, want %q", id, e.Extra["evtx_channel"], w.System.Channel)
		}
		if e.Extra["carved_from_memory"] != "true" {
			t.Errorf("record %s carved_from_memory = %q, want true", id, e.Extra["carved_from_memory"])
		}
		if e.Extra["physical_offset"] != itoa(chunkOff) {
			t.Errorf("record %s physical_offset = %s, want the chunk offset %d", id, e.Extra["physical_offset"], chunkOff)
		}
		recOff := atoi(t, e.Extra["record_offset"])
		if recOff < chunkOff || recOff >= chunkOff+65536 {
			t.Errorf("record %s record_offset = %d, outside the carved chunk", id, recOff)
		}
		if e.ArtifactType != model.ArtifactMemoryAnalysis || e.Parser != Name {
			t.Errorf("record %s provenance = %q/%q", id, e.ArtifactType, e.Parser)
		}
	}
	cov := findByExtra(t, evs, "event_role", "coverage_summary")
	if cov.Extra["evtx_chunks_crc_ok"] != "1" {
		t.Errorf("evtx_chunks_crc_ok = %q, want 1", cov.Extra["evtx_chunks_crc_ok"])
	}
	if cov.Extra["evtx_chunks_crc_failed"] != "0" {
		t.Errorf("evtx_chunks_crc_failed = %q, want 0", cov.Extra["evtx_chunks_crc_failed"])
	}
}

// TestCarveEVTXChunkStraddlingChunkBoundary: the chunk starts 1000 bytes before
// a scan-window boundary, so only the read-ahead overlap can make it whole.
func TestCarveEVTXChunkStraddlingChunkBoundary(t *testing.T) {
	chunk, want := sampleChunk(t)

	const window = 1 << 20
	const chunkOff = int64(window - 1000)
	size := int64(2 * window)
	img := imageBuffer(int(size), 0)
	putAt(t, img, int(chunkOff), chunk)

	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{ChunkSize: window, Overlap: 65536})
	if got := len(eventsOfType(evs, EventEVTXRecord)); got != len(want) {
		t.Fatalf("carved %d records across the window boundary, want %d", got, len(want))
	}
	e := findByExtra(t, evs, "evtx_record_id", strconvUint(want[0].System.EventRecordID))
	if e.Extra["physical_offset"] != itoa(chunkOff) {
		t.Errorf("physical_offset = %s, want %d", e.Extra["physical_offset"], chunkOff)
	}
}

// TestEVTXChunkWithBadCRCCountedNotEmitted: a chunk whose CRC does not match
// is known-damaged, so it is counted and never emitted as records.
func TestEVTXChunkWithBadCRCCountedNotEmitted(t *testing.T) {
	chunk, _ := sampleChunk(t)
	damaged := append([]byte(nil), chunk...)
	damaged[124] ^= 0xff // the stored chunk CRC itself

	const size = 2 << 20
	img := imageBuffer(size, 0)
	putAt(t, img, 1<<20, damaged)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	if got := len(eventsOfType(evs, EventEVTXRecord)); got != 0 {
		t.Fatalf("emitted %d records from a chunk that fails its CRC", got)
	}
	cov := findByExtra(t, evs, "event_role", "coverage_summary")
	if cov.Extra["evtx_chunks_crc_failed"] != "1" {
		t.Errorf("evtx_chunks_crc_failed = %q, want 1", cov.Extra["evtx_chunks_crc_failed"])
	}
	var noted bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "CRC") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("no note reports the failed chunk CRC; notes: %v", rep.Notes)
	}
}

// TestEVTXRecordDamageInsideCRCAValidChunkIsReported pins a limit that is easy
// to overclaim: the 64 KiB chunk CRC protects the chunk HEADER, not the record
// payloads. Damage inside a record therefore leaves the CRC valid, and only the
// record parser can notice -- so the scan must report the loss instead of
// presenting the readable records as the whole chunk.
func TestEVTXRecordDamageInsideCRCAValidChunkIsReported(t *testing.T) {
	chunk, want := sampleChunk(t)
	damaged := append([]byte(nil), chunk...)
	// The first record starts at 512; its BinXML payload begins at 536.
	for i := 552; i < 576; i++ {
		damaged[i] ^= 0xa5
	}

	const size = 2 << 20
	img := imageBuffer(size, 0)
	putAt(t, img, 1<<20, damaged)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	cov := findByExtra(t, evs, "event_role", "coverage_summary")
	if cov.Extra["evtx_chunks_crc_ok"] != "1" {
		t.Fatalf("evtx_chunks_crc_ok = %q, want 1: the chunk header is intact, so the CRC still matches", cov.Extra["evtx_chunks_crc_ok"])
	}
	if got := len(eventsOfType(evs, EventEVTXRecord)); got >= len(want) {
		t.Fatalf("carved %d of %d records from a chunk with a damaged record; the damage was not detected at all", got, len(want))
	}
	var noted bool
	for _, n := range rep.Notes {
		if strings.Contains(n, "could not be parsed") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("the parser lost records inside a CRC-valid chunk without saying so; notes: %v", rep.Notes)
	}
}

// TestCarveEVTXChunkTruncatedAtExtentEnd: a signature with only part of its
// 64 KiB behind it must not be parsed as a chunk.
func TestCarveEVTXChunkTruncatedAtExtentEnd(t *testing.T) {
	chunk, _ := sampleChunk(t)
	const size = 1 << 20
	img := imageBuffer(size, 0)
	// Room for only the first 32 KiB of the chunk before the image ends.
	putAt(t, img, size-32768, chunk[:32768])

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, baseOptions())
	if got := len(eventsOfType(evs, EventEVTXRecord)); got != 0 {
		t.Fatalf("emitted %d records from a truncated chunk", got)
	}
	_ = rep
}

// TestCarveRealEVTXFromDisk is an optional check against a REAL Windows event
// log (the repository only ships synthetic ones). It is skipped unless
// TRACEFALL_REAL_EVTX_FIXTURE points at a file, and it reads that file
// read-only, never executing anything.
func TestCarveRealEVTXFromDisk(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_EVTX_FIXTURE")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_EVTX_FIXTURE to a real .evtx file to carve real chunks")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	if len(raw) < 4096+2*65536 {
		t.Fatalf("%s is too small to hold two chunks (%d bytes)", path, len(raw))
	}
	f, err := evtx.Open(path, evtx.DefaultLimits())
	if err != nil {
		t.Fatalf("evtx.Open(%s): %v", path, err)
	}
	var want []evtx.Record
	if _, err := f.Walk(func(r evtx.Record) error {
		want = append(want, r)
		return nil
	}); err != nil {
		t.Fatalf("walking %s: %v", path, err)
	}
	f.Close()

	// Plant the first two chunks of the real log in a synthetic image at an
	// unaligned offset.
	plant := int64(1 << 20)
	size := plant + 2*65536 + 4096
	img := imageBuffer(int(size), 0)
	copy(img[plant:], raw[4096:4096+2*65536])

	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})
	got := eventsOfType(evs, EventEVTXRecord)
	firstChunk := map[string]bool{}
	for _, r := range want {
		if r.ChunkNumber <= 1 {
			firstChunk[strconvUint(r.System.EventRecordID)] = true
		}
	}
	var matched int
	for _, e := range got {
		if firstChunk[e.Extra["evtx_record_id"]] {
			matched++
		}
	}
	t.Logf("%s: %d records parsed from the file, %d carved from the synthetic image, %d matched", filepath.Base(path), len(want), len(got), matched)
	if matched == 0 {
		t.Fatal("no record from the real event log was carved back out of memory")
	}
	if matched != len(firstChunk) {
		t.Fatalf("carved %d of the %d records in the first two chunks", matched, len(firstChunk))
	}
}

func strconvUint(v uint64) string { return strconv.FormatUint(v, 10) }

// TestCarveEVTXHighValueEventDataStrings verifies that high-value carved EVTX
// records (Security 4720, System 7045, PowerShell 4104, Sysmon 1) surface
// bounded, non-boilerplate EventData strings in extra["carved_event_strings"],
// while noisy/low-value records (e.g., Security 5156) do not.
func TestCarveEVTXHighValueEventDataStrings(t *testing.T) {
	baseTS := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	evtxFile := evtxgen.Build([]evtxgen.Event{
		{
			RecordID:  101,
			Timestamp: baseTS,
			Provider:  "Microsoft-Windows-Security-Auditing",
			Channel:   "Security",
			Computer:  "WKSTN-042.example.test",
			EventID:   4720,
			Level:     0,
			Keywords:  "0x8020000000000000",
			Data: map[string]string{
				"TargetUserName":   "svc_audit_01",
				"TargetDomainName": "CORP",
				"SubjectUserName":  "ops_admin",
				"DisplayName":      "%%1793",
				"PrivilegeList":    "-",
			},
		},
		{
			RecordID:  102,
			Timestamp: baseTS.Add(10 * time.Second),
			Provider:  "Service Control Manager",
			Channel:   "System",
			Computer:  "WKSTN-042.example.test",
			EventID:   7045,
			Level:     4,
			Data: map[string]string{
				"ServiceName": "TelemetrySyncSvc",
				"ImagePath":   `C:\ProgramData\TelemetrySync\syncsvc.exe`,
				"ServiceType": "user mode service",
				"StartType":   "auto start",
			},
		},
		{
			RecordID:  103,
			Timestamp: baseTS.Add(20 * time.Second),
			Provider:  "Microsoft-Windows-PowerShell",
			Channel:   "Microsoft-Windows-PowerShell/Operational",
			Computer:  "WKSTN-042.example.test",
			EventID:   4104,
			Level:     3,
			Data: map[string]string{
				"ScriptBlockText": "Get-Service | Where-Object { $_.Status -eq 'Running' }",
				"Path":            `C:\Scripts\healthcheck.ps1`,
			},
		},
		{
			RecordID:  104,
			Timestamp: baseTS.Add(30 * time.Second),
			Provider:  "Microsoft-Windows-Sysmon",
			Channel:   "Microsoft-Windows-Sysmon/Operational",
			Computer:  "WKSTN-042.example.test",
			EventID:   1,
			Level:     4,
			Data: map[string]string{
				"Image":       `C:\Windows\System32\whoami.exe`,
				"CommandLine": "whoami.exe /all",
			},
		},
		{
			RecordID:  105,
			Timestamp: baseTS.Add(40 * time.Second),
			Provider:  "Microsoft-Windows-Security-Auditing",
			Channel:   "Security",
			Computer:  "WKSTN-042.example.test",
			EventID:   5156,
			Level:     0,
			Data: map[string]string{
				"Application": `\device\harddiskvolume2\windows\system32\svchost.exe`,
			},
		},
	})
	if len(evtxFile) < 4096+65536 {
		t.Fatalf("synthetic EVTX build too small: %d bytes", len(evtxFile))
	}
	chunk := evtxFile[4096 : 4096+65536]

	const size = 2 << 20
	img := imageBuffer(size, 0)
	putAt(t, img, 1<<20, chunk)

	_, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})
	got := eventsOfType(evs, EventEVTXRecord)
	if len(got) != 5 {
		t.Fatalf("carved %d records, want 5", len(got))
	}

	byRecID := map[string]model.Event{}
	for _, e := range got {
		byRecID[e.Extra["evtx_record_id"]] = e
	}

	schemaNoise := []string{
		"Event", "xmlns", "System", "Provider", "EventID", "EventData",
		"TimeCreated", "Execution", "Computer", "Channel", "Security",
	}
	assertNoSchemaNoise := func(t *testing.T, label, s string) {
		t.Helper()
		if len(s) > maxCarvedEventStringsLen {
			t.Errorf("%s: carved_event_strings len=%d exceeds %d", label, len(s), maxCarvedEventStringsLen)
		}
		parts := strings.Split(s, " | ")
		for _, p := range parts {
			for _, bad := range schemaNoise {
				if strings.EqualFold(strings.TrimSpace(p), bad) {
					t.Errorf("%s: carved_event_strings leaked schema token %q in %q", label, p, s)
				}
			}
		}
	}

	// 4720: created user + creator, no placeholders or schema noise
	e4720 := byRecID["101"]
	s4720 := e4720.Extra["carved_event_strings"]
	if !strings.Contains(s4720, "svc_audit_01") || !strings.Contains(s4720, "ops_admin") {
		t.Errorf("4720 carved_event_strings = %q, want svc_audit_01 and ops_admin", s4720)
	}
	if strings.Contains(s4720, "%%1793") {
		t.Errorf("4720 carved_event_strings = %q, should omit placeholder %%1793", s4720)
	}
	assertNoSchemaNoise(t, "4720", s4720)

	// 7045: installed service name + image path
	e7045 := byRecID["102"]
	s7045 := e7045.Extra["carved_event_strings"]
	if !strings.Contains(s7045, "TelemetrySyncSvc") || !strings.Contains(s7045, `C:\ProgramData\TelemetrySync\syncsvc.exe`) {
		t.Errorf("7045 carved_event_strings = %q, want service name and image path", s7045)
	}
	assertNoSchemaNoise(t, "7045", s7045)

	// 4104: PowerShell script block text + path
	e4104 := byRecID["103"]
	s4104 := e4104.Extra["carved_event_strings"]
	if !strings.Contains(s4104, "Get-Service") || !strings.Contains(s4104, `C:\Scripts\healthcheck.ps1`) {
		t.Errorf("4104 carved_event_strings = %q, want script block text and path", s4104)
	}
	assertNoSchemaNoise(t, "4104", s4104)

	// Sysmon 1: process image + command line
	eSys1 := byRecID["104"]
	sSys1 := eSys1.Extra["carved_event_strings"]
	if !strings.Contains(sSys1, "whoami.exe /all") {
		t.Errorf("Sysmon 1 carved_event_strings = %q, want command line", sSys1)
	}
	assertNoSchemaNoise(t, "Sysmon1", sSys1)

	// Low-value 5156: must not populate carved_event_strings
	e5156 := byRecID["105"]
	if s5156 := e5156.Extra["carved_event_strings"]; s5156 != "" {
		t.Errorf("5156 carved_event_strings = %q, want empty for non-high-value event", s5156)
	}
}

// TestExtractUTF16LECarvedStrings_RawBinXMLFallbackAndCap verifies the raw
// UTF-16LE fallback path: odd-aligned strings, schema boilerplate stripping,
// deduplication, 16 KiB input scan bound, and 512-char output bound.
func TestExtractUTF16LECarvedStrings_RawBinXMLFallbackAndCap(t *testing.T) {
	var raw []byte
	addW := func(s string) {
		raw = append(raw, 0x00, 0x00)
		raw = append(raw, utf16le(s)...)
		raw = append(raw, 0x00, 0x00)
	}
	// Schema boilerplate that must be filtered out
	for _, noise := range []string{
		"Event", "xmlns", "http://schemas.microsoft.com/win/2004/08/events/event",
		"System", "Provider", "EventID", "EventData", "TimeCreated",
		"Execution", "Computer", "Channel", "Security",
	} {
		addW(noise)
	}
	// Odd-aligned payload string + duplicate + second payload string
	raw = append(raw, 0x04) // shift alignment to odd byte offset
	raw = append(raw, utf16le("svc_backup_acct")...)
	raw = append(raw, 0x00, 0x00)
	addW("svc_backup_acct") // duplicate
	addW(`C:\Tools\diag_helper.exe`)

	// Record with empty r.Data triggers raw UTF-16LE BinXML fallback.
	rec := evtx.Record{
		System: evtx.System{
			EventID:  4720,
			Channel:  "Security",
			Provider: "Microsoft-Windows-Security-Auditing",
			Computer: "WKSTN-042",
		},
	}
	got := extractCarvedEVTXEventStrings(rec, raw)
	want := `svc_backup_acct | C:\Tools\diag_helper.exe`
	if got != want {
		t.Fatalf("raw UTF-16LE fallback = %q, want %q", got, want)
	}

	// Verify 512-char cap and 16 KiB scan cap.
	var huge []byte
	for i := 0; i < 40; i++ {
		huge = append(huge, 0x00, 0x00)
		huge = append(huge, utf16le("payload_token_"+strconv.Itoa(i)+"_"+strings.Repeat("x", 24))...)
		huge = append(huge, 0x00, 0x00)
	}
	// Put a marker beyond 16 KiB to ensure the scan stops at 16 KiB.
	if len(huge) < maxCarvedEVTXRecordScan+128 {
		huge = append(huge, make([]byte, maxCarvedEVTXRecordScan+128-len(huge))...)
	}
	huge = append(huge, utf16le("BEYOND_16KB_MARKER")...)
	capped := extractCarvedEVTXEventStrings(rec, huge)
	if len(capped) == 0 || len(capped) > maxCarvedEventStringsLen {
		t.Fatalf("capped carved_event_strings length = %d, want 1..%d", len(capped), maxCarvedEventStringsLen)
	}
	if strings.Contains(capped, "BEYOND_16KB_MARKER") {
		t.Fatalf("raw scan read past 16 KiB record bound")
	}
}
