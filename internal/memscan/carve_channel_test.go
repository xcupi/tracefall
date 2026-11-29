package memscan

import (
	"bytes"
	"strings"
	"testing"
)

// testChannelNamePlausible is the test's own statement of what a channel name
// is: printable ASCII, no control bytes, nothing longer than the EVTX limit.
// It is written here rather than calling the production helper so a loosened
// production check cannot pass this test.
//
// The bytes that made the real evidence wrong (B4) are all covered by this:
// UTF-16/other non-ASCII garbage, embedded NULs, control bytes such as 0x11,
// and fragments that begin with punctuation such as ".0.0.251".
func testChannelNamePlausible(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	letters := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9', c == ' ', c == '/', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	if s[0] == ' ' || s[0] == '.' || s[0] == '-' || s[0] == '/' {
		return false
	}
	return letters > 0
}

// TestCarvedRecordWithUnusableChannelIsNotEmitted pins the B4 repair on the
// real reproduction: the repository's Security chunk is planted in a synthetic
// image, its channel string is overwritten with bytes that are not a channel
// name, and the scan must not emit records whose System block is that
// corrupted. The record parser reads BinXML with chunk-level bounds, so a
// damaged template yields a plausible-looking record with a garbage channel
// and provider -- exactly what the real image produced (21 of 120 rows).
//
// The damaged records are counted as unparsed and the loss is reported; the
// intact record in the same chunk is still carved, so the repair does not
// throw away a whole chunk.
func TestCarvedRecordWithUnusableChannelIsNotEmitted(t *testing.T) {
	chunk, want := sampleChunk(t)
	pattern := utf16le("Security")
	damaged := append([]byte(nil), chunk...)
	corrupted := 0
	for i := 0; i+len(pattern) <= len(damaged); i++ {
		if !bytes.Equal(damaged[i:i+len(pattern)], pattern) {
			continue
		}
		// Not a channel name: control bytes and no letters.
		copy(damaged[i:], []byte{0x11, 0x00, 0x02, 0x00, 0x07, 0x00, 0x01, 0x00,
			0x11, 0x00, 0x02, 0x00, 0x07, 0x00, 0x01, 0x00})
		corrupted++
	}
	if corrupted == 0 {
		t.Fatal("the fixture holds no UTF-16 security channel string; the test would prove nothing")
	}

	const size = 2 << 20
	img := imageBuffer(size, 0)
	putAt(t, img, 1<<20, damaged)

	rep, evs := scanFixture(t, img, []Span{{Off: 0, Len: size}}, Options{Snapshot: snapshotTime})
	cov := findByExtra(t, evs, "event_role", "coverage_summary")
	if cov.Extra["evtx_chunks_crc_ok"] != "1" {
		t.Fatalf("evtx_chunks_crc_ok = %q, want 1: the chunk header and CRC are untouched", cov.Extra["evtx_chunks_crc_ok"])
	}

	got := eventsOfType(evs, EventEVTXRecord)
	if len(got) == len(want) {
		t.Fatalf("all %d records were emitted although the chunk's %d channel string(s) were overwritten with control bytes", len(got), corrupted)
	}
	for _, e := range got {
		ch := e.Extra["evtx_channel"]
		if !testChannelNamePlausible(ch) {
			t.Errorf("record %s emitted with evtx_channel %q, which is not a channel name",
				e.Extra["evtx_record_id"], ch)
		}
		if p := e.Provider; p != "" && !testChannelNamePlausible(p) {
			t.Errorf("record %s emitted with provider %q, which is not a provider name", e.Extra["evtx_record_id"], p)
		}
	}
	if len(got) == 0 {
		t.Fatal("no record survived: the repair must drop the unusable records, not the whole chunk")
	}

	var noted bool
	for _, n := range rep.Notes {
		if strings.Contains(strings.ToLower(n), "channel") && strings.Contains(n, "not emitted") {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("the records dropped for an unusable channel are not reported; notes: %v", rep.Notes)
	}
	if got := cov.Extra["evtx_records_unusable"]; got == "" || got == "0" {
		t.Errorf("coverage evtx_records_unusable = %q, want the number of records dropped for an unusable System block", got)
	}
}

// TestChannelNamePlausibility uses the strings the real image produced, so the
// decision is pinned to the evidence instead of to invented examples.
func TestChannelNamePlausibility(t *testing.T) {
	bad := []string{
		"\u1000\u0100\u6700\u2101\x00\u0a00\u2432\u0114", // the real "ကĀ最℁" channel
		"2\x005355\x00\x11",
		".0.0.251",
		"10\x00,\x00\x00\x00\u0101",
		"%14610\x00,",
		"\x01\x18\x01\n\x01\x04\x08\x04",
		"", // no channel at all is not a channel name
		strings.Repeat("A", 256),
	}
	for _, s := range bad {
		if testChannelNamePlausible(s) {
			t.Errorf("test predicate accepts %q; it must not", s)
		}
	}
	good := []string{
		"Security",
		"System",
		"Application",
		"Windows PowerShell",
		"Microsoft-Windows-Sysmon/Operational",
		"Microsoft-Windows-Windows Defender/Operational",
		"Key Management Service",
	}
	for _, s := range good {
		if !testChannelNamePlausible(s) {
			t.Errorf("test predicate rejects the real channel %q", s)
		}
	}
}
