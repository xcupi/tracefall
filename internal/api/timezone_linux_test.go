package api

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/model"
)

type synthLinuxTTInfo struct {
	utoff  int32
	isDST  bool
	abbrev string
}

func buildSynthTZifBlock(version byte, timeSize int, transTimes []int64, transTypes []byte, infos []synthLinuxTTInfo) []byte {
	var abbrevs bytes.Buffer
	abbrevIdx := make([]byte, len(infos))
	for i, info := range infos {
		abbrevIdx[i] = byte(abbrevs.Len())
		abbrevs.WriteString(info.abbrev)
		abbrevs.WriteByte(0)
	}

	var buf bytes.Buffer
	buf.WriteString("TZif")
	buf.WriteByte(version)
	buf.Write(make([]byte, 15))
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // isutcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // isstdcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // leapcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(transTimes))) // timecnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(infos)))      // typecnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(abbrevs.Len()))   // charcnt

	for _, ts := range transTimes {
		if timeSize == 4 {
			_ = binary.Write(&buf, binary.BigEndian, int32(ts))
		} else {
			_ = binary.Write(&buf, binary.BigEndian, ts)
		}
	}
	buf.Write(transTypes)
	for i, info := range infos {
		_ = binary.Write(&buf, binary.BigEndian, info.utoff)
		if info.isDST {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
		buf.WriteByte(abbrevIdx[i])
	}
	buf.Write(abbrevs.Bytes())
	return buf.Bytes()
}

func buildSynthTZifV2(transTimes []int64, transTypes []byte, infos []synthLinuxTTInfo, posixFooter string) []byte {
	var out bytes.Buffer
	out.Write(buildSynthTZifBlock('2', 4, transTimes, transTypes, infos))
	out.Write(buildSynthTZifBlock('2', 8, transTimes, transTypes, infos))
	out.WriteByte('\n')
	out.WriteString(posixFooter)
	out.WriteByte('\n')
	return out.Bytes()
}

func writeSynthFile(t *testing.T, fullPath string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(fullPath), err)
	}
	if err := os.WriteFile(fullPath, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", fullPath, err)
	}
}

func TestResolveCollectionTimeZone_LinuxLocaltimeTZif(t *testing.T) {
	tests := []struct {
		name     string
		utoff    int32
		abbrev   string
		footer   string
		wantBias int
		wantKey  string
	}{
		{
			name:     "UTC+07:00 WIB",
			utoff:    25200,
			abbrev:   "WIB",
			footer:   "WIB-7",
			wantBias: -420,
			wantKey:  "WIB-7",
		},
		{
			name:     "UTC-05:00 EST",
			utoff:    -18000,
			abbrev:   "EST",
			footer:   "EST5EDT,M3.2.0,M11.1.0",
			wantBias: 300,
			wantKey:  "EST5EDT,M3.2.0,M11.1.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestService(t)
			c, err := svc.CreateCase("linux tzif "+tc.name, "")
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			tzBytes := buildSynthTZifV2(
				[]int64{1000},
				[]byte{0},
				[]synthLinuxTTInfo{{utoff: tc.utoff, isDST: false, abbrev: tc.abbrev}},
				tc.footer,
			)
			writeSynthFile(t, filepath.Join(dir, "etc", "localtime"), tzBytes)

			if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
				t.Fatalf("discover: %v", err)
			}
			cols, err := svc.ListCollections(c.ID)
			if err != nil || len(cols) != 1 {
				t.Fatalf("collections = %d, err = %v", len(cols), err)
			}

			tz, err := svc.resolveCollectionTimeZone(c.ID, cols[0].ID, cols[0])
			if err != nil {
				t.Fatalf("resolveCollectionTimeZone: %v", err)
			}
			if !tz.Recorded {
				t.Fatalf("tz.Recorded = false (reason=%q), want true", tz.Reason)
			}
			if tz.ActiveBiasMinutes != tc.wantBias {
				t.Errorf("ActiveBiasMinutes = %d, want %d", tz.ActiveBiasMinutes, tc.wantBias)
			}
			if tz.Source != "linux_localtime_tzif" {
				t.Errorf("Source = %q, want %q", tz.Source, "linux_localtime_tzif")
			}
			if tz.ValueUsed != "TZif" {
				t.Errorf("ValueUsed = %q, want %q", tz.ValueUsed, "TZif")
			}
			if tz.KeyName != tc.wantKey {
				t.Errorf("KeyName = %q, want %q", tz.KeyName, tc.wantKey)
			}

			stored, err := svc.store.GetCollection(cols[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			if !stored.TimeZone.Recorded || stored.TimeZone.ActiveBiasMinutes != tc.wantBias || stored.TimeZone.Source != "linux_localtime_tzif" {
				t.Errorf("stored time zone = %+v; want persisted Linux TZif basis", stored.TimeZone)
			}
		})
	}
}

func TestResolveCollectionTimeZone_LinuxEtcTimezone(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("linux etc timezone", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeSynthFile(t, filepath.Join(dir, "etc", "timezone"), []byte("# synthetic linux host timezone\nAsia/Jakarta\n"))

	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatalf("discover: %v", err)
	}
	cols, err := svc.ListCollections(c.ID)
	if err != nil || len(cols) != 1 {
		t.Fatalf("collections = %d, err = %v", len(cols), err)
	}

	tz, err := svc.resolveCollectionTimeZone(c.ID, cols[0].ID, cols[0])
	if err != nil {
		t.Fatalf("resolveCollectionTimeZone: %v", err)
	}
	if !tz.Recorded {
		t.Fatalf("tz.Recorded = false (reason=%q), want true", tz.Reason)
	}
	if tz.ActiveBiasMinutes != -420 {
		t.Errorf("ActiveBiasMinutes = %d, want -420", tz.ActiveBiasMinutes)
	}
	if tz.Source != "linux_etc_timezone" {
		t.Errorf("Source = %q, want %q", tz.Source, "linux_etc_timezone")
	}
	if tz.ValueUsed != "IANA" {
		t.Errorf("ValueUsed = %q, want %q", tz.ValueUsed, "IANA")
	}
	if tz.KeyName != "Asia/Jakarta" {
		t.Errorf("KeyName = %q, want %q", tz.KeyName, "Asia/Jakarta")
	}
}

func TestResolveCollectionTimeZone_LinuxEtcTimezoneRejectsLocalServerClock(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("linux etc timezone local rejected", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeSynthFile(t, filepath.Join(dir, "etc", "timezone"), []byte("Local\n"))

	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatalf("discover: %v", err)
	}
	cols, err := svc.ListCollections(c.ID)
	if err != nil || len(cols) != 1 {
		t.Fatalf("collections = %d, err = %v", len(cols), err)
	}

	tz, err := svc.resolveCollectionTimeZone(c.ID, cols[0].ID, cols[0])
	if err != nil {
		t.Fatalf("resolveCollectionTimeZone: %v", err)
	}
	if tz.Recorded {
		t.Fatalf("tz = %+v; \"Local\" must never be resolved from the server clock", tz)
	}
	if !strings.Contains(tz.Reason, "no SYSTEM hive") {
		t.Errorf("reason = %q; want original unrecorded reason preserved", tz.Reason)
	}
}

func TestCollectionTimeZoneEnrichment_LinuxLocaltimeConvertsUndatedEvents(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("linux tz enrichment", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tzBytes := buildSynthTZifV2(
		nil,
		nil,
		[]synthLinuxTTInfo{{utoff: 25200, isDST: false, abbrev: "WIB"}},
		"WIB-7",
	)
	writeSynthFile(t, filepath.Join(dir, "etc", "localtime"), tzBytes)

	disc, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	colID := disc.Collection.ID
	files, err := svc.store.ListSourceFilesByCollection(colID)
	if err != nil || len(files) == 0 {
		t.Fatalf("source files: %v (len=%d)", err, len(files))
	}

	ev := model.Event{
		ID:              uuid.NewString(),
		CaseID:          c.ID,
		CollectionID:    colID,
		SourceFileID:    files[0].ID,
		EventType:       model.EventMySQLLogEntry,
		ArtifactType:    model.ArtifactMySQLLog,
		Parser:          "mysqllog@1",
		SourceReference: "line:42",
		Extra: map[string]string{
			"timestamp_local": "2026-04-10 14:30:00",
			"timestamp_basis": "local time; offset not recorded",
		},
	}
	ev.DedupHash = ev.ComputeDedupHash()
	if err := svc.store.SaveEvents([]model.Event{ev}); err != nil {
		t.Fatalf("SaveEvents: %v", err)
	}

	converted, err := svc.convertStoredSQLLocalTimes(c.ID)
	if err != nil {
		t.Fatalf("convertStoredSQLLocalTimes: %v", err)
	}
	if converted != 1 {
		t.Fatalf("converted = %d, want 1", converted)
	}

	got, err := svc.store.GetEvent(ev.ID)
	if err != nil {
		t.Fatalf("GetEvent: %v", err)
	}
	if ts := got.Timestamp.UTC().Format(time.RFC3339Nano); ts != "2026-04-10T07:30:00Z" {
		t.Errorf("Timestamp = %q, want %q", ts, "2026-04-10T07:30:00Z")
	}
	if got.Extra["timestamp_basis"] != "local_converted_via_system_tz" {
		t.Errorf("timestamp_basis = %q, want %q", got.Extra["timestamp_basis"], "local_converted_via_system_tz")
	}
	if got.Extra["timestamp_zone_source"] != "linux_localtime_tzif" {
		t.Errorf("timestamp_zone_source = %q, want %q", got.Extra["timestamp_zone_source"], "linux_localtime_tzif")
	}
	if got.DedupHash != got.ComputeDedupHash() {
		t.Errorf("DedupHash was not recomputed after conversion")
	}

	again, err := svc.convertStoredSQLLocalTimes(c.ID)
	if err != nil || again != 0 {
		t.Fatalf("second run = %d, %v; want 0, nil", again, err)
	}
}

func TestResolveCollectionTimeZone_WindowsSystemHiveTakesPrecedenceOverLinux(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("windows precedence over linux", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Windows SYSTEM hive reports UTC+07:00 (-420).
	tzSystemHive(t, filepath.Join(dir, "Windows", "System32", "config", "SYSTEM"))
	// Linux /etc/localtime reports UTC-05:00 (+300); must NOT override SYSTEM hive.
	estTZ := buildSynthTZifV2(
		nil,
		nil,
		[]synthLinuxTTInfo{{utoff: -18000, isDST: false, abbrev: "EST"}},
		"EST5EDT,M3.2.0,M11.1.0",
	)
	writeSynthFile(t, filepath.Join(dir, "etc", "localtime"), estTZ)

	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatalf("discover: %v", err)
	}
	cols, err := svc.ListCollections(c.ID)
	if err != nil || len(cols) != 1 {
		t.Fatalf("collections = %d, err = %v", len(cols), err)
	}

	tz, err := svc.resolveCollectionTimeZone(c.ID, cols[0].ID, cols[0])
	if err != nil {
		t.Fatalf("resolveCollectionTimeZone: %v", err)
	}
	if !tz.Recorded {
		t.Fatalf("tz.Recorded = false, want true")
	}
	if tz.ActiveBiasMinutes != -420 || tz.KeyName != "SE Asia Standard Time" {
		t.Fatalf("tz = %+v; Windows SYSTEM hive must take precedence over Linux /etc/localtime", tz)
	}
	if !strings.Contains(tz.Source, "SYSTEM hive") {
		t.Errorf("Source = %q; want Windows SYSTEM hive source", tz.Source)
	}
}
