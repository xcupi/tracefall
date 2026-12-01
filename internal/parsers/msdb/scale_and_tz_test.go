package msdb

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestCleanBootDBName_TrimsUTF16PaddingAndControlRunes(t *testing.T) {
	// Simulate SQL Server's 256-byte dbi_dbname buffer filled with 0x20 bytes
	// after "msdb" in UTF-16LE: pairs of 0x20 0x20 decode as U+2020 ('†').
	buf := make([]byte, 256)
	for i := range buf {
		buf[i] = 0x20
	}
	copy(buf, putNVarChar("msdb"))
	raw := decodeUTF16(buf)
	if !strings.ContainsRune(raw, '\u2020') {
		t.Fatalf("expected raw UTF-16LE decode to contain U+2020 dagger padding: %q", raw)
	}
	if got := cleanBootDBName(raw); got != "msdb" {
		t.Fatalf("cleanBootDBName(0x20-padded) = %q, want %q", got, "msdb")
	}

	cases := map[string]string{
		"msdb\u2020\u2020\u2020":    "msdb",
		"msdb\x00stale\u2020":       "msdb",
		"msdb   \t\r\n\uFFFD\x01":   "msdb",
		"Custom_DB_01\u2020\u2020":  "Custom_DB_01",
		"msdb":                      "msdb",
	}
	for in, want := range cases {
		if got := cleanBootDBName(in); got != want {
			t.Errorf("cleanBootDBName(%q) = %q, want %q", in, got, want)
		}
	}

	// Verify end-to-end on a real boot page modified with 0x20 padding bytes.
	path := buildFixtureMDF(t, fixtureTables())
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	page9 := make([]byte, pageSize)
	if _, err := f.ReadAt(page9, bootPage*pageSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	// Boot record starts at offset 96; fixed data starts at 96+4=100; dbi_dbname is at +48 = 148.
	// Bytes 148..155 hold "msdb" in UTF-16LE; fill 156..403 with 0x20 (U+2020 in UTF-16LE).
	for i := 156; i < 148+256; i++ {
		page9[i] = 0x20
	}
	if _, err := f.WriteAt(page9, bootPage*pageSize); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse padded boot page: %v", err)
	}
	for _, ev := range res.Events {
		if ev.Extra["msdb_database"] != "msdb" {
			t.Fatalf("msdb_database = %q, want msdb", ev.Extra["msdb_database"])
		}
		if ev.EventType == model.EventMSDBDatabase && ev.Extra["db_name"] != "msdb" {
			t.Fatalf("db_name = %q, want msdb", ev.Extra["db_name"])
		}
	}
}

func TestBackupHistoryCappedWhileJobsPreserved(t *testing.T) {
	tables := fixtureTables()
	const totalBackups = 620
	for i := range tables {
		switch tables[i].name {
		case "backupset":
			rows := make([][]byte, 0, totalBackups)
			for n := 1; n <= totalBackups; n++ {
				fixed := append(putInt(int32(n)), putGUID(byte(n))...)
				fixed = append(fixed, putInt(int32(n))...)
				fixed = append(fixed, 'D')
				// Distinct timestamps advancing 1 day per row.
				fixed = append(fixed, putDateTime(7005000, int32(44000+n))...)
				fixed = append(fixed, putDateTime(7005300, int32(44000+n))...)
				rows = append(rows, buildPrimaryRecord(fixed, len(tables[i].cols), nil, [][]byte{
					putNVarChar(fmt.Sprintf("SyntheticBackup_%04d", n)),
					putNVarChar("SYNTHDB"),
					putNVarChar("SYNTHHOST\\INST"),
					putNVarChar("SYNTHHOST"),
					putNVarChar("svc_backup"),
				}))
			}
			tables[i].records = rows
		case "backupmediafamily":
			rows := make([][]byte, 0, totalBackups)
			for n := 1; n <= totalBackups; n++ {
				rows = append(rows, buildPrimaryRecord(putInt(int32(n)), len(tables[i].cols), nil, [][]byte{
					putNVarChar(fmt.Sprintf(`D:\Backups\SYNTHDB_%04d.bak`, n)),
					putNVarChar(""),
				}))
			}
			tables[i].records = rows
		}
	}

	path := buildFixtureMDF(t, tables)
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	byType := map[string][]model.Event{}
	for _, ev := range res.Events {
		byType[ev.EventType] = append(byType[ev.EventType], ev)
	}

	// 100% of job/schedule/SSIS/database events must be preserved.
	wantExact := map[string]int{
		model.EventMSDBDatabase:      1,
		model.EventMSDBJobDefinition: 3,
		model.EventMSDBJobStep:       2,
		model.EventMSDBJobRun:        2,
		model.EventMSDBJobSchedule:   1,
		model.EventMSDBSchedule:      1,
		model.EventMSDBJobTarget:     1,
		model.EventMSDBOperator:      1,
		model.EventMSDBProxy:         1,
		model.EventMSDBSSISPackage:   1,
	}
	for typ, want := range wantExact {
		if got := len(byType[typ]); got != want {
			t.Errorf("%s = %d, want %d (must be 100%% preserved)", typ, got, want)
		}
	}

	// backupset: 500 individual (most recent) + 1 summary = 501.
	backups := byType[model.EventMSDBBackup]
	if len(backups) != maxBackupEventsPerTable+1 {
		t.Fatalf("backups = %d, want %d", len(backups), maxBackupEventsPerTable+1)
	}
	var backupSummary *model.Event
	sawMostRecent := false
	sawOldest := false
	for i := range backups {
		if backups[i].Extra["summary"] == "true" {
			backupSummary = &backups[i]
		}
		if backups[i].Extra["backup_set_id"] == fmt.Sprintf("%d", totalBackups) {
			sawMostRecent = true
		}
		if backups[i].Extra["backup_set_id"] == "1" {
			sawOldest = true
		}
	}
	if backupSummary == nil {
		t.Fatal("missing backupset summary event")
	}
	if !sawMostRecent || sawOldest {
		t.Errorf("expected most recent backup (%d) kept and oldest (1) collapsed: recent=%v oldest=%v", totalBackups, sawMostRecent, sawOldest)
	}
	if backupSummary.Extra["total_rows"] != "620" || backupSummary.Extra["emitted_rows"] != "500" || backupSummary.Extra["suppressed_rows"] != "120" {
		t.Errorf("backup summary counts = %v", backupSummary.Extra)
	}
	if backupSummary.Extra["earliest_backup_local"] == "" || backupSummary.Extra["latest_backup_local"] == "" {
		t.Errorf("backup summary missing date range: %v", backupSummary.Extra)
	}
	if backupSummary.Extra["earliest_backup_local"] >= backupSummary.Extra["latest_backup_local"] {
		t.Errorf("backup summary range invalid: %q .. %q", backupSummary.Extra["earliest_backup_local"], backupSummary.Extra["latest_backup_local"])
	}

	// backupmediafamily: 500 individual + 1 summary = 501.
	media := byType[model.EventMSDBBackupMedia]
	if len(media) != maxBackupEventsPerTable+1 {
		t.Fatalf("backup media = %d, want %d", len(media), maxBackupEventsPerTable+1)
	}
	if res.Coverage == nil || res.Coverage.EmittedEvents == nil || *res.Coverage.EmittedEvents != len(res.Events) {
		t.Fatalf("coverage emitted mismatch: %+v vs %d", res.Coverage, len(res.Events))
	}
	if res.Coverage.Mapped+res.Coverage.Unmapped != res.Coverage.RecordsRead {
		t.Errorf("Mapped(%d)+Unmapped(%d) != RecordsRead(%d)", res.Coverage.Mapped, res.Coverage.Unmapped, res.Coverage.RecordsRead)
	}
}

func TestParseWithContext_ConvertsMSDBLocalTimesWithSystemTimeZone(t *testing.T) {
	path := buildFixtureMDF(t, fixtureTables())
	basis := &parsers.TimeBasis{
		ActiveBiasMinutes: -420, // UTC+7
		KeyName:           "Synthetic UTC+7",
		Source:            `SYSTEM hive Windows/System32/config/SYSTEM, ControlSet001\TimeZoneInformation ActiveTimeBias`,
	}
	res, err := New().ParseWithContext(path, parsers.ParseContext{
		EvidencePath: "MSSQL/DATA/MSDBData.mdf",
		TimeBasis:    basis,
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	var checkedRun, checkedJob, checkedBackup bool
	for _, ev := range res.Events {
		switch ev.EventType {
		case model.EventMSDBJobRun:
			if ev.Extra["timestamp_local"] == "2026-07-06 06:29:10" {
				// 06:29:10 UTC+7 = 2026-07-05 23:29:10 UTC
				if got := ev.Timestamp.UTC().Format(time.RFC3339); got != "2026-07-05T23:29:10Z" {
					t.Errorf("job run Timestamp = %q, want 2026-07-05T23:29:10Z", got)
				}
				if ev.Extra["timestamp_basis"] != "local_converted_via_system_tz" {
					t.Errorf("job run timestamp_basis = %q", ev.Extra["timestamp_basis"])
				}
				checkedRun = true
			}
		case model.EventMSDBJobDefinition:
			if ev.Extra["date_created_local"] == "2023-07-06 06:29:10.000" {
				if ev.Timestamp.IsZero() {
					t.Errorf("job definition remained undated despite date_created_local")
				}
				if ev.Extra["timestamp_basis"] != "local_converted_via_system_tz" {
					t.Errorf("job definition timestamp_basis = %q", ev.Extra["timestamp_basis"])
				}
				checkedJob = true
			}
		case model.EventMSDBBackup:
			if ev.Extra["backup_start_local"] == "2023-07-06 06:29:10.000" {
				if got := ev.Timestamp.UTC().Format(time.RFC3339); got != "2023-07-05T23:29:10Z" {
					t.Errorf("backup Timestamp = %q, want 2023-07-05T23:29:10Z", got)
				}
				checkedBackup = true
			}
		}
	}
	if !checkedRun || !checkedJob || !checkedBackup {
		t.Fatalf("missing checks: run=%v job=%v backup=%v", checkedRun, checkedJob, checkedBackup)
	}
}
