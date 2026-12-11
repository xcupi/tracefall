package androiddb

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestAndroidDB_NotificationLog_DetectConfirm(t *testing.T) {
	p := New()
	for _, rel := range []string{
		"data/system/notification_log.db",
		"notification_log.db",
		"system/notification_log.db",
	} {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	for _, rel := range []string{"notification_log.db-wal", "notification_log.db-shm", "notifications.db", "notification.db"} {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	// Synthetic page-1 window: the schema text is visible, so confirmation can
	// demand the log table's pkg + event_time_ms columns.
	notifHeader := append([]byte(sqliteMagic),
		[]byte("...CREATE TABLE log (_id INTEGER PRIMARY KEY, pkg TEXT, event_type INTEGER, muted INTEGER, event_time_ms INTEGER)...")...)
	if !p.ConfirmContent(notifHeader) {
		t.Error("ConfirmContent(notification log schema) = false, want true")
	}

	// Android provider database: android_metadata locale table confirms it.
	androidHeader := append([]byte(sqliteMagic), []byte("...CREATE TABLE android_metadata (locale TEXT)...")...)
	if !p.ConfirmContent(androidHeader) {
		t.Error("ConfirmContent(android_metadata schema) = false, want true")
	}

	// Unrelated SQLite schema is positively disproved.
	unrelated := append([]byte(sqliteMagic), []byte("...CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)...")...)
	if p.ConfirmContent(unrelated) {
		t.Error("ConfirmContent(unrelated sqlite schema) = true, want false")
	}

	// A real 512-byte page-1 window carries no schema text at all: it must not
	// be rejected, or every real Android database would be lost.
	dir := t.TempDir()
	path := filepath.Join(dir, "notification_log.db")
	writeNotificationLogDB(t, path, `CREATE TABLE log (_id INTEGER PRIMARY KEY, pkg TEXT, event_type INTEGER, muted INTEGER, event_time_ms INTEGER);`)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > parsers.SniffLength {
		raw = raw[:parsers.SniffLength]
	}
	if !p.ConfirmContent(raw) {
		t.Error("ConfirmContent(real sqlite page-1 window) = false, want true")
	}
	if p.ConfirmContent([]byte("PK\x03\x04 not sqlite at all")) {
		t.Error("ConfirmContent(non-sqlite) = true, want false")
	}
}

func TestAndroidDB_NotificationLog_Summary(t *testing.T) {
	const (
		t1 = int64(1717243200000) // 2024-06-01T12:00:00Z
	)
	dir := t.TempDir()
	path := filepath.Join(dir, "notification_log.db")
	writeNotificationLogDB(t, path, `
		CREATE TABLE log (
			_id INTEGER PRIMARY KEY,
			pkg TEXT,
			event_type INTEGER,
			muted INTEGER,
			event_time_ms INTEGER
		);
		INSERT INTO log VALUES
			(1, 'com.example.chat', 1, 0, 1717243200000),
			(2, 'com.example.chat', 1, 0, 1717243260000),
			(3, 'com.example.chat', 1, 1, 1717243320000),
			(4, 'com.example.chat', 2, 0, 1717243380000),
			(5, 'com.example.news', 1, 1, 1717243210000),
			(6, 'com.example.news', 1, 1, 1717243220000),
			(7, 'com.example.news', 1, 0, 1717243230000),
			(8, 'com.example.news', 1, 1, 1717243240000),
			(9, 'com.example.news', 1, 1, 1717243250000),
			(10, 'com.example.never', 1, 1, 1717243270000),
			(11, '', 1, 0, 1717243290000),
			(12, 'com.example.zero', 1, 0, 0),
			(13, 'com.example.nullmute', 1, NULL, 1717243280000),
			(14, 'com.example.nulltime', 1, 0, NULL);
	`)

	p := New()
	evPath := "data/system/notification_log.db"
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("events = %d, want 4: %+v", len(res.Events), res.Events)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("raw = %d, events = %d", len(res.Raw), len(res.Events))
	}

	byPkg := map[string]model.Event{}
	for _, ev := range res.Events {
		byPkg[ev.Extra["package_name"]] = ev
		if ev.EventType != EventAndroidNotificationSummary {
			t.Errorf("%s event_type = %q", ev.Extra["package_name"], ev.EventType)
		}
		if ev.ArtifactType != model.ArtifactAndroidDatabase {
			t.Errorf("%s artifact = %q", ev.Extra["package_name"], ev.ArtifactType)
		}
		if ev.Parser != parserName {
			t.Errorf("%s parser = %q", ev.Extra["package_name"], ev.Parser)
		}
		if ev.ProcessName != ev.Extra["package_name"] {
			t.Errorf("%s process = %q", ev.Extra["package_name"], ev.ProcessName)
		}
		if ev.FilePath != evPath {
			t.Errorf("%s file = %q", ev.Extra["package_name"], ev.FilePath)
		}
		if ev.Confidence <= 0 || ev.Confidence > 1 {
			t.Errorf("%s confidence = %v", ev.Extra["package_name"], ev.Confidence)
		}
		if ev.Extra["evidence_meaning"] == "" || ev.Extra["timestamp_meaning"] == "" || ev.Extra["timestamp_basis"] == "" {
			t.Errorf("%s missing meaning metadata: %v", ev.Extra["package_name"], ev.Extra)
		}
		if ev.Timestamp.Location() != time.UTC {
			t.Errorf("%s timestamp not UTC: %v", ev.Extra["package_name"], ev.Timestamp.Location())
		}
	}

	chat, ok := byPkg["com.example.chat"]
	if !ok {
		t.Fatal("missing com.example.chat")
	}
	chatChecks := map[string]string{
		"total_posted":     "3",
		"unmuted_count":    "2",
		"muted_count":      "1",
		"first_posted_utc": time.UnixMilli(t1).UTC().Format(time.RFC3339),
		"last_unmuted_utc": time.UnixMilli(t1 + 60000).UTC().Format(time.RFC3339),
		"first_muted_utc":  time.UnixMilli(t1 + 120000).UTC().Format(time.RFC3339),
		"last_posted_utc":  time.UnixMilli(t1 + 120000).UTC().Format(time.RFC3339),
	}
	for k, want := range chatChecks {
		if got := chat.Extra[k]; got != want {
			t.Errorf("chat %s = %q, want %q", k, got, want)
		}
	}
	// event_type=2 row must not gate the timestamp: last unmuted posting wins.
	if !chat.Timestamp.Equal(time.UnixMilli(t1 + 60000).UTC()) {
		t.Errorf("chat timestamp = %v", chat.Timestamp)
	}

	news := byPkg["com.example.news"]
	if news.Extra["total_posted"] != "5" || news.Extra["unmuted_count"] != "1" || news.Extra["muted_count"] != "4" {
		t.Errorf("news counts = %v", news.Extra)
	}
	// First muted posting is BEFORE the first unmuted one; the transition value
	// must skip it and report the re-mute at t1+40000.
	if got := news.Extra["first_muted_utc"]; got != time.UnixMilli(t1+40000).UTC().Format(time.RFC3339) {
		t.Errorf("news first_muted_utc = %q", got)
	}
	if !news.Timestamp.Equal(time.UnixMilli(t1 + 30000).UTC()) {
		t.Errorf("news timestamp = %v", news.Timestamp)
	}

	never := byPkg["com.example.never"]
	if never.Extra["unmuted_count"] != "0" || never.Extra["first_muted_utc"] == "" {
		t.Errorf("never extras = %v", never.Extra)
	}
	if !never.Timestamp.Equal(time.UnixMilli(t1 + 70000).UTC()) {
		t.Errorf("never timestamp = %v (want last posting fallback)", never.Timestamp)
	}

	nullmute := byPkg["com.example.nullmute"]
	if nullmute.Extra["unmuted_count"] != "1" || nullmute.Extra["muted_count"] != "0" {
		t.Errorf("nullmute extras = %v", nullmute.Extra)
	}
}

func TestAndroidDB_NotificationLog_SchemaGuards(t *testing.T) {
	p := New()
	cases := []struct {
		name string
		ddl  string
	}{
		{"no log table", `CREATE TABLE notes (id INTEGER PRIMARY KEY);`},
		{"log table without event_time_ms", `CREATE TABLE log (pkg TEXT, event_type INTEGER, muted INTEGER);`},
		{"log table without pkg", `CREATE TABLE log (event_type INTEGER, muted INTEGER, event_time_ms INTEGER);`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "notification_log.db")
			writeNotificationLogDB(t, path, tc.ddl)
			res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/notification_log.db"})
			if err != nil {
				t.Fatalf("ParseWithContext: %v", err)
			}
			if len(res.Events) != 0 {
				t.Errorf("events = %d, want 0: %+v", len(res.Events), res.Events)
			}
		})
	}
}

func TestAndroidDB_NotificationLog_OptionalColumns(t *testing.T) {
	// Notification logs without event_type/muted columns still summarize: every
	// row is treated as an unmuted posting rather than failing the artifact.
	dir := t.TempDir()
	path := filepath.Join(dir, "notification_log.db")
	writeNotificationLogDB(t, path, `
		CREATE TABLE log (_id INTEGER PRIMARY KEY, pkg TEXT, event_time_ms INTEGER);
		INSERT INTO log VALUES (1, 'com.example.legacy', 1717243200000), (2, 'com.example.legacy', 1717243260000);
	`)
	p := New()
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "data/system/notification_log.db"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["total_posted"] != "2" || ev.Extra["unmuted_count"] != "2" || ev.Extra["muted_count"] != "0" {
		t.Errorf("extras = %v", ev.Extra)
	}
	if !ev.Timestamp.Equal(time.UnixMilli(1717243260000).UTC()) {
		t.Errorf("timestamp = %v", ev.Timestamp)
	}
}

func writeNotificationLogDB(t *testing.T, path, ddl string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ddl); err != nil {
		db.Close()
		t.Fatalf("exec ddl: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}
