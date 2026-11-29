package wpndb

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func utcToFiletime(t time.Time) int64 {
	const ticksPerSecond = 10_000_000
	const epochDeltaTicks = 116_444_736_000_000_000
	return t.UTC().Unix()*ticksPerSecond + int64(t.UTC().Nanosecond()/100) + epochDeltaTicks
}

func buildTestWPNDB(t *testing.T, dir string, walMode bool) string {
	t.Helper()
	dbPath := filepath.Join(dir, "wpndatabase.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if walMode {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;`); err != nil {
			t.Fatalf("enable wal: %v", err)
		}
	}

	stmts := []string{
		`CREATE TABLE NotificationHandler (
			RecordId INTEGER PRIMARY KEY,
			PrimaryId TEXT,
			HandlerType TEXT
		);`,
		`CREATE TABLE Notification (
			Id INTEGER PRIMARY KEY,
			HandlerId INTEGER,
			Type TEXT,
			Payload BLOB,
			Tag TEXT,
			"Group" TEXT,
			ExpiryTime INTEGER,
			ArrivalTime INTEGER,
			BootId INTEGER
		);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}

	t1 := time.Date(2026, 4, 10, 14, 30, 0, 0, time.UTC)
	t2 := time.Date(2026, 4, 10, 15, 0, 0, 0, time.UTC)
	exp := time.Date(2026, 4, 13, 14, 30, 0, 0, time.UTC)

	if _, err := db.Exec(`INSERT INTO NotificationHandler (RecordId, PrimaryId, HandlerType) VALUES (1, 'Windows.SystemToast.SecurityAndMaintenance', 'app:system'), (2, 'MSEdge', 'app:desktop')`); err != nil {
		t.Fatalf("insert handlers: %v", err)
	}
	payload1 := `<toast><visual><binding template="ToastGeneric"><text>Windows Security</text><text>Threat found: Trojan:Win32/TestSample</text></binding></visual></toast>`
	payload2 := `<toast><visual><binding template="ToastGeneric"><text>Download complete</text><text>invoice_update.zip</text></binding></visual></toast>`

	if _, err := db.Exec(`INSERT INTO Notification (Id, HandlerId, Type, Payload, Tag, "Group", ExpiryTime, ArrivalTime, BootId) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		101, 1, "toast", []byte(payload1), "sec-1", "security", utcToFiletime(exp), utcToFiletime(t1), 4); err != nil {
		t.Fatalf("insert notif 1: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO Notification (Id, HandlerId, Type, Payload, Tag, "Group", ExpiryTime, ArrivalTime, BootId) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		102, 2, "toast", []byte(payload2), "dl-1", "downloads", 0, utcToFiletime(t2), 4); err != nil {
		t.Fatalf("insert notif 2: %v", err)
	}
	return dbPath
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if !p.Detect(`Users/alice/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db`) {
		t.Error("failed to detect lowercase wpndatabase.db")
	}
	if !p.Detect(`C:\Users\alice\AppData\Local\Microsoft\Windows\Notifications\WpnDatabase.DB`) {
		t.Error("failed to detect mixed-case WpnDatabase.DB")
	}
	if p.Detect(`Users/alice/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db-wal`) {
		t.Error("should not detect -wal sidecar as standalone database")
	}
	if p.Detect(`Users/alice/AppData/Local/ConnectedDevicesPlatform/ActivitiesCache.db`) {
		t.Error("should not detect unrelated SQLite database")
	}
	if !p.ConfirmContent([]byte("SQLite format 3\x00rest")) {
		t.Error("ConfirmContent rejected valid SQLite header")
	}
	if p.ConfirmContent([]byte("not a sqlite file")) {
		t.Error("ConfirmContent accepted non-SQLite header")
	}
}

func TestParseNotificationsAndMetadata(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestWPNDB(t, dir, false)

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2 each", len(res.Events), len(res.Raw))
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventWindowsNotification || e0.ArtifactType != model.ArtifactWindowsNotification {
		t.Errorf("types = %s/%s", e0.EventType, e0.ArtifactType)
	}
	if e0.User != "alice" {
		t.Errorf("User = %q, want alice", e0.User)
	}
	wantT1 := time.Date(2026, 4, 10, 14, 30, 0, 0, time.UTC)
	if !e0.Timestamp.Equal(wantT1) {
		t.Errorf("Timestamp = %v, want %v", e0.Timestamp, wantT1)
	}
	if e0.Extra["primary_id"] != "Windows.SystemToast.SecurityAndMaintenance" {
		t.Errorf("primary_id = %q", e0.Extra["primary_id"])
	}
	if e0.Extra["notification_type"] != "toast" {
		t.Errorf("notification_type = %q", e0.Extra["notification_type"])
	}
	if !strings.Contains(e0.Extra["payload_text"], "Windows Security") || !strings.Contains(e0.Extra["payload_text"], "TestSample") {
		t.Errorf("payload_text = %q", e0.Extra["payload_text"])
	}
	if e0.Extra["expiry_time"] != "2026-04-13T14:30:00Z" {
		t.Errorf("expiry_time = %q", e0.Extra["expiry_time"])
	}

	e1 := res.Events[1]
	if e1.Extra["primary_id"] != "MSEdge" || !strings.Contains(e1.Extra["payload_text"], "invoice_update.zip") {
		t.Errorf("unexpected second notification: %+v", e1.Extra)
	}
	if e0.ComputeDedupHash() == e1.ComputeDedupHash() {
		t.Error("distinct notifications collapsed to same dedup hash")
	}
}

func TestParseWALSidecarRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestWPNDB(t, dir, true)

	// Keep an open write connection with an uncheckpointed WAL frame, then copy
	// ONLY wpndatabase.db + wpndatabase.db-wal (without -shm) into a clean dir
	// to verify WAL-aware recovery without modifying original evidence.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t3 := time.Date(2026, 4, 10, 16, 0, 0, 0, time.UTC)
	if _, err := db.Exec(`INSERT INTO Notification (Id, HandlerId, Type, Payload, ArrivalTime) VALUES (103, 2, 'toast', '<toast><visual><binding><text>WAL Only Entry</text></binding></visual></toast>', ?)`, utcToFiletime(t3)); err != nil {
		db.Close()
		t.Fatal(err)
	}

	copyDir := t.TempDir()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			db.Close()
			t.Fatalf("read %s: %v", suffix, err)
		}
		if err := os.WriteFile(filepath.Join(copyDir, "wpndatabase.db"+suffix), data, 0o600); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	db.Close()

	res, err := New().Parse(filepath.Join(copyDir, "wpndatabase.db"))
	if err != nil {
		t.Fatalf("Parse with WAL sidecar failed: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3 (including uncheckpointed WAL row)", len(res.Events))
	}
	if !strings.Contains(res.Events[2].Extra["payload_text"], "WAL Only Entry") {
		t.Errorf("missing WAL row payload: %+v", res.Events[2].Extra)
	}
}

func TestParseRowCapAndErrorHandling(t *testing.T) {
	t.Run("enforces maxRows cap", func(t *testing.T) {
		orig := maxRows
		maxRows = 1
		defer func() { maxRows = orig }()

		dir := t.TempDir()
		dbPath := buildTestWPNDB(t, dir, false)
		res, err := New().Parse(dbPath)
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		if res.Coverage == nil || !res.Coverage.LimitReached {
			t.Errorf("expected LimitReached=true, got %+v", res.Coverage)
		}
	})

	t.Run("rejects non-SQLite and wrong-schema SQLite files", func(t *testing.T) {
		dir := t.TempDir()
		bad := filepath.Join(dir, "wpndatabase.db")
		if err := os.WriteFile(bad, []byte("plain text"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Parse(bad); !errors.Is(err, ErrNotSQLite) {
			t.Errorf("non-SQLite err = %v, want ErrNotSQLite", err)
		}

		otherPath := filepath.Join(dir, "other.db")
		db, err := sql.Open("sqlite", otherPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE unrelated (id INTEGER PRIMARY KEY)`)
		db.Close()
		if _, err := New().Parse(otherPath); !errors.Is(err, ErrNotWPNDB) {
			t.Errorf("wrong schema err = %v, want ErrNotWPNDB", err)
		}
	})
}
