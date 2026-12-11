package androiddb

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
)

func TestPlayStoreAndGoogleKeepParsers(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// 1. localappstate.db
	appStatePath := filepath.Join(dir, "localappstate.db")
	db, err := sql.Open("sqlite", appStatePath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE appstate (
			package_name TEXT PRIMARY KEY,
			account TEXT,
			first_download_ms INTEGER,
			delivery_data_timestamp_ms INTEGER,
			last_update_timestamp_ms INTEGER
		);
		INSERT INTO appstate VALUES ('com.example.messenger', 'alice@example.org', 1730719468000, 1730719466000, 0);
	`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	if !p.Detect("data/com.android.vending/databases/localappstate.db") {
		t.Fatal("Detect failed for localappstate.db")
	}
	res, err := p.Parse(appStatePath)
	if err != nil {
		t.Fatalf("Parse localappstate.db: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].EventType != model.EventPackageChange ||
		res.Events[0].ProcessName != "com.example.messenger" ||
		!res.Events[0].Timestamp.Equal(time.UnixMilli(1730719468000).UTC()) {
		t.Fatalf("unexpected localappstate event: %+v", res.Events)
	}

	// 2. keep.db
	keepPath := filepath.Join(dir, "keep.db")
	kdb, err := sql.Open("sqlite", keepPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = kdb.Exec(`
		CREATE TABLE tree_entity (
			_id INTEGER PRIMARY KEY,
			title TEXT,
			time_created INTEGER,
			time_last_updated INTEGER,
			last_modifier_email TEXT,
			is_trashed INTEGER,
			is_archived INTEGER
		);
		CREATE TABLE text_search_note_content_content (
			docid INTEGER PRIMARY KEY,
			c0text TEXT
		);
		INSERT INTO tree_entity VALUES (1, 'Audit Checklist', 1730722495000, 1730722597000, 'alice@example.org', 0, 0);
		INSERT INTO text_search_note_content_content VALUES (1, 'Verify SSH and RDP exposure before migration.');
	`)
	if err != nil {
		t.Fatal(err)
	}
	kdb.Close()

	if !p.Detect("data/com.google.android.keep/databases/keep.db") {
		t.Fatal("Detect failed for keep.db")
	}
	kres, err := p.Parse(keepPath)
	if err != nil {
		t.Fatalf("Parse keep.db: %v", err)
	}
	if len(kres.Events) != 1 || kres.Events[0].Extra["note_title"] != "Audit Checklist" ||
		!strings.Contains(kres.Events[0].Extra["note_body"], "Verify SSH and RDP") {
		t.Fatalf("unexpected Google Keep event: %+v", kres.Events)
	}
}
