package browserhistory

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
)

func TestFirefoxAndroidPlacesAndDownloads(t *testing.T) {
	dir := t.TempDir()

	// 1. Firefox for Android (Fenix) places.sqlite: visit_count_local + ms epoch
	placesPath := filepath.Join(dir, "places.sqlite")
	db, err := sql.Open("sqlite", placesPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE moz_places (
			id INTEGER PRIMARY KEY,
			url TEXT,
			title TEXT,
			visit_count_local INTEGER,
			visit_count_remote INTEGER
		);
		CREATE TABLE moz_historyvisits (
			id INTEGER PRIMARY KEY,
			place_id INTEGER,
			visit_date INTEGER
		);
		INSERT INTO moz_places VALUES (1, 'https://files.example.org/share/abc12', 'File Share', 2, 0);
		INSERT INTO moz_historyvisits VALUES (1, 1, 1730808198248);
	`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	p := New()
	res, err := p.Parse(placesPath)
	if err != nil {
		t.Fatalf("Parse Fenix places.sqlite failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("expected 1 visit event, got %d", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventBrowserVisit || ev.NetworkDest != "files.example.org" {
		t.Fatalf("unexpected Fenix visit event: %+v", ev)
	}
	wantTS := time.UnixMilli(1730808198248).UTC()
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}

	// 2. Mozilla Android Components mozac_downloads_database
	dlPath := filepath.Join(dir, "mozac_downloads_database")
	dlDB, err := sql.Open("sqlite", dlPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dlDB.Exec(`
		CREATE TABLE downloads (
			uuid TEXT PRIMARY KEY,
			url TEXT,
			file_name TEXT,
			content_type TEXT,
			content_length INTEGER,
			status INTEGER,
			destination_directory TEXT,
			created_at INTEGER
		);
		INSERT INTO downloads VALUES ('u1', 'https://dl.example.org:8443/get?token=abc', 'bundle.zip', 'application/zip', 4096, 6, 'Download', 1730808224203);
	`)
	if err != nil {
		t.Fatal(err)
	}
	dlDB.Close()

	if !p.Detect("data/org.mozilla.firefox/databases/mozac_downloads_database") {
		t.Fatal("Detect failed on mozac_downloads_database")
	}
	dlRes, err := p.Parse(dlPath)
	if err != nil {
		t.Fatalf("Parse mozac_downloads_database failed: %v", err)
	}
	if len(dlRes.Events) != 1 {
		t.Fatalf("expected 1 download event, got %d", len(dlRes.Events))
	}
	dev := dlRes.Events[0]
	if dev.EventType != model.EventBrowserDownload || dev.ArtifactType != model.ArtifactBrowserDownload ||
		dev.FilePath != "Download/bundle.zip" || dev.Extra["download_url"] != "https://dl.example.org:8443/get?token=abc" {
		t.Fatalf("unexpected mozac download event: %+v", dev)
	}
}
