package onedrive

import (
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestOneDrive_Detect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncDiagnostics.log",
		"Users/alice/AppData/Local/Microsoft/OneDrive/settings/Business1/11111111-2222-3333-4444-555555555555.ini",
		"Users/alice/AppData/Local/Microsoft/OneDrive/settings/Personal/SyncEngineDatabase.db",
		"Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/SyncEngine-2026-02-10.odl",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	if p.Detect("Windows/System32/win.ini") {
		t.Error("should not detect Windows win.ini")
	}
}

func TestOneDrive_ParseAllFormats(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. SyncDiagnostics.log (Personal account)
	diagPath := filepath.Join(dir, "SyncDiagnostics.log")
	diagContent := "UtcNow=2026-02-10T11:30:00Z\nAccountType=Personal\nUserEmail=alice.personal@example.org\nCid=ABCDEF1234567890\nSyncProgressState=16777216\nNumItemsSynced=412\nBytesUploaded=52428800\n"
	if err := os.WriteFile(diagPath, []byte(diagContent), 0600); err != nil {
		t.Fatal(err)
	}
	resDiag, err := p.ParseWithContext(diagPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncDiagnostics.log",
	})
	if err != nil {
		t.Fatalf("Parse SyncDiagnostics failed: %v", err)
	}
	if len(resDiag.Events) != 1 || resDiag.Events[0].EventType != model.EventCloudSyncConfig {
		t.Fatalf("unexpected SyncDiagnostics events: %+v", resDiag.Events)
	}
	if resDiag.Events[0].Extra["account_type"] != "Personal" || resDiag.Events[0].Extra["bytes_uploaded"] != "52428800" {
		t.Errorf("unexpected SyncDiagnostics extra: %+v", resDiag.Events[0].Extra)
	}

	// 2. UTF-16LE settings/Personal/*.ini
	iniPath := filepath.Join(dir, "personal.ini")
	iniText := "libraryScope = 0 111 \"OneDrive - Personal\" \"Documents\" \"C:\\Users\\alice\\OneDrive\"\r\n"
	u16 := utf16.Encode([]rune(iniText))
	iniBytes := make([]byte, 2+len(u16)*2)
	iniBytes[0], iniBytes[1] = 0xFF, 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(iniBytes[2+i*2:], v)
	}
	if err := os.WriteFile(iniPath, iniBytes, 0600); err != nil {
		t.Fatal(err)
	}
	resINI, err := p.ParseWithContext(iniPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Microsoft/OneDrive/settings/Personal/cid.ini",
	})
	if err != nil {
		t.Fatalf("Parse INI failed: %v", err)
	}
	if len(resINI.Events) != 1 || resINI.Events[0].FilePath != `C:\Users\alice\OneDrive` {
		t.Fatalf("unexpected INI events: %+v", resINI.Events)
	}

	// 3. SyncEngineDatabase.db (SQLite)
	dbPath := filepath.Join(dir, "SyncEngineDatabase.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE od_ClientFile_Records (fileName TEXT, size INTEGER, lastChange INTEGER, sharedItem INTEGER);
		INSERT INTO od_ClientFile_Records VALUES ('payroll_export_2026.7z', 15728640, 1770723000, 1);`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	resDB, err := p.ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Microsoft/OneDrive/settings/Personal/SyncEngineDatabase.db",
	})
	if err != nil {
		t.Fatalf("Parse SyncEngineDatabase.db failed: %v", err)
	}
	if len(resDB.Events) != 1 || resDB.Events[0].EventType != model.EventCloudSyncActivity || resDB.Events[0].Extra["filename"] != "payroll_export_2026.7z" {
		t.Fatalf("unexpected SyncEngineDatabase events: %+v", resDB.Events)
	}

	// 4. ODL binary diagnostic log
	odlPath := filepath.Join(dir, "SyncEngine-2026-02-10.odl")
	odlData := append([]byte(odlMagic), []byte("\x00\x01\x00\x00C:\\Users\\alice\\OneDrive\\secret_archive.zip\x00\x00")...)
	if err := os.WriteFile(odlPath, odlData, 0600); err != nil {
		t.Fatal(err)
	}
	resODL, err := p.ParseWithContext(odlPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/SyncEngine-2026-02-10.odl",
	})
	if err != nil {
		t.Fatalf("Parse ODL failed: %v", err)
	}
	if len(resODL.Events) != 1 || resODL.Events[0].Extra["filename"] != "secret_archive.zip" {
		t.Fatalf("unexpected ODL events: %+v", resODL.Events)
	}
}
