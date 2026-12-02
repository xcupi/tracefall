package ioscore

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestIOSCore_SMS_Call_DataUsage_ShutdownLog(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. iOS sms.db (also verifies iTunes backup SHA-1 filename detection)
	if !p.Detect("backup/" + iosBackupHashSMS) {
		t.Fatal("expected iOS backup SHA-1 sms.db hash to be detected")
	}
	smsPath := filepath.Join(dir, "sms.db")
	db, _ := sql.Open("sqlite", smsPath)
	_, _ = db.Exec(`CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);
		CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, text TEXT, date INTEGER, is_from_me INTEGER, service TEXT);
		INSERT INTO handle VALUES (1, '+15550101');
		INSERT INTO message VALUES (1, 1, 'Verify account: https://verify.lhr.life/login.mobileconfig', 792417600000000000, 0, 'iMessage');`)
	db.Close()
	resSMS, err := p.ParseWithContext(smsPath, parsers.ParseContext{EvidencePath: "private/var/mobile/Library/SMS/sms.db"})
	if err != nil || len(resSMS.Events) != 1 || resSMS.Events[0].EventType != model.EventMobileMessage {
		t.Fatalf("Parse sms.db failed: evs=%+v err=%v", resSMS.Events, err)
	}
	if resSMS.Events[0].Timestamp.Year() != 2026 {
		t.Errorf("unexpected Mac Absolute Time conversion: %v", resSMS.Events[0].Timestamp)
	}

	// 2. iOS DataUsage.sqlite with anomalous covert process sending 25 MiB WWAN out
	duPath := filepath.Join(dir, "DataUsage.sqlite")
	db, _ = sql.Open("sqlite", duPath)
	_, _ = db.Exec(`CREATE TABLE ZPROCESS (Z_PK INTEGER PRIMARY KEY, ZPROCNAME TEXT, ZBUNDLENAME TEXT);
		CREATE TABLE ZLIVEUSAGE (Z_PK INTEGER PRIMARY KEY, ZHASPROCESS INTEGER, ZTIMESTAMP REAL, ZWIFIIN INTEGER, ZWIFIOUT INTEGER, ZWWANIN INTEGER, ZWWANOUT INTEGER);
		INSERT INTO ZPROCESS VALUES (1, 'roleaboutd', '');
		INSERT INTO ZLIVEUSAGE VALUES (1, 1, 792417600, 1024, 2048, 4096, 26214400);`)
	db.Close()
	resDU, err := p.ParseWithContext(duPath, parsers.ParseContext{EvidencePath: "private/var/wireless/Library/Databases/DataUsage.sqlite"})
	if err != nil || len(resDU.Events) != 1 || resDU.Events[0].EventType != model.EventMobileNetworkUsage || resDU.Events[0].ProcessName != "roleaboutd" {
		t.Fatalf("Parse DataUsage.sqlite failed: evs=%+v err=%v", resDU.Events, err)
	}

	// 3. iOS shutdown.log with Pegasus-style /private/var/db/ persistent binary
	sdPath := filepath.Join(dir, "shutdown.log")
	sdContent := "remaining client pid: 412 (/private/var/db/com.apple.xpc.roleaccountd.staging/roleaboutd)\nsigterm_time: 1770715200\n"
	if !p.ConfirmContent([]byte(sdContent)) {
		t.Fatal("expected shutdown.log content confirmation")
	}
	if err := os.WriteFile(sdPath, []byte(sdContent), 0600); err != nil {
		t.Fatal(err)
	}
	resSD, err := p.ParseWithContext(sdPath, parsers.ParseContext{EvidencePath: "private/var/db/diagnostics/shutdown.log"})
	if err != nil || len(resSD.Events) != 1 || resSD.Events[0].Extra["record_kind"] != "ios_shutdown_client" || resSD.Events[0].Timestamp.IsZero() {
		t.Fatalf("Parse shutdown.log failed: evs=%+v err=%v", resSD.Events, err)
	}
}
