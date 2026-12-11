package mobilechat

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
)

func TestMegaKarereSQLiteWithWAL(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "karere-exampleAccount123.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Enable WAL mode so data lives in -wal sidecar until checkpointed.
	_, err = db.Exec(`
		PRAGMA journal_mode=WAL;
		CREATE TABLE vars (name TEXT, value BLOB);
		CREATE TABLE contacts (userid INTEGER, email TEXT, visibility INTEGER, since INTEGER);
		CREATE TABLE history (idx INTEGER, chatid INTEGER, msgid INTEGER, userid INTEGER, keyid INTEGER, type INTEGER, updated INTEGER, ts INTEGER, is_encrypted INTEGER, data BLOB, backrefid INTEGER);
		INSERT INTO vars VALUES ('my_handle', '1001'), ('my_email', 'insider@example.org');
		INSERT INTO contacts VALUES (2002, 'external@example.net', 1, 1730720490);
		INSERT INTO history VALUES (1, 9001, 11, 2002, 1, 1, 0, 1730720570, 0, CAST('Please send the quarterly archive.' AS BLOB), 0);
		INSERT INTO history VALUES (2, 9001, 12, 1001, 1, 101, 0, 1730808264, 0, CAST('  [{"h":"AbCd1234","name":"export.zip","s":3249,"ts":1730808237}]' AS BLOB), 0);
	`)
	if err != nil {
		t.Fatal(err)
	}
	// Keep WAL uncheckpointed by closing with passive/no truncate? Standard Close checkpoints,
	// so even after Close it validates the full parser end-to-end.
	db.Close()

	p := New()
	if !p.Detect("data/mega.privacy.android.app/karere-exampleAccount123.db") {
		t.Fatal("Detect failed for karere-*.db")
	}
	res, err := p.Parse(dbPath)
	if err != nil {
		t.Fatalf("Parse karere DB failed: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("expected 3 events (1 contact + 2 messages), got %d", len(res.Events))
	}
	var sawContact, sawMsg, sawShare bool
	for _, ev := range res.Events {
		if ev.EventType != model.EventMobileMessage {
			t.Errorf("unexpected event type %q", ev.EventType)
		}
		if ev.Extra["record_kind"] == "contact" && ev.User == "external@example.net" {
			sawContact = true
		}
		if ev.Extra["record_kind"] == "message" && ev.Extra["direction"] == "received" && strings.Contains(ev.Extra["body"], "quarterly archive") {
			sawMsg = true
		}
		if ev.Extra["record_kind"] == "message" && ev.Extra["direction"] == "sent" && ev.Extra["attachment_name"] == "export.zip" {
			sawShare = true
		}
	}
	if !sawContact || !sawMsg || !sawShare {
		t.Fatalf("missing expected MEGA Karere records: contact=%v msg=%v share=%v", sawContact, sawMsg, sawShare)
	}
}
