package mobilechat

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestMobileChat_WhatsApp_Signal_Telegram(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. WhatsApp Android msgstore.db with revoked message
	waPath := filepath.Join(dir, "msgstore.db")
	db, _ := sql.Open("sqlite", waPath)
	_, _ = db.Exec(`CREATE TABLE message (_id INTEGER PRIMARY KEY, from_me INTEGER, timestamp INTEGER, text_data TEXT, message_type INTEGER, sender_jid_row_id INTEGER);
		INSERT INTO message VALUES (1, 0, 1770715200000, 'Install https://c2.example.org/app.apk', 0, 12);
		INSERT INTO message VALUES (2, 1, 1770715260000, '', 15, 12);`)
	db.Close()
	resWA, err := p.ParseWithContext(waPath, parsers.ParseContext{EvidencePath: "data/data/com.whatsapp/databases/msgstore.db"})
	if err != nil || len(resWA.Events) != 2 {
		t.Fatalf("Parse msgstore.db failed: len=%d err=%v", len(resWA.Events), err)
	}
	if resWA.Events[1].Extra["revoked"] != "true" {
		t.Errorf("expected revoked=true on message_type=15, got %+v", resWA.Events[1].Extra)
	}

	// 2. Signal SQLite with disappearing-message expires_in timer
	sigPath := filepath.Join(dir, "signal_messages.db")
	db, _ = sql.Open("sqlite", sigPath)
	_, _ = db.Exec(`CREATE TABLE message (_id INTEGER PRIMARY KEY, date_sent INTEGER, body TEXT, expires_in INTEGER);
		INSERT INTO message VALUES (1, 1770715300000, 'Wipe device after transfer', 300000);`)
	db.Close()
	resSig, err := p.ParseWithContext(sigPath, parsers.ParseContext{EvidencePath: "signal/signal_messages.db"})
	if err != nil || len(resSig.Events) != 1 || resSig.Events[0].Extra["ephemeral"] != "true" {
		t.Fatalf("Parse signal_messages.db failed: evs=%+v err=%v", resSig.Events, err)
	}

	// 3. Telegram result.json
	tgPath := filepath.Join(dir, "result.json")
	tgJSON := `{"name":"OpsChannel","type":"private_group","messages":[{"id":101,"type":"message","date":"2026-02-10T12:00:00","from":"ExternalOp","file":"payload.apk","text":["Download ",{"type":"link","text":"https://drop.trycloudflare.com/payload.apk"}]}]}`
	if !p.Detect("telegram/result.json") || !p.ConfirmContent([]byte(tgJSON)) {
		t.Fatal("failed to detect/confirm telegram result.json")
	}
	if err := os.WriteFile(tgPath, []byte(tgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	resTG, err := p.ParseWithContext(tgPath, parsers.ParseContext{EvidencePath: "telegram/result.json"})
	if err != nil || len(resTG.Events) != 1 || resTG.Events[0].EventType != model.EventMobileMessage || resTG.Events[0].Extra["url"] != "https://drop.trycloudflare.com/payload.apk" {
		t.Fatalf("Parse telegram result.json failed: evs=%+v err=%v", resTG.Events, err)
	}
}
