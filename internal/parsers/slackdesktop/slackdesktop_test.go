package slackdesktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestSlackDesktop_DetectAndParse(t *testing.T) {
	p := New()
	if !p.Detect("Users/bob/AppData/Roaming/Slack/storage/root-state.json") {
		t.Fatal("expected root-state.json to be detected")
	}
	if !p.Detect("Users/bob/AppData/Roaming/Slack/storage/slack-downloads") {
		t.Fatal("expected slack-downloads to be detected")
	}
	if p.Detect("Users/bob/Documents/root-state.json") {
		t.Fatal("should not detect root-state.json outside Slack/")
	}

	dir := t.TempDir()

	// 1. root-state.json
	rsPath := filepath.Join(dir, "root-state.json")
	rsJSON := `{"teams":{"T01EXAMPLE":{"id":"T01EXAMPLE","name":"Acme Corp","domain":"acme-example","url":"https://acme-example.slack.com/"}}}`
	if err := os.WriteFile(rsPath, []byte(rsJSON), 0600); err != nil {
		t.Fatal(err)
	}
	resRS, err := p.ParseWithContext(rsPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Slack/storage/root-state.json",
	})
	if err != nil {
		t.Fatalf("Parse root-state failed: %v", err)
	}
	if len(resRS.Events) != 1 || resRS.Events[0].EventType != model.EventCollabSession {
		t.Fatalf("unexpected root-state events: %+v", resRS.Events)
	}

	// 2. slack-downloads
	dlPath := filepath.Join(dir, "slack-downloads")
	dlJSON := `{"T01EXAMPLE":{"F01DL":{"id":"F01DL","url":"https://files.slack.com/files-pri/T01/invoice_update.iso?t=xoxp-1234567890-abcdef","downloadPath":"C:\\Users\\bob\\Downloads\\invoice_update.iso","downloadState":"completed","startTime":1770715200000,"userId":"U01EXT"}}}`
	if err := os.WriteFile(dlPath, []byte(dlJSON), 0600); err != nil {
		t.Fatal(err)
	}
	resDL, err := p.ParseWithContext(dlPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Slack/storage/slack-downloads",
	})
	if err != nil {
		t.Fatalf("Parse slack-downloads failed: %v", err)
	}
	if len(resDL.Events) != 1 {
		t.Fatalf("expected 1 download event, got %d", len(resDL.Events))
	}
	ev := resDL.Events[0]
	if ev.EventType != model.EventCollabFileTransfer || ev.Extra["filename"] != "invoice_update.iso" {
		t.Errorf("unexpected download event: %+v", ev)
	}
	if strings.Contains(ev.Extra["url"], "xoxp-1234567890") {
		t.Errorf("slack token was not redacted in URL: %q", ev.Extra["url"])
	}

	// 3. LevelDB record with external Slack Connect attachment
	ldbPath := filepath.Join(dir, "000022.ldb")
	ldbBytes := append([]byte{0x00, 0x05}, []byte(`{"ts":"1770715500.000100","user":"U09EXT","is_ext_shared":true,"text":"Uploading customer_dump.7z to external channel","name":"customer_dump.7z","url_private_download":"https://files.slack.com/files-pri/T01/customer_dump.7z"}`)...)
	if err := os.WriteFile(ldbPath, ldbBytes, 0600); err != nil {
		t.Fatal(err)
	}
	resLDB, err := p.ParseWithContext(ldbPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Roaming/Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb/000022.ldb",
	})
	if err != nil {
		t.Fatalf("Parse slack leveldb failed: %v", err)
	}
	if len(resLDB.Events) != 1 || resLDB.Events[0].Extra["external_user"] != "true" || resLDB.Events[0].Extra["filename"] != "customer_dump.7z" {
		t.Fatalf("unexpected slack leveldb event: %+v", resLDB.Events)
	}
}
