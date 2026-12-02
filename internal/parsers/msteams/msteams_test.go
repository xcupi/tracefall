package msteams

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestMSTeams_Detect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"Users/alice/AppData/Roaming/Microsoft/Teams/logs.txt",
		"Users/alice/AppData/Roaming/Microsoft/Teams/storage.json",
		"Users/alice/AppData/Roaming/Microsoft/Teams/desktop-config.json",
		"Users/alice/AppData/Roaming/Microsoft/Teams/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/000014.ldb",
		"Users/alice/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/Logs/MSTeams_2026-02-10_10-00-00.log",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	wantFalse := []string{
		"Users/alice/Documents/logs.txt",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Preferences",
		"Windows/System32/config/SYSTEM",
	}
	for _, rel := range wantFalse {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestMSTeams_ParseConfigLogAndLevelDB(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. desktop-config.json
	cfgPath := filepath.Join(dir, "desktop-config.json")
	cfgJSON := `{"upnWindowUserUpn":"alice@corp.example.com","tenantId":"11111111-2222-3333-4444-555555555555","appVersion":"24244.507.3125.3475","lastActiveTimestamp":"2026-02-10T09:15:00Z"}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	resCfg, err := p.ParseWithContext(cfgPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Roaming/Microsoft/Teams/desktop-config.json",
	})
	if err != nil {
		t.Fatalf("Parse config failed: %v", err)
	}
	if len(resCfg.Events) != 1 || resCfg.Events[0].EventType != model.EventCollabSession {
		t.Fatalf("unexpected config events: %+v", resCfg.Events)
	}
	if resCfg.Events[0].Extra["upn"] != "alice@corp.example.com" {
		t.Errorf("upn = %q", resCfg.Events[0].Extra["upn"])
	}

	// 2. MSTeams log with download + token redaction
	logPath := filepath.Join(dir, "MSTeams_2026-02-10.log")
	logText := "2026-02-10T09:20:00Z INFO Federated external user attacker@ext.example.org initiated download https://drop.example.org/RemoteSupport.msi token=secret_abc123456\n"
	if err := os.WriteFile(logPath, []byte(logText), 0600); err != nil {
		t.Fatal(err)
	}
	resLog, err := p.ParseWithContext(logPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/Logs/MSTeams_2026-02-10.log",
	})
	if err != nil {
		t.Fatalf("Parse log failed: %v", err)
	}
	if len(resLog.Events) != 1 {
		t.Fatalf("expected 1 log event, got %d", len(resLog.Events))
	}
	ev := resLog.Events[0]
	if ev.EventType != model.EventCollabFileTransfer || ev.Extra["filename"] != "RemoteSupport.msi" {
		t.Errorf("unexpected file transfer event: %+v", ev)
	}
	if ev.Extra["external_user"] != "true" {
		t.Errorf("expected external_user=true, got %q", ev.Extra["external_user"])
	}
	if strings.Contains(ev.CommandLine, "secret_abc123456") {
		t.Errorf("token not redacted: %q", ev.CommandLine)
	}

	// 3. LevelDB .ldb with embedded Teams message JSON + file link
	ldbPath := filepath.Join(dir, "000014.ldb")
	ldbBytes := append([]byte{0x00, 0x01, 0xFE, 0xFF},
		[]byte(`{"imdisplayname":"External Helpdesk (Guest)","from":"8:orgid:external-user","composetime":"2026-02-10T09:18:00Z","content":"<p>Please run QuickFix.zip from https://fast.trycloudflare.com/QuickFix.zip</p>","fileName":"QuickFix.zip","objectUrl":"https://fast.trycloudflare.com/QuickFix.zip"}`)...)
	if err := os.WriteFile(ldbPath, ldbBytes, 0600); err != nil {
		t.Fatal(err)
	}
	resLDB, err := p.ParseWithContext(ldbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Roaming/Microsoft/Teams/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/000014.ldb",
	})
	if err != nil {
		t.Fatalf("Parse ldb failed: %v", err)
	}
	if len(resLDB.Events) != 1 {
		t.Fatalf("expected 1 leveldb event, got %d", len(resLDB.Events))
	}
	if resLDB.Events[0].Extra["filename"] != "QuickFix.zip" || resLDB.Events[0].Extra["external_user"] != "true" {
		t.Errorf("unexpected leveldb event: %+v", resLDB.Events[0].Extra)
	}
}
