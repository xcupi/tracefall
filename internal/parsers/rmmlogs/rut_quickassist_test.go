package rmmlogs

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestRemoteUtilitiesHTMLAndInstallLog(t *testing.T) {
	p := New()
	if !p.Detect("Program Files (x86)/Remote Utilities - Host/Logs/rut_log_2026_06_01.html") {
		t.Fatal("Detect failed for rut_log_*.html")
	}
	if !p.Detect("Program Files (x86)/Remote Utilities - Host/install.log") {
		t.Fatal("Detect failed for Remote Utilities install.log")
	}

	htmlLog := `<html><head><title>Remote Utilities - Host v7.2.2.0</title></head><body>
<h3>Remote Utilities - Host v7.2.2.0</h3>
<table>
<tr><td>01-06-2026__14:10:00__120</td><td>1001</td><td>Incoming connection established from 198.51.100.33</td></tr>
<tr><td>01-06-2026__14:11:15__000</td><td>2040</td><td>FTP: Receive file: C:\Users\jdoe\Downloads\payload.exe</td></tr>
<tr><td>01-06-2026__14:12:45__500</td><td>2041</td><td>FTP: Send file: C:\Users\jdoe\Documents\report.zip</td></tr>
</table>
</body></html>`

	if !p.ConfirmContent([]byte(htmlLog)) {
		t.Fatal("ConfirmContent failed for Remote Utilities HTML log")
	}

	fp := filepath.Join(t.TempDir(), "rut_log_2026_06_01.html")
	if err := os.WriteFile(fp, []byte(htmlLog), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse rut_log html: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventRMMSession || ev0.Extra["rmm_tool"] != "remote_utilities" || ev0.Extra["rmm_version"] != "7.2.2.0" || ev0.Extra["event_code"] != "1001" || ev0.NetworkSource != "198.51.100.33" {
		t.Fatalf("unexpected ev0: %+v", ev0)
	}
	if ev0.Timestamp.IsZero() {
		t.Fatal("expected UTC timestamp on ev0")
	}

	ev1 := res.Events[1]
	if ev1.Extra["rmm_action"] != "file_transfer" || ev1.Extra["transfer_direction"] != "receive" || ev1.Extra["transfer_path"] != `C:\Users\jdoe\Downloads\payload.exe` || ev1.FilePath != `C:\Users\jdoe\Downloads\payload.exe` {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}

	ev2 := res.Events[2]
	if ev2.Extra["rmm_action"] != "file_transfer" || ev2.Extra["transfer_direction"] != "send" || ev2.Extra["transfer_path"] != `C:\Users\jdoe\Documents\report.zip` {
		t.Fatalf("unexpected ev2: %+v", ev2)
	}

	installText := "2026-06-01 14:05:00 Installing Remote Utilities - Host v7.2.2.0\n" +
		"2026-06-01 14:05:08 Service rutserv started successfully\n"
	if !p.ConfirmContent([]byte(installText)) {
		t.Fatal("ConfirmContent failed for Remote Utilities install.log")
	}
	instPath := filepath.Join(t.TempDir(), "install.log")
	if err := os.WriteFile(instPath, []byte(installText), 0o600); err != nil {
		t.Fatal(err)
	}
	instRes, err := p.ParseWithContext(instPath, parsers.ParseContext{
		EvidencePath: "Program Files (x86)/Remote Utilities - Host/install.log",
	})
	if err != nil {
		t.Fatalf("Parse install.log: %v", err)
	}
	if len(instRes.Events) != 2 || instRes.Events[0].Extra["rmm_version"] != "7.2.2.0" || instRes.Events[0].Extra["rmm_log_kind"] != "remote_utilities_install" {
		t.Fatalf("unexpected install.log result: %+v", instRes.Events)
	}
}

func TestQuickAssistWebView2LevelDBLog(t *testing.T) {
	p := New()
	evRel := "Users/jdoe/AppData/Local/Packages/MicrosoftCorporationII.QuickAssist_8wekyb3d8bbwe/LocalState/RemoteHelp/EBWebView/Default/Local Storage/leveldb/000003.log"
	if !p.Detect(evRel) {
		t.Fatal("Detect failed for Quick Assist WebView2 LevelDB log")
	}

	// Synthetic binary-framed LevelDB WAL record with NUL bytes around keys/values.
	var wal []byte
	wal = append(wal, 0x00, 0x01, 0x02, 0x00, 0x10, 0x00, 0x01)
	wal = append(wal, []byte(`_https://remoteassistance.support.services.microsoft.com`)...)
	wal = append(wal, 0x00, 0x01)
	wal = append(wal, []byte(`QA_SESSIONDATA`)...)
	wal = append(wal, 0x01, 0x00)
	wal = append(wal, []byte(`{"sk":"749201","timestamp":"2026-06-02T16:30:00Z","sessionId":"sess-9911","resourceId":"8:acs:12345678-aaaa-bbbb-cccc-1234567890ab_00000001"}`)...)
	wal = append(wal, 0x00, 0x00, 0x05)
	wal = append(wal, []byte(`QA_SESSIONIDS`)...)
	wal = append(wal, 0x01)
	wal = append(wal, []byte(`["sess-9911","sess-9912"]`)...)
	wal = append(wal, 0x00, 0x02)
	wal = append(wal, []byte(`{"resourceId":"8:acs:99999999-1111-2222-3333-444444444444_00000002"}`)...)

	if !p.ConfirmContent(wal) {
		t.Fatal("ConfirmContent failed for Quick Assist LevelDB WAL with binary NUL bytes")
	}

	fp := filepath.Join(t.TempDir(), "000003.log")
	if err := os.WriteFile(fp, wal, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: evRel})
	if err != nil {
		t.Fatalf("Parse Quick Assist LevelDB: %v", err)
	}
	if len(res.Events) < 3 {
		t.Fatalf("got %d events, want >= 3", len(res.Events))
	}

	var sawData, sawIDs, sawExtraRes bool
	for _, ev := range res.Events {
		if ev.EventType != model.EventRMMSession || ev.Extra["rmm_tool"] != "quick_assist" || ev.User != "jdoe" {
			t.Fatalf("unexpected QA event metadata: %+v", ev)
		}
		switch ev.Extra["rmm_action"] {
		case "qa_session_data":
			sawData = true
			if ev.Extra["security_code"] != "749201" || ev.Extra["acs_resource_id"] != "8:acs:12345678-aaaa-bbbb-cccc-1234567890ab_00000001" || ev.Timestamp.IsZero() {
				t.Fatalf("unexpected QA_SESSIONDATA event: %+v", ev)
			}
		case "qa_session_ids":
			sawIDs = true
			if ev.Extra["session_ids"] != `["sess-9911","sess-9912"]` {
				t.Fatalf("unexpected QA_SESSIONIDS: %+v", ev.Extra)
			}
		case "qa_acs_resource":
			if ev.Extra["acs_resource_id"] == "8:acs:99999999-1111-2222-3333-444444444444_00000002" {
				sawExtraRes = true
			}
		}
	}
	if !sawData || !sawIDs || !sawExtraRes {
		t.Fatalf("missing expected Quick Assist extractions: data=%v ids=%v res=%v", sawData, sawIDs, sawExtraRes)
	}
}
