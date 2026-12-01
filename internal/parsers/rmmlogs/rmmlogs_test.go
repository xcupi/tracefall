package rmmlogs

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	goodPaths := []string{
		`ProgramData\AnyDesk\ad_svc.trace`,
		`Users\alice\AppData\Roaming\AnyDesk\ad.trace`,
		`Users\alice\AppData\Roaming\AnyDesk\connection_trace.txt`,
		`Program Files (x86)\TeamViewer\Connections_incoming.txt`,
		`Program Files (x86)\TeamViewer\TeamViewer15_Logfile.log`,
		`ProgramData\ScreenConnect Client (abc)\ScreenConnect.log`,
		`ProgramData\NinjaRMMAgent\logs\NinjaRMMAgent.log`,
		`C/programdata/ninjarmmagent/logs/ncstreamer.log`,
	}
	for _, gp := range goodPaths {
		if !p.Detect(gp) {
			t.Fatalf("expected Detect true for %q", gp)
		}
	}
	if p.Detect(`Windows\System32\winevt\Logs\System.evtx`) {
		t.Fatal("expected Detect false for System.evtx")
	}
	if p.ConfirmContent([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}) {
		t.Fatal("expected ConfirmContent false for binary bytes")
	}
}

func TestParseAnyDeskTrace(t *testing.T) {
	content := "" +
		"info 2026-04-15 10:22:33.100 back 100 200 app.backend - Incoming session request: Helpdesk (987654321)\n" +
		"info 2026-04-15 10:22:35.200 back 100 200 app.backend - Logged in from 198.51.100.42:54321\n" +
		"info 2026-04-15 10:23:01.000 back 100 200 app.backend - File transfer started for payload.zip\n" +
		"info 2026-04-15 10:23:10.000 back 100 200 app.backend - Routine heartbeat ping\n"

	dir := t.TempDir()
	fp := filepath.Join(dir, "ad_svc.trace")
	if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.ConfirmContent([]byte(content)) {
		t.Fatal("expected ConfirmContent true for AnyDesk trace")
	}

	// With TimeBasis UTC+7 (ActiveBiasMinutes = -420)
	res, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "ProgramData/AnyDesk/ad_svc.trace",
		TimeBasis:    &parsers.TimeBasis{ActiveBiasMinutes: -420, KeyName: "SE Asia Standard Time"},
	})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(res.Events))
	}

	if res.Events[0].EventType != model.EventRMMSession || res.Events[0].Extra["remote_id"] != "987654321" || res.Events[0].Extra["rmm_action"] != "session_request" {
		t.Fatalf("unexpected ev0: %+v", res.Events[0])
	}
	wantUTC := time.Date(2026, 4, 15, 3, 22, 33, 100_000_000, time.UTC)
	if !res.Events[0].Timestamp.Equal(wantUTC) {
		t.Fatalf("ev0 ts = %v, want %v", res.Events[0].Timestamp, wantUTC)
	}
	if res.Events[1].NetworkSource != "198.51.100.42" || res.Events[1].Extra["rmm_action"] != "session_login" {
		t.Fatalf("unexpected ev1: %+v", res.Events[1])
	}
	if res.Events[2].Extra["rmm_action"] != "file_transfer" {
		t.Fatalf("unexpected ev2: %+v", res.Events[2])
	}

	// Without TimeBasis, timestamp must stay zero and local_timestamp populated.
	resNoTB, err := p.Parse(fp)
	if err != nil {
		t.Fatal(err)
	}
	if !resNoTB.Events[0].Timestamp.IsZero() || resNoTB.Events[0].Extra["local_timestamp"] == "" {
		t.Fatalf("expected zero UTC timestamp + local_timestamp without TimeBasis, got %+v", resNoTB.Events[0])
	}
}

func TestParseTeamViewerIncomingAndScreenConnect(t *testing.T) {
	tvContent := "112233445\tEXT-HOST\t15-04-2026 09:10:00\t15-04-2026 09:25:00\talice\tFileTransfer\t{abcd-1234}\n"
	dir := t.TempDir()
	tvPath := filepath.Join(dir, "Connections_incoming.txt")
	if err := os.WriteFile(tvPath, []byte(tvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	p := New()
	if !p.ConfirmContent([]byte(tvContent)) {
		t.Fatal("expected ConfirmContent true for TeamViewer Connections_incoming.txt")
	}
	res, err := p.ParseWithContext(tvPath, parsers.ParseContext{
		EvidencePath: "Program Files (x86)/TeamViewer/Connections_incoming.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("expected 1 TV event, got %d", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["rmm_tool"] != "teamviewer" || ev.Extra["remote_id"] != "112233445" || ev.User != "alice" || ev.Extra["rmm_action"] != "file_transfer" {
		t.Fatalf("unexpected TV event: %+v", ev)
	}
	if !ev.Timestamp.Equal(time.Date(2026, 4, 15, 9, 10, 0, 0, time.UTC)) {
		t.Fatalf("unexpected TV timestamp: %v", ev.Timestamp)
	}

	scContent := "2026-04-15T11:00:00Z ScreenConnect Host connected from 203.0.113.77 to session support-01\n" +
		"2026-04-15T11:01:00Z ScreenConnect RunCommand executed by remote host\n"
	scPath := filepath.Join(dir, "ScreenConnect.log")
	if err := os.WriteFile(scPath, []byte(scContent), 0o600); err != nil {
		t.Fatal(err)
	}
	resSC, err := p.ParseWithContext(scPath, parsers.ParseContext{
		EvidencePath: "ProgramData/ScreenConnect/ScreenConnect.log",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resSC.Events) != 2 {
		t.Fatalf("expected 2 ScreenConnect events, got %d", len(resSC.Events))
	}
	if resSC.Events[0].NetworkSource != "203.0.113.77" || resSC.Events[1].Extra["rmm_elevated"] != "true" {
		t.Fatalf("unexpected ScreenConnect events: %+v", resSC.Events)
	}
}

func TestParseNinjaOneRMMLog(t *testing.T) {
	content := "" +
		"2026-04-15T12:00:01Z [INFO] NinjaRMMAgent Executing custom PowerShell script job #42 on SRV-DB-01\n" +
		"2026-04-15T12:01:02Z [INFO] Remote shell session opened by operator from 198.51.100.10\n" +
		"2026-04-15T12:02:03Z [INFO] Action dispatched: run remediation task\n" +
		"2026-04-15T12:03:04Z [INFO] NCStreamer connection established to 203.0.113.55\n" +
		"2026-04-15T12:04:05Z [DEBUG] Periodic telemetry heartbeat ok\n"

	dir := t.TempDir()
	fp := filepath.Join(dir, "NinjaRMMAgent.log")
	if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.ConfirmContent([]byte(content)) {
		t.Fatal("expected ConfirmContent true for NinjaOne log")
	}

	res, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "ProgramData/NinjaRMMAgent/logs/NinjaRMMAgent.log",
	})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("expected 4 high-signal NinjaOne events, got %d", len(res.Events))
	}
	if res.Events[0].Extra["rmm_tool"] != "ninjaone" || res.Events[0].Extra["rmm_action"] != "script_execution" || res.Events[0].Extra["rmm_elevated"] != "true" {
		t.Errorf("unexpected ev0: %+v", res.Events[0])
	}
	if res.Events[1].Extra["rmm_action"] != "remote_shell" || res.Events[1].NetworkSource != "198.51.100.10" {
		t.Errorf("unexpected ev1: %+v", res.Events[1])
	}
	if res.Events[2].Extra["rmm_action"] != "remote_action" {
		t.Errorf("unexpected ev2: %+v", res.Events[2])
	}
	if res.Events[3].Extra["rmm_action"] != "session_connection" || res.Events[3].NetworkSource != "203.0.113.55" {
		t.Errorf("unexpected ev3: %+v", res.Events[3])
	}
}
