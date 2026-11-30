package winpca

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
)

func encodeUTF16LE(s string, withBOM bool) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2+2)
	if withBOM {
		out = append(out, 0xFF, 0xFE)
	}
	var buf [2]byte
	for _, r := range u {
		binary.LittleEndian.PutUint16(buf[:], r)
		out = append(out, buf[:]...)
	}
	return out
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	for _, path := range []string{
		"C/Windows/appcompat/pca/PcaAppLaunchDic.txt",
		"appcompat/pca/PcaGeneralDb0.txt",
		"PcaGeneralDb1.txt",
	} {
		if !p.Detect(path) {
			t.Fatalf("expected Detect(%q) == true", path)
		}
	}
	if p.Detect("C/Windows/appcompat/pca/readme.txt") {
		t.Fatal("unrelated txt should not match Detect")
	}
	if !p.ConfirmContent(nil) {
		t.Fatal("empty rotation file should confirm")
	}
	if !p.ConfirmContent([]byte("C:\\Tools\\app.exe|2026-04-08 11:30:37.758\r\n")) {
		t.Fatal("AppLaunchDic header should confirm")
	}
	if !p.ConfirmContent(encodeUTF16LE("2026-04-08 11:30:37.758|1|%systemroot%\\temp\\drv.exe|drv|vendor|1.0|0006abc|BlockReasonHvci\r\n", true)) {
		t.Fatal("UTF-16LE GeneralDb header should confirm")
	}
	if p.ConfirmContent([]byte("not a pca file at all\n")) {
		t.Fatal("plain prose should fail ConfirmContent")
	}
}

func TestParseAppLaunchDic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "PcaAppLaunchDic.txt")
	content := "C:\\Users\\alice\\Downloads\\tool.exe|2026-04-08 11:30:37.758\r\n" +
		"\\\\FILESRV\\share\\helper.exe|2026-04-08 11:32:00\r\n" +
		"C:\\Users\\alice\\truncated_non_ansi_path\r\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventWindowsPCA || ev.ArtifactType != model.ArtifactWindowsPCA {
		t.Fatalf("unexpected event/artifact type: %s / %s", ev.EventType, ev.ArtifactType)
	}
	if ev.ProcessName != "tool.exe" {
		t.Fatalf("got ProcessName=%q, want tool.exe", ev.ProcessName)
	}
	if ev.Timestamp.Format("2006-01-02 15:04:05.000") != "2026-04-08 11:30:37.758" {
		t.Fatalf("unexpected UTC timestamp: %v", ev.Timestamp)
	}
	if ev.Extra["path_user"] != "alice" {
		t.Fatalf("expected path_user=alice, got %q", ev.Extra["path_user"])
	}
	if ev.Extra["truncated_lines"] != "1" {
		t.Fatalf("expected truncated_lines=1, got %q", ev.Extra["truncated_lines"])
	}
}

func TestParseGeneralDbUTF16LEAndEmpty(t *testing.T) {
	dir := t.TempDir()
	db0 := filepath.Join(dir, "PcaGeneralDb0.txt")
	text := "2026-02-21 22:15:13.649|0|%programfiles%\\App\\setup.exe|setup|vendor|1.0|000680fb|Installer failed\r\n" +
		"2026-04-08 11:31:00.123|1|%userprofile%\\downloads\\vuln.exe|vuln|acme|2.0|0006dead|BlockReasonHvci\r\n" +
		"2026-04-08 11:32:00.456|2|%userprofile%\\desktop\\runner.exe|runner|acme|3.0|0006beef|Abnormal process exit with code 0x80\r\n" +
		"2026-04-08 11:33:00.789|3|%programfiles%\\Notepad\\Notepad.exe|notepad|microsoft corporation|11.0|0006cafe|PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0\r\n"
	if err := os.WriteFile(db0, encodeUTF16LE(text, true), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(db0)
	if err != nil {
		t.Fatalf("Parse db0 failed: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}
	wantLabels := []string{"installer_failed", "driver_blocked", "abnormal_process_exit", "pca_resolve_called"}
	for i, want := range wantLabels {
		if got := res.Events[i].Extra["record_type_label"]; got != want {
			t.Errorf("row %d record_type_label=%q, want %q", i, got, want)
		}
	}
	if res.Events[1].Extra["program_id"] != "0006dead" || res.Events[1].Extra["message"] != "BlockReasonHvci" {
		t.Fatalf("unexpected row 1 fields: %+v", res.Events[1].Extra)
	}

	// Empty PcaGeneralDb1.txt must parse cleanly with 0 events.
	db1 := filepath.Join(dir, "PcaGeneralDb1.txt")
	if err := os.WriteFile(db1, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyRes, err := New().Parse(db1)
	if err != nil || len(emptyRes.Events) != 0 {
		t.Fatalf("empty db1: events=%d err=%v", len(emptyRes.Events), err)
	}
}
