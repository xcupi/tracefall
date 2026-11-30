package winwer_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/winwer"
)

func utf16LEWithBOM(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2+len(u)*2)
	b[0], b[1] = 0xFF, 0xFE
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2+i*2:], c)
	}
	return b
}

func TestWinWER_UTF16LEAndUTF8(t *testing.T) {
	werBody := strings.Join([]string{
		"Version=1",
		"EventType=APPCRASH",
		"EventTime=133578240000000000", // 2024-04-17T10:40:00Z
		"ReportType=2",
		"ConsentKey=APPCRASH",
		"ReportIdentifier=11111111-2222-3333-4444-555555555555",
		"AppName=procdump64.exe",
		`AppPath=C:\Users\Public\procdump64.exe`,
		"Sig[0].Name=Application Name",
		"Sig[0].Value=procdump64.exe",
		"Sig[3].Name=Fault Module Name",
		"Sig[3].Value=ntdll.dll",
		"Sig[6].Name=Exception Code",
		"Sig[6].Value=c0000005",
		`LoadedModule[0]=C:\Users\Public\procdump64.exe`,
		`LoadedModule[1]=C:\Windows\System32\ntdll.dll`,
		`LoadedModule[2]=C:\Users\Public\helper.dll`,
	}, "\r\n") + "\r\n"

	p := winwer.New()

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"UTF16LE_BOM", utf16LEWithBOM(werBody)},
		{"UTF8", []byte(werBody)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !p.Detect(`ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_procdump64\Report.wer`) {
				t.Fatal("Detect failed for Report.wer")
			}
			if !p.ConfirmContent(tc.data) {
				t.Fatal("ConfirmContent returned false for valid WER report")
			}
			if !p.DetectContent(tc.data) {
				t.Fatal("DetectContent returned false for valid WER report")
			}

			path := filepath.Join(t.TempDir(), "Report.wer")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := p.ParseWithContext(path, parsers.ParseContext{
				EvidencePath: `C/Users/jdoe/AppData/Local/Microsoft/Windows/WER/ReportArchive/AppCrash_test/Report.wer`,
			})
			if err != nil {
				t.Fatalf("ParseWithContext: %v", err)
			}
			if len(res.Events) != 1 {
				t.Fatalf("got %d events, want 1", len(res.Events))
			}
			ev := res.Events[0]
			if ev.EventType != model.EventApplicationCrash {
				t.Errorf("EventType = %q", ev.EventType)
			}
			if ev.ArtifactType != model.ArtifactWindowsWER {
				t.Errorf("ArtifactType = %q", ev.ArtifactType)
			}
			if ev.Timestamp.UTC().Format("2006-01-02T15:04:05Z") != "2024-04-17T10:40:00Z" {
				t.Errorf("Timestamp = %s, want 2024-04-17T10:40:00Z", ev.Timestamp)
			}
			if ev.ProcessName != "procdump64.exe" || ev.ProcessPath != `C:\Users\Public\procdump64.exe` {
				t.Errorf("process = %q / %q", ev.ProcessName, ev.ProcessPath)
			}
			if ev.Extra["faulting_module"] != "ntdll.dll" || ev.Extra["exception_code"] != "c0000005" {
				t.Errorf("faulting/exc = %q / %q", ev.Extra["faulting_module"], ev.Extra["exception_code"])
			}
			if !strings.Contains(ev.Extra["non_system_loaded_modules"], `C:\Users\Public\helper.dll`) {
				t.Errorf("non_system_loaded_modules = %q", ev.Extra["non_system_loaded_modules"])
			}
			if ev.User != "jdoe" {
				t.Errorf("User = %q, want jdoe", ev.User)
			}
		})
	}

	if p.ConfirmContent([]byte("plain text file without wer fields")) {
		t.Error("ConfirmContent should reject non-WER text")
	}
}
