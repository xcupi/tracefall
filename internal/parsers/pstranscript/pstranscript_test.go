package pstranscript

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const sampleTranscript = `**********************
Windows PowerShell transcript start
Start time: 20260315142310
Username: CORP\analyst
RunAs User: CORP\svc_ops
Configuration Name: 
Machine: SRV-APP01 (Microsoft Windows NT 10.0.20348.0)
Host Application: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile
Process ID: 4812
PSVersion: 5.1.20348.2400
**********************
Transcript started, output file is C:\Transcripts\PowerShell_transcript.SRV-APP01.abc12345.20260315142310.txt
**********************
Command start time: 20260315142325
**********************
PS C:\Users\analyst> whoami /all
corp\analyst
**********************
Command start time: 20260315142340
**********************
PS C:\Users\analyst> $x = "hello"
>> Write-Output $x
hello
**********************
Windows PowerShell transcript end
End time: 20260315142500
**********************
`

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func encodeUTF16LE(s string, bom bool) []byte {
	u := utf16.Encode([]rune(s))
	off := 0
	out := make([]byte, len(u)*2+func() int {
		if bom {
			return 2
		}
		return 0
	}())
	if bom {
		out[0], out[1] = 0xFF, 0xFE
		off = 2
	}
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[off+i*2:], v)
	}
	return out
}

func TestDetectAndContent(t *testing.T) {
	p := New()

	if !p.Detect("Users/admin/Documents/PowerShell_transcript.SRV-APP01.abc.20260315.txt") {
		t.Fatal("expected Detect to match standard transcript filename")
	}
	if p.Detect("Users/admin/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt") {
		t.Fatal("Detect must not match ConsoleHost_history.txt")
	}
	if p.Detect("Users/admin/Documents/notes.txt") {
		t.Fatal("Detect must not match generic txt")
	}

	// UTF-8, UTF-8 BOM, UTF-16LE BOM, UTF-16LE BOM-less content sniff.
	for name, data := range map[string][]byte{
		"utf8":       []byte(sampleTranscript),
		"utf8-bom":   append([]byte{0xEF, 0xBB, 0xBF}, []byte(sampleTranscript)...),
		"utf16le":    encodeUTF16LE(sampleTranscript, true),
		"utf16le-nb": encodeUTF16LE(sampleTranscript, false),
	} {
		hdr := data
		if len(hdr) > parsers.SniffLength {
			hdr = hdr[:parsers.SniffLength]
		}
		if !p.DetectContent(hdr) {
			t.Errorf("%s: DetectContent returned false", name)
		}
		if !p.ConfirmContent(hdr) {
			t.Errorf("%s: ConfirmContent returned false", name)
		}
	}

	if p.DetectContent([]byte("Get-Process\nwhoami\n")) {
		t.Error("DetectContent must reject ConsoleHost_history-style plain text")
	}
	if p.ConfirmContent([]byte("not a transcript at all")) {
		t.Error("ConfirmContent must reject plain text")
	}
}

func TestParseUTF8AndTimeBasis(t *testing.T) {
	path := writeTemp(t, "PowerShell_transcript.SRV-APP01.abc.20260315142310.txt", []byte(sampleTranscript))
	p := New()

	// Without TimeBasis: timestamps remain zero, local_time_recorded preserved.
	res, err := p.ParseWithContext(path, parsers.ParseContext{
		EvidencePath: "Transcripts/PowerShell_transcript.SRV-APP01.abc.20260315142310.txt",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2", len(res.Events), len(res.Raw))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventPowerShellTranscript {
		t.Errorf("EventType = %q, want %q", ev0.EventType, model.EventPowerShellTranscript)
	}
	if ev0.ArtifactType != model.ArtifactPowerShellTranscript {
		t.Errorf("ArtifactType = %q", ev0.ArtifactType)
	}
	if !ev0.Timestamp.IsZero() {
		t.Errorf("Timestamp = %v, want zero without TimeBasis", ev0.Timestamp)
	}
	if ev0.Extra["local_time_recorded"] != "2026-03-15 14:23:25" {
		t.Errorf("local_time_recorded = %q", ev0.Extra["local_time_recorded"])
	}
	if ev0.Extra["timestamp_known"] != "false" {
		t.Errorf("timestamp_known = %q", ev0.Extra["timestamp_known"])
	}
	if ev0.Host != "SRV-APP01" {
		t.Errorf("Host = %q, want SRV-APP01", ev0.Host)
	}
	if ev0.User != `CORP\analyst` || ev0.Extra["runas_user"] != `CORP\svc_ops` {
		t.Errorf("User=%q runas=%q", ev0.User, ev0.Extra["runas_user"])
	}
	if ev0.PID != 4812 {
		t.Errorf("PID = %d, want 4812", ev0.PID)
	}
	if ev0.ProcessName != "powershell.exe" {
		t.Errorf("ProcessName = %q", ev0.ProcessName)
	}
	if ev0.CommandLine != "whoami /all" {
		t.Errorf("CommandLine = %q", ev0.CommandLine)
	}
	if ev0.Extra["output_preview"] != `corp\analyst` {
		t.Errorf("output_preview = %q", ev0.Extra["output_preview"])
	}

	// Second command has multi-line continuation.
	ev1 := res.Events[1]
	if !strings.Contains(ev1.CommandLine, `$x = "hello"`) || !strings.Contains(ev1.CommandLine, `Write-Output $x`) {
		t.Errorf("multi-line CommandLine = %q", ev1.CommandLine)
	}
	if ev0.ComputeDedupHash() == ev1.ComputeDedupHash() {
		t.Error("distinct commands must have distinct DedupHash")
	}

	// With TimeBasis (UTC+7 -> ActiveBiasMinutes = -420): UTC = local - 7h.
	basis := &parsers.TimeBasis{ActiveBiasMinutes: -420, KeyName: "SE Asia Standard Time", Source: "SYSTEM"}
	resTZ, err := p.ParseWithContext(path, parsers.ParseContext{TimeBasis: basis})
	if err != nil {
		t.Fatalf("ParseWithContext with TimeBasis: %v", err)
	}
	wantUTC := time.Date(2026, 3, 15, 7, 23, 25, 0, time.UTC)
	if !resTZ.Events[0].Timestamp.Equal(wantUTC) {
		t.Errorf("converted UTC = %v, want %v", resTZ.Events[0].Timestamp, wantUTC)
	}
	if resTZ.Events[0].Extra["timestamp_known"] != "true" {
		t.Errorf("timestamp_known = %q, want true", resTZ.Events[0].Extra["timestamp_known"])
	}
}

func TestParseUTF16LEAndBOM(t *testing.T) {
	p := New()
	for name, data := range map[string][]byte{
		"utf16le-bom":   encodeUTF16LE(sampleTranscript, true),
		"utf16le-nobom": encodeUTF16LE(sampleTranscript, false),
		"utf8-bom":      append([]byte{0xEF, 0xBB, 0xBF}, []byte(sampleTranscript)...),
	} {
		path := writeTemp(t, name+".txt", data)
		res, err := p.Parse(path)
		if err != nil {
			t.Fatalf("%s: Parse error: %v", name, err)
		}
		if len(res.Events) != 2 {
			t.Fatalf("%s: got %d events, want 2", name, len(res.Events))
		}
		if res.Events[0].CommandLine != "whoami /all" {
			t.Errorf("%s: CommandLine = %q", name, res.Events[0].CommandLine)
		}
	}
}

func TestBoundedOutputPreview(t *testing.T) {
	bigOut := strings.Repeat("A", 5000) + "\n" + strings.Repeat("B", 5000) + "\n"
	content := strings.Replace(sampleTranscript, "corp\\analyst\n", bigOut, 1)
	path := writeTemp(t, "PowerShell_transcript.big.txt", []byte(content))

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	ev := res.Events[0]
	if len(ev.Extra["output_preview"]) > maxOutputPreviewBytes {
		t.Errorf("output_preview length %d exceeds cap %d", len(ev.Extra["output_preview"]), maxOutputPreviewBytes)
	}
	if ev.Extra["output_truncated"] != "true" {
		t.Errorf("output_truncated = %q, want true", ev.Extra["output_truncated"])
	}
	if len(res.Raw[0].Raw) > 2048 {
		t.Errorf("RawEvidence unexpectedly bloated: %d bytes", len(res.Raw[0].Raw))
	}
}

func TestNonInteractiveSessionHeaderEvent(t *testing.T) {
	content := `**********************
Windows PowerShell transcript start
Start time: 20260315150000
Username: CORP\svc
Machine: SRV-WEB01 (Microsoft Windows NT 10.0.20348.0)
Host Application: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -EncodedCommand SQBFAFgA
Process ID: 9001
PSVersion: 5.1.20348.2400
**********************
Transcript started, output file is C:\Transcripts\out.txt
**********************
Windows PowerShell transcript end
End time: 20260315150005
**********************
`
	path := writeTemp(t, "PowerShell_transcript.gpo.txt", []byte(content))
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1 session_header event", len(res.Events))
	}
	if res.Events[0].Extra["entry_kind"] != "session_header" {
		t.Errorf("entry_kind = %q", res.Events[0].Extra["entry_kind"])
	}
	if !strings.Contains(res.Events[0].CommandLine, "-EncodedCommand") {
		t.Errorf("CommandLine = %q", res.Events[0].CommandLine)
	}
}

func TestMalformedTruncatedAndStreamErrors(t *testing.T) {
	p := New()

	// Invalid UTF-8 binary file returns ErrEncoding.
	binPath := writeTemp(t, "bad.txt", []byte{0x80, 0xFF, 0xFE, 0x01, 0x80, 0xC0})
	if _, err := p.Parse(binPath); err == nil {
		t.Error("expected encoding error on invalid binary bytes")
	}

	// Truncated transcript (cut mid-command without end footer) still recovers parsed command.
	trunc := sampleTranscript[:strings.Index(sampleTranscript, "Write-Output")]
	truncPath := writeTemp(t, "trunc.txt", []byte(trunc))
	res, err := p.Parse(truncPath)
	if err != nil {
		t.Fatalf("truncated transcript Parse error: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("truncated transcript got %d events, want 2", len(res.Events))
	}

	// ParseStream propagates sink errors and honours cancellation.
	okPath := writeTemp(t, "ok.txt", []byte(sampleTranscript))
	stopErr := errors.New("stop now")
	if _, err := p.ParseStream(context.Background(), okPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return stopErr
	}); !errors.Is(err, stopErr) {
		t.Errorf("expected sink error %v, got %v", stopErr, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cov, err := p.ParseStream(ctx, okPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	}); !errors.Is(err, context.Canceled) || !cov.LimitReached {
		t.Errorf("expected canceled error with LimitReached, got err=%v cov=%+v", err, cov)
	}
}
